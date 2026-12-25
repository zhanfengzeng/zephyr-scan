//! Relational persistence store (L2) — PostgreSQL and MySQL.
//!
//! Both backends share one implementation via an enum over pool types.
//! The schema is identical except for the JSON column type: `JSONB` on
//! PostgreSQL, `JSON` on MySQL.
//!
//! ```sql
//! CREATE TABLE scan_cache (
//!     key          VARCHAR(64)  PRIMARY KEY,
//!     payload_hash VARCHAR(64)  NOT NULL,
//!     report       TEXT         NOT NULL,
//!     created_at   TIMESTAMP    NOT NULL,
//!     expires_at   TIMESTAMP
//! );
//! CREATE INDEX idx_scan_cache_created_at ON scan_cache(created_at);
//! ```

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{MySqlPool, PgPool, Row};

use crate::cache::{CacheStore, CachedEntry};
use crate::config::{PersistenceConfig, PersistenceType};
use crate::{Error, Result};

/// Relational persistence store.
pub enum RelationalStore {
    Postgres(PgPool),
    Mysql(MySqlPool),
}

impl RelationalStore {
    /// Connect and ensure the schema exists.
    pub async fn connect(cfg: &PersistenceConfig) -> Result<Self> {
        match cfg.backend_type {
            PersistenceType::Postgres => {
                let pool = PgPool::connect(&cfg.url)
                    .await
                    .map_err(|e| Error::Cache(format!("postgres connection failed: {e}")))?;
                let store = Self::Postgres(pool);
                store.ensure_schema(&cfg.table).await?;
                Ok(store)
            }
            PersistenceType::Mysql => {
                let pool = MySqlPool::connect(&cfg.url)
                    .await
                    .map_err(|e| Error::Cache(format!("mysql connection failed: {e}")))?;
                let store = Self::Mysql(pool);
                store.ensure_schema(&cfg.table).await?;
                Ok(store)
            }
            PersistenceType::Mongodb => {
                Err(Error::Cache("mongodb is not a relational backend".into()))
            }
        }
    }

    /// Create the cache table if it does not exist.
    async fn ensure_schema(&self, table: &str) -> Result<()> {
        validate_identifier(table)?;
        let ddl = match self {
            Self::Postgres(_) => format!(
                "CREATE TABLE IF NOT EXISTS {table} (
                    key          VARCHAR(64)  PRIMARY KEY,
                    payload_hash VARCHAR(64)  NOT NULL,
                    report       TEXT         NOT NULL,
                    created_at   TIMESTAMPTZ  NOT NULL,
                    expires_at   TIMESTAMPTZ
                )"
            ),
            Self::Mysql(_) => format!(
                "CREATE TABLE IF NOT EXISTS {table} (
                    key          VARCHAR(64)  PRIMARY KEY,
                    payload_hash VARCHAR(64)  NOT NULL,
                    report       TEXT         NOT NULL,
                    created_at   TIMESTAMP    NOT NULL,
                    expires_at   TIMESTAMP    NULL,
                    INDEX idx_created_at (created_at)
                )"
            ),
        };

        self.execute(&ddl).await?;
        Ok(())
    }

    /// Execute a statement that returns no rows.
    async fn execute(&self, sql: &str) -> Result<()> {
        match self {
            Self::Postgres(pool) => {
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .execute(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("postgres execute failed: {e}")))?;
            }
            Self::Mysql(pool) => {
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .execute(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("mysql execute failed: {e}")))?;
            }
        }
        Ok(())
    }

    /// Query entries created within a time range.
    ///
    /// For audit and cleanup. Returns entries ordered oldest first.
    pub async fn query_by_time(
        &self,
        table: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Vec<CachedEntry>> {
        validate_identifier(table)?;
        let sql = format!(
            "SELECT payload_hash, report, created_at FROM {table} \
             WHERE created_at >= $1 AND created_at <= $2 ORDER BY created_at ASC"
        );

        match self {
            Self::Postgres(pool) => {
                let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                    .bind(from)
                    .bind(to)
                    .fetch_all(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("postgres query failed: {e}")))?;
                rows.iter().map(decode_row).collect()
            }
            Self::Mysql(pool) => {
                // MySQL uses ? placeholders.
                let sql = sql.replace("$1", "?").replace("$2", "?");
                let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                    .bind(from)
                    .bind(to)
                    .fetch_all(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("mysql query failed: {e}")))?;
                rows.iter().map(decode_row).collect()
            }
        }
    }

    /// Delete entries older than cutoff. Returns the number deleted.
    pub async fn purge_older_than(&self, table: &str, cutoff: DateTime<Utc>) -> Result<u64> {
        validate_identifier(table)?;
        let sql = format!("DELETE FROM {table} WHERE created_at < $1");

        let affected = match self {
            Self::Postgres(pool) => sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                .bind(cutoff)
                .execute(pool)
                .await
                .map_err(|e| Error::Cache(format!("postgres purge failed: {e}")))?
                .rows_affected(),
            Self::Mysql(pool) => {
                let sql = sql.replace("$1", "?");
                sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                    .bind(cutoff)
                    .execute(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("mysql purge failed: {e}")))?
                    .rows_affected()
            }
        };

        Ok(affected)
    }
}

/// Decode a row into [`CachedEntry`].
fn decode_row<'r, R>(row: &'r R) -> Result<CachedEntry>
where
    R: Row,
    &'r str: sqlx::ColumnIndex<R>,
    String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    DateTime<Utc>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let payload_hash: String = row
        .try_get("payload_hash")
        .map_err(|e| Error::Cache(format!("row decode failed: {e}")))?;
    let report_json: String = row
        .try_get("report")
        .map_err(|e| Error::Cache(format!("row decode failed: {e}")))?;
    let created_at: DateTime<Utc> = row
        .try_get("created_at")
        .map_err(|e| Error::Cache(format!("row decode failed: {e}")))?;

    let report = serde_json::from_str(&report_json)
        .map_err(|e| Error::Cache(format!("stored report corrupt: {e}")))?;

    Ok(CachedEntry {
        payload_hash,
        report,
        created_at,
    })
}

#[async_trait]
impl CacheStore for RelationalStore {
    async fn get(&self, key: &str) -> Result<Option<CachedEntry>> {
        let sql = "SELECT payload_hash, report, created_at FROM scan_cache WHERE key = $1";

        match self {
            Self::Postgres(pool) => {
                let row = sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(key)
                    .fetch_optional(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("postgres get failed: {e}")))?;
                row.as_ref().map(decode_row).transpose()
            }
            Self::Mysql(pool) => {
                let sql = sql.replace("$1", "?");
                let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                    .bind(key)
                    .fetch_optional(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("mysql get failed: {e}")))?;
                row.as_ref().map(decode_row).transpose()
            }
        }
    }

    async fn set(&self, key: &str, entry: &CachedEntry) -> Result<()> {
        let report_json = serde_json::to_string(&entry.report)
            .map_err(|e| Error::Cache(format!("report serialization failed: {e}")))?;

        let sql = "INSERT INTO scan_cache (key, payload_hash, report, created_at) \
                   VALUES ($1, $2, $3, $4) \
                   ON CONFLICT (key) DO UPDATE SET \
                   payload_hash = EXCLUDED.payload_hash, \
                   report = EXCLUDED.report, \
                   created_at = EXCLUDED.created_at";

        match self {
            Self::Postgres(pool) => {
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(key)
                    .bind(&entry.payload_hash)
                    .bind(&report_json)
                    .bind(entry.created_at)
                    .execute(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("postgres set failed: {e}")))?;
            }
            Self::Mysql(pool) => {
                // MySQL uses a different upsert syntax.
                let sql = "INSERT INTO scan_cache (key, payload_hash, report, created_at) \
                           VALUES (?, ?, ?, ?) \
                           ON DUPLICATE KEY UPDATE \
                           payload_hash = VALUES(payload_hash), \
                           report = VALUES(report), \
                           created_at = VALUES(created_at)";
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(key)
                    .bind(&entry.payload_hash)
                    .bind(&report_json)
                    .bind(entry.created_at)
                    .execute(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("mysql set failed: {e}")))?;
            }
        }

        Ok(())
    }

    fn name(&self) -> &str {
        match self {
            Self::Postgres(_) => "postgres",
            Self::Mysql(_) => "mysql",
        }
    }
}

/// Table names come from operator configuration and are interpolated into
/// SQL (identifiers cannot be bind parameters). Restrict them to plain
/// identifier characters so even a misconfigured value cannot become an
/// injection — this is the audit behind the `AssertSqlSafe` wrappers above.
fn validate_identifier(table: &str) -> Result<()> {
    let valid = !table.is_empty()
        && table.len() <= 64
        && table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if valid {
        Ok(())
    } else {
        Err(Error::Cache(format!(
            "invalid cache table identifier: {table:?}"
        )))
    }
}
