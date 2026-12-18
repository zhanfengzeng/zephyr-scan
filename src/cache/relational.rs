//! 关系型持久化存储（L2）—— PostgreSQL 和 MySQL。
//!
//! 两个后端通过连接池类型的枚举共用一套实现。除 JSON 列类型外
//! schema 完全一致，PostgreSQL 用 `JSONB`，MySQL 用 `JSON`。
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

/// 关系型持久化存储。
pub enum RelationalStore {
    Postgres(PgPool),
    Mysql(MySqlPool),
}

impl RelationalStore {
    /// 连接并确保 schema 存在。
    pub async fn connect(cfg: &PersistenceConfig) -> Result<Self> {
        match cfg.backend_type {
            PersistenceType::Postgres => {
                let pool = PgPool::connect(&cfg.url)
                    .await
                    .map_err(|e| Error::Cache(format!("postgres 连接失败：{e}")))?;
                let store = Self::Postgres(pool);
                store.ensure_schema(&cfg.table).await?;
                Ok(store)
            }
            PersistenceType::Mysql => {
                let pool = MySqlPool::connect(&cfg.url)
                    .await
                    .map_err(|e| Error::Cache(format!("mysql 连接失败：{e}")))?;
                let store = Self::Mysql(pool);
                store.ensure_schema(&cfg.table).await?;
                Ok(store)
            }
            PersistenceType::Mongodb => {
                Err(Error::Cache("mongodb 不是关系型后端".into()))
            }
        }
    }

    /// 如果缓存表不存在则创建。
    async fn ensure_schema(&self, table: &str) -> Result<()> {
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

    /// 执行不返回行的语句。
    async fn execute(&self, sql: &str) -> Result<()> {
        match self {
            Self::Postgres(pool) => {
                sqlx::query(sql)
                    .execute(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("postgres 执行失败：{e}")))?;
            }
            Self::Mysql(pool) => {
                sqlx::query(sql)
                    .execute(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("mysql 执行失败：{e}")))?;
            }
        }
        Ok(())
    }

    /// 查询时间范围内创建的条目。
    ///
    /// 用于审计和清理。返回按最旧优先排序的条目。
    pub async fn query_by_time(
        &self,
        table: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Vec<CachedEntry>> {
        let sql = format!(
            "SELECT payload_hash, report, created_at FROM {table} \
             WHERE created_at >= $1 AND created_at <= $2 ORDER BY created_at ASC"
        );

        match self {
            Self::Postgres(pool) => {
                let rows = sqlx::query(&sql)
                    .bind(from)
                    .bind(to)
                    .fetch_all(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("postgres 查询失败：{e}")))?;
                rows.iter().map(decode_row).collect()
            }
            Self::Mysql(pool) => {
                // MySQL 使用 ? 占位符。
                let sql = sql.replace("$1", "?").replace("$2", "?");
                let rows = sqlx::query(&sql)
                    .bind(from)
                    .bind(to)
                    .fetch_all(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("mysql 查询失败：{e}")))?;
                rows.iter().map(decode_row).collect()
            }
        }
    }

    /// 删除早于截止时间的条目。返回删除的数量。
    pub async fn purge_older_than(&self, table: &str, cutoff: DateTime<Utc>) -> Result<u64> {
        let sql = format!("DELETE FROM {table} WHERE created_at < $1");

        let affected = match self {
            Self::Postgres(pool) => sqlx::query(&sql)
                .bind(cutoff)
                .execute(pool)
                .await
                .map_err(|e| Error::Cache(format!("postgres 清理失败：{e}")))?
                .rows_affected(),
            Self::Mysql(pool) => {
                let sql = sql.replace("$1", "?");
                sqlx::query(&sql)
                    .bind(cutoff)
                    .execute(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("mysql 清理失败：{e}")))?
                    .rows_affected()
            }
        };

        Ok(affected)
    }
}

/// 将行解码为 [`CachedEntry`]。
fn decode_row<'r, R>(row: &'r R) -> Result<CachedEntry>
where
    R: Row,
    &'r str: sqlx::ColumnIndex<R>,
    String: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
    DateTime<Utc>: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    let payload_hash: String = row
        .try_get("payload_hash")
        .map_err(|e| Error::Cache(format!("行解码失败：{e}")))?;
    let report_json: String = row
        .try_get("report")
        .map_err(|e| Error::Cache(format!("行解码失败：{e}")))?;
    let created_at: DateTime<Utc> = row
        .try_get("created_at")
        .map_err(|e| Error::Cache(format!("行解码失败：{e}")))?;

    let report = serde_json::from_str(&report_json)
        .map_err(|e| Error::Cache(format!("存储的报告损坏：{e}")))?;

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
                let row = sqlx::query(sql)
                    .bind(key)
                    .fetch_optional(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("postgres get 失败：{e}")))?;
                row.as_ref().map(decode_row).transpose()
            }
            Self::Mysql(pool) => {
                let sql = sql.replace("$1", "?");
                let row = sqlx::query(&sql)
                    .bind(key)
                    .fetch_optional(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("mysql get 失败：{e}")))?;
                row.as_ref().map(decode_row).transpose()
            }
        }
    }

    async fn set(&self, key: &str, entry: &CachedEntry) -> Result<()> {
        let report_json = serde_json::to_string(&entry.report)
            .map_err(|e| Error::Cache(format!("序列化报告失败：{e}")))?;

        let sql = "INSERT INTO scan_cache (key, payload_hash, report, created_at) \
                   VALUES ($1, $2, $3, $4) \
                   ON CONFLICT (key) DO UPDATE SET \
                   payload_hash = EXCLUDED.payload_hash, \
                   report = EXCLUDED.report, \
                   created_at = EXCLUDED.created_at";

        match self {
            Self::Postgres(pool) => {
                sqlx::query(sql)
                    .bind(key)
                    .bind(&entry.payload_hash)
                    .bind(&report_json)
                    .bind(entry.created_at)
                    .execute(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("postgres set 失败：{e}")))?;
            }
            Self::Mysql(pool) => {
                // MySQL 使用不同的 upsert 语法。
                let sql = "INSERT INTO scan_cache (key, payload_hash, report, created_at) \
                           VALUES (?, ?, ?, ?) \
                           ON DUPLICATE KEY UPDATE \
                           payload_hash = VALUES(payload_hash), \
                           report = VALUES(report), \
                           created_at = VALUES(created_at)";
                sqlx::query(sql)
                    .bind(key)
                    .bind(&entry.payload_hash)
                    .bind(&report_json)
                    .bind(entry.created_at)
                    .execute(pool)
                    .await
                    .map_err(|e| Error::Cache(format!("mysql set 失败：{e}")))?;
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
