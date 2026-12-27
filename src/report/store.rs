//! Report store — reuses the existing relational database backend
//! (PostgreSQL/MySQL).
//!
//! Automatically creates the `scan_records` table on first use. Payload
//! content is never stored — only metadata (format, verdict, finding count,
//! latency, etc.).

use sha2::{Digest, Sha256};
use sqlx::{AnyPool, Row};

use crate::pipeline::feedback::{FeedbackLabel, FeedbackRecord};
use crate::pipeline::Engine;
use crate::report::{
    EngineCounts, FormatCounts, LatencyStats, ReportSummary, RuleCount, ScanRecord, TrendPoint,
    VerdictCounts,
};
use crate::Result;

/// Relational database report store (PostgreSQL / MySQL).
pub struct ReportStore {
    pool: AnyPool,
}

impl ReportStore {
    /// Connect to the database and initialize the schema.
    pub async fn connect(url: &str) -> Result<Self> {
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(4)
            .connect(url)
            .await
            .map_err(|e| {
                crate::Error::Other(anyhow::anyhow!("failed to connect to report database: {e}"))
            })?;

        let store = Self { pool };
        store.init_schema().await?;
        Ok(store)
    }

    /// Create the schema and indexes.
    async fn init_schema(&self) -> Result<()> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS scan_records (
                id VARCHAR(64) PRIMARY KEY,
                timestamp VARCHAR(32) NOT NULL,
                source VARCHAR(16) NOT NULL,
                format VARCHAR(16) NOT NULL,
                verdict VARCHAR(16) NOT NULL,
                score REAL NOT NULL,
                finding_count INTEGER NOT NULL,
                rule_ids TEXT NOT NULL,
                cache_hit INTEGER NOT NULL,
                precheck_rejected INTEGER NOT NULL,
                elapsed_ms INTEGER NOT NULL,
                body_size INTEGER NOT NULL,
                max_severity VARCHAR(16) NOT NULL DEFAULT 'none',
                engines TEXT NOT NULL DEFAULT '',
                payload_hash VARCHAR(64) NOT NULL DEFAULT '',
                tenant VARCHAR(64) NOT NULL DEFAULT 'default',
                explain TEXT,
                coverage TEXT,
                coverage TEXT
            )",
        )
        .execute(&self.pool)
        .await
        .map_err(|e| crate::Error::Other(anyhow::anyhow!("failed to create report table: {e}")))?;

        // Upgrade pre-existing tables that lack the newer columns. Errors are
        // ignored: the column already exists on a fresh schema.
        for column in [
            "ALTER TABLE scan_records ADD COLUMN max_severity VARCHAR(16) NOT NULL DEFAULT 'none'",
            "ALTER TABLE scan_records ADD COLUMN engines TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE scan_records ADD COLUMN payload_hash VARCHAR(64) NOT NULL DEFAULT ''",
            // P1-4: pre-existing deployments attribute their history to the
            // default tenant, which is how those scans were resolved anyway.
            "ALTER TABLE scan_records ADD COLUMN tenant VARCHAR(64) NOT NULL DEFAULT 'default'",
            // V2: the verdict explanation persists with the record.
            "ALTER TABLE scan_records ADD COLUMN explain TEXT",
            "ALTER TABLE scan_records ADD COLUMN coverage TEXT",
            // W1: the coverage vector persists per scan — the trend
            // endpoint's data source.
            "ALTER TABLE scan_records ADD COLUMN coverage TEXT",
        ] {
            sqlx::query(column).execute(&self.pool).await.ok();
        }

        // Indexes (P1-8/D7). `CREATE INDEX IF NOT EXISTS` is PostgreSQL/
        // MariaDB syntax — on MySQL it is a syntax error, and the old
        // `.ok()` swallowed it, so MySQL deployments silently ran every
        // report query as a full table scan. Plain `CREATE INDEX` errors
        // with "duplicate key name"/"already exists" when the index is
        // there, which we treat as success; anything else is logged.
        for idx in [
            "CREATE INDEX idx_scan_ts ON scan_records (timestamp)",
            "CREATE INDEX idx_scan_verdict ON scan_records (verdict)",
            "CREATE INDEX idx_scan_tenant ON scan_records (tenant)",
        ] {
            if let Err(err) = sqlx::query(idx).execute(&self.pool).await {
                let msg = err.to_string().to_ascii_lowercase();
                let already = msg.contains("already exist")
                    || msg.contains("duplicate key name")
                    || msg.contains("42p07")
                    || msg.contains("already exists");
                if !already {
                    tracing::warn!(index = idx, error = %err, "report index creation failed");
                }
            }
        }

        // Operator feedback (FP/FN labels). Written when
        // `scan.feedback_persistence` is enabled; never contains payload
        // bytes — only the scan id, label, engine and an operator note.
        // The id is client-generated (no autoincrement) so the same DDL works
        // on both PostgreSQL and MySQL, matching scan_records above.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS feedback_records (
                id VARCHAR(64) PRIMARY KEY,
                scan_id VARCHAR(64) NOT NULL,
                label VARCHAR(16) NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                engine VARCHAR(16) NOT NULL DEFAULT '',
                created_at VARCHAR(32) NOT NULL
            )",
        )
        .execute(&self.pool)
        .await
        .map_err(|e| {
            crate::Error::Other(anyhow::anyhow!("failed to create feedback table: {e}"))
        })?;
        if let Err(err) =
            sqlx::query("CREATE INDEX idx_feedback_ts ON feedback_records (created_at)")
                .execute(&self.pool)
                .await
        {
            let msg = err.to_string().to_ascii_lowercase();
            let already = msg.contains("already exist")
                || msg.contains("duplicate key name")
                || msg.contains("42p07")
                || msg.contains("already exists");
            if !already {
                tracing::warn!(error = %err, "feedback index creation failed");
            }
        }

        Ok(())
    }

    /// Insert a single scan record.
    pub async fn insert(&self, record: &ScanRecord) -> Result<()> {
        sqlx::query(
            "INSERT INTO scan_records
                (id, timestamp, source, format, verdict, score, finding_count,
                 rule_ids, cache_hit, precheck_rejected, elapsed_ms, body_size,
                 max_severity, engines, payload_hash, tenant, explain, coverage)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&record.id)
        .bind(&record.timestamp)
        .bind(&record.source)
        .bind(&record.format)
        .bind(&record.verdict)
        .bind(record.score as f64)
        .bind(record.finding_count as i64)
        .bind(&record.rule_ids)
        .bind(record.cache_hit as i64)
        .bind(record.precheck_rejected as i64)
        .bind(record.elapsed_ms as i64)
        .bind(record.body_size as i64)
        .bind(&record.max_severity)
        .bind(&record.engines)
        .bind(&record.payload_hash)
        .bind(&record.tenant)
        .bind(&record.explain)
        .bind(&record.coverage)
        .execute(&self.pool)
        .await
        .map_err(|e| crate::Error::Other(anyhow::anyhow!("failed to insert report record: {e}")))?;

        Ok(())
    }

    /// Query summary statistics.
    pub async fn summary(&self, from: &str, to: &str, tenant: &str) -> Result<ReportSummary> {
        let row = sqlx::query(
            "SELECT
                COUNT(*) as total,
                COALESCE(SUM(CASE WHEN verdict = 'clean' THEN 1 ELSE 0 END), 0) as clean,
                COALESCE(SUM(CASE WHEN verdict = 'suspicious' THEN 1 ELSE 0 END), 0) as suspicious,
                COALESCE(SUM(CASE WHEN verdict = 'malicious' THEN 1 ELSE 0 END), 0) as malicious,
                COALESCE(SUM(CASE WHEN verdict = 'error' THEN 1 ELSE 0 END), 0) as error_cnt,
                COALESCE(SUM(CASE WHEN cache_hit = 1 THEN 1 ELSE 0 END), 0) as cache_hits,
                COALESCE(SUM(CASE WHEN precheck_rejected = 1 THEN 1 ELSE 0 END), 0) as precheck_rejections,
                COALESCE(SUM(CASE WHEN format = 'xml' THEN 1 ELSE 0 END), 0) as xml_cnt,
                COALESCE(SUM(CASE WHEN format = 'hl7' THEN 1 ELSE 0 END), 0) as hl7_cnt,
                COALESCE(SUM(CASE WHEN format = 'json' THEN 1 ELSE 0 END), 0) as json_cnt,
                COALESCE(SUM(CASE WHEN format = 'unknown' THEN 1 ELSE 0 END), 0) as unknown_cnt,
                AVG(elapsed_ms) as avg_ms,
                MIN(elapsed_ms) as min_ms,
                MAX(elapsed_ms) as max_ms,
                AVG(body_size) as avg_size,
                SUM(body_size) as total_bytes
             FROM scan_records
             WHERE timestamp >= ? AND timestamp <= ? AND tenant = ? AND tenant = ?",
        )
        .bind(from)
        .bind(to)
        .bind(tenant)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| crate::Error::Other(anyhow::anyhow!("failed to query summary stats: {e}")))?;

        let total: i64 = row.get("total");
        let cache_hits: i64 = row.get("cache_hits");
        let cache_hit_rate = if total > 0 {
            cache_hits as f64 / total as f64
        } else {
            0.0
        };

        let top_rules = self.top_rules(from, to, tenant, 10).await?;
        let engines = self.engine_counts(from, to, tenant).await?;
        let latency = self.latency_stats(from, to, tenant).await?;

        Ok(ReportSummary {
            from: from.to_string(),
            to: to.to_string(),
            total_scans: total as u64,
            verdicts: VerdictCounts {
                clean: row.get::<i64, _>("clean") as u64,
                suspicious: row.get::<i64, _>("suspicious") as u64,
                malicious: row.get::<i64, _>("malicious") as u64,
                error: row.get::<i64, _>("error_cnt") as u64,
            },
            cache_hits: cache_hits as u64,
            cache_hit_rate,
            precheck_rejections: row.get::<i64, _>("precheck_rejections") as u64,
            formats: FormatCounts {
                xml: row.get::<i64, _>("xml_cnt") as u64,
                hl7: row.get::<i64, _>("hl7_cnt") as u64,
                json: row.get::<i64, _>("json_cnt") as u64,
                unknown: row.get::<i64, _>("unknown_cnt") as u64,
            },
            engines,
            top_rules,
            latency,
            avg_body_size: row.get::<Option<f64>, _>("avg_size").unwrap_or(0.0),
            total_bytes: row.get::<Option<i64>, _>("total_bytes").unwrap_or(0) as u64,
        })
    }

    /// Query the most-triggered rules.
    async fn top_rules(
        &self,
        from: &str,
        to: &str,
        tenant: &str,
        limit: usize,
    ) -> Result<Vec<RuleCount>> {
        let rows = sqlx::query(
            "SELECT rule_ids FROM scan_records
             WHERE timestamp >= ? AND timestamp <= ? AND tenant = ? AND rule_ids != ''",
        )
        .bind(from)
        .bind(to)
        .bind(tenant)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| crate::Error::Other(anyhow::anyhow!("failed to query rule stats: {e}")))?;

        let mut counts: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        for row in rows {
            let rule_ids: String = row.get("rule_ids");
            for rule_id in rule_ids.split(',') {
                let rule_id = rule_id.trim();
                if !rule_id.is_empty() {
                    *counts.entry(rule_id.to_string()).or_insert(0) += 1;
                }
            }
        }

        let mut sorted: Vec<RuleCount> = counts
            .into_iter()
            .map(|(rule_id, count)| RuleCount { rule_id, count })
            .collect();
        sorted.sort_by_key(|r| std::cmp::Reverse(r.count));
        sorted.truncate(limit);

        Ok(sorted)
    }

    /// Query engine trigger counts.
    async fn engine_counts(&self, from: &str, to: &str, tenant: &str) -> Result<EngineCounts> {
        let rows = sqlx::query(
            "SELECT rule_ids FROM scan_records
             WHERE timestamp >= ? AND timestamp <= ? AND tenant = ? AND rule_ids != ''",
        )
        .bind(from)
        .bind(to)
        .bind(tenant)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| crate::Error::Other(anyhow::anyhow!("failed to query engine stats: {e}")))?;

        let mut counts = EngineCounts::default();
        for row in rows {
            let rule_ids: String = row.get("rule_ids");
            for rule_id in rule_ids.split(',') {
                let rule_id = rule_id.trim();
                if rule_id.is_empty() {
                    continue;
                }
                if rule_id.starts_with("heuristic.") {
                    counts.heuristic += 1;
                } else if rule_id.starts_with("ai.") || rule_id.starts_with("llm.") {
                    counts.ai += 1;
                } else if rule_id.starts_with("parser.") {
                    counts.parser += 1;
                } else if rule_id.starts_with("pipeline.") {
                    counts.precheck += 1;
                } else {
                    counts.rule += 1;
                }
            }
        }

        Ok(counts)
    }

    /// Query latency percentiles.
    async fn latency_stats(&self, from: &str, to: &str, tenant: &str) -> Result<LatencyStats> {
        let rows = sqlx::query(
            "SELECT elapsed_ms FROM scan_records
             WHERE timestamp >= ? AND timestamp <= ? AND tenant = ?
             ORDER BY elapsed_ms ASC",
        )
        .bind(from)
        .bind(to)
        .bind(tenant)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| crate::Error::Other(anyhow::anyhow!("failed to query latency stats: {e}")))?;

        let values: Vec<i64> = rows.iter().map(|r| r.get("elapsed_ms")).collect();
        if values.is_empty() {
            return Ok(LatencyStats::default());
        }

        let len = values.len();
        let percentile = |p: f64| -> u64 {
            let idx = ((len as f64) * p).min((len - 1) as f64) as usize;
            values[idx] as u64
        };

        Ok(LatencyStats {
            avg_ms: values.iter().sum::<i64>() as f64 / len as f64,
            min_ms: values[0] as u64,
            max_ms: values[len - 1] as u64,
            p50_ms: percentile(0.50),
            p95_ms: percentile(0.95),
            p99_ms: percentile(0.99),
        })
    }

    /// Query trend data (hourly).
    pub async fn hourly_trend(
        &self,
        from: &str,
        to: &str,
        tenant: &str,
    ) -> Result<Vec<TrendPoint>> {
        let rows = sqlx::query(
            "SELECT
                SUBSTR(timestamp, 1, 13) as bucket,
                COUNT(*) as total,
                COALESCE(SUM(CASE WHEN verdict = 'malicious' THEN 1 ELSE 0 END), 0) as malicious,
                COALESCE(SUM(CASE WHEN verdict = 'suspicious' THEN 1 ELSE 0 END), 0) as suspicious,
                COALESCE(SUM(CASE WHEN cache_hit = 1 THEN 1 ELSE 0 END), 0) as cache_hits
             FROM scan_records
             WHERE timestamp >= ? AND timestamp <= ? AND tenant = ?
             GROUP BY bucket
             ORDER BY bucket",
        )
        .bind(from)
        .bind(to)
        .bind(tenant)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| crate::Error::Other(anyhow::anyhow!("failed to query trend data: {e}")))?;

        let mut points = Vec::new();
        for row in rows {
            points.push(TrendPoint {
                bucket: row.get("bucket"),
                total: row.get::<i64, _>("total") as u64,
                malicious: row.get::<i64, _>("malicious") as u64,
                suspicious: row.get::<i64, _>("suspicious") as u64,
                cache_hits: row.get::<i64, _>("cache_hits") as u64,
            });
        }

        Ok(points)
    }

    /// Query recent scan records.
    pub async fn recent_scans(&self, limit: usize, tenant: &str) -> Result<Vec<ScanRecord>> {
        let rows = sqlx::query(
            "SELECT * FROM scan_records WHERE tenant = ? ORDER BY timestamp DESC LIMIT ?",
        )
        .bind(tenant)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| crate::Error::Other(anyhow::anyhow!("failed to query recent records: {e}")))?;

        let mut records = Vec::new();
        for row in rows {
            records.push(ScanRecord {
                tenant: row
                    .try_get::<String, _>("tenant")
                    .unwrap_or_else(|_| "default".to_string()),
                explain: row.try_get("explain").ok(),
                coverage: row.try_get("coverage").ok(),
                id: row.get("id"),
                timestamp: row.get("timestamp"),
                source: row.get("source"),
                format: row.get("format"),
                verdict: row.get("verdict"),
                score: row.get::<f64, _>("score") as f32,
                finding_count: row.get::<i64, _>("finding_count") as usize,
                rule_ids: row.get("rule_ids"),
                cache_hit: row.get::<i64, _>("cache_hit") != 0,
                precheck_rejected: row.get::<i64, _>("precheck_rejected") != 0,
                elapsed_ms: row.get::<i64, _>("elapsed_ms") as u64,
                body_size: row.get::<i64, _>("body_size") as usize,
                max_severity: row.try_get("max_severity").unwrap_or_default(),
                engines: row.try_get("engines").unwrap_or_default(),
                payload_hash: row.try_get("payload_hash").unwrap_or_default(),
            });
        }

        Ok(records)
    }

    /// Clean up expired records.
    pub async fn cleanup(&self, retention_days: u32) -> Result<u64> {
        if retention_days == 0 {
            return Ok(0);
        }

        let cutoff = chrono::Utc::now() - chrono::Duration::days(retention_days as i64);
        let cutoff_str = cutoff.to_rfc3339();

        let result = sqlx::query("DELETE FROM scan_records WHERE timestamp < ?")
            .bind(&cutoff_str)
            .execute(&self.pool)
            .await
            .map_err(|e| {
                crate::Error::Other(anyhow::anyhow!("failed to clean up expired records: {e}"))
            })?;

        Ok(result.rows_affected())
    }

    // -----------------------------------------------------------------------
    // Feedback records (scan.feedback_persistence)
    // -----------------------------------------------------------------------

    /// Insert one feedback record durably.
    ///
    /// The row id is derived from the record's identity (scan id + label +
    /// timestamp) rather than an autoincrement, so the same DDL works across
    /// PostgreSQL and MySQL.
    pub async fn insert_feedback(&self, rec: &FeedbackRecord) -> Result<()> {
        let digest = Sha256::digest(
            format!("{}|{}|{}", rec.scan_id, rec.label.as_str(), rec.created_at).as_bytes(),
        );
        let prefix: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        let id = format!("fb-{prefix}-{}", rec.label.as_str());
        sqlx::query(
            "INSERT INTO feedback_records (id, scan_id, label, note, engine, created_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&rec.scan_id)
        .bind(rec.label.as_str())
        .bind(rec.note.as_deref().unwrap_or(""))
        .bind(
            rec.engine
                .map(|e| e.as_str().to_string())
                .unwrap_or_default(),
        )
        .bind(&rec.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            crate::Error::Other(anyhow::anyhow!("failed to insert feedback record: {e}"))
        })?;
        Ok(())
    }

    /// Most recent feedback records, newest first.
    pub async fn recent_feedback(&self, limit: usize) -> Result<Vec<FeedbackRecord>> {
        let rows = sqlx::query(
            "SELECT scan_id, label, note, engine, created_at FROM feedback_records
             ORDER BY created_at DESC LIMIT ?",
        )
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| {
            crate::Error::Other(anyhow::anyhow!("failed to query feedback records: {e}"))
        })?;

        let mut records = Vec::with_capacity(rows.len());
        for row in rows {
            let label_str: String = row.get("label");
            let Some(label) = FeedbackLabel::parse(&label_str) else {
                // A label that is not one of the two known values means the
                // row was written by something else (or corrupted). Skipping
                // it keeps the API honest instead of inventing a label.
                tracing::warn!(target: "audit", label = %label_str, "skipping feedback row with unknown label");
                continue;
            };
            let engine_str: String = row.get("engine");
            records.push(FeedbackRecord {
                scan_id: row.get("scan_id"),
                label,
                note: {
                    let note: String = row.get("note");
                    if note.is_empty() {
                        None
                    } else {
                        Some(note)
                    }
                },
                engine: Engine::parse(&engine_str),
                rule_id: None,
                provenance: None,
                created_at: row.get("created_at"),
            });
        }
        Ok(records)
    }

    /// Feedback counters: `(false_positives, false_negatives)`.
    pub async fn feedback_counts(&self) -> Result<(u64, u64)> {
        let row = sqlx::query(
            "SELECT
                COALESCE(SUM(CASE WHEN label = 'false_positive' THEN 1 ELSE 0 END), 0) as fp,
                COALESCE(SUM(CASE WHEN label = 'false_negative' THEN 1 ELSE 0 END), 0) as fn_cnt
             FROM feedback_records",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| {
            crate::Error::Other(anyhow::anyhow!("failed to count feedback records: {e}"))
        })?;
        Ok((
            row.get::<i64, _>("fp") as u64,
            row.get::<i64, _>("fn_cnt") as u64,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round-trips a feedback record through a real database: insert, read
    /// back, count. Requires a live PostgreSQL/MySQL — run explicitly with:
    ///
    /// ```text
    /// ZEPHYRSCAN_TEST_DB_URL=postgres://... cargo test --lib report::store -- --ignored
    /// ```
    ///
    /// Without the variable the test is skipped (`#[ignore]`), because the
    /// unit suite must pass on machines with no database at all. The
    /// HTTP-level behaviour around the switch (403 / 202 / 503) is covered
    /// by the non-ignored tests in `server::http`.
    #[tokio::test]
    #[ignore = "requires ZEPHYRSCAN_TEST_DB_URL pointing at a throwaway database"]
    async fn feedback_round_trips_through_database() {
        let url = match std::env::var("ZEPHYRSCAN_TEST_DB_URL") {
            Ok(u) => u,
            Err(_) => return,
        };
        let store = ReportStore::connect(&url).await.expect("connect");

        let rec = FeedbackRecord {
            scan_id: format!("scan-rt-{}", chrono::Utc::now().timestamp_micros()),
            label: FeedbackLabel::FalsePositive,
            note: Some("round-trip".into()),
            engine: Some(Engine::Rule),
            rule_id: None,
            provenance: None,
            created_at: chrono::Utc::now().to_rfc3339(),
        };
        store.insert_feedback(&rec).await.expect("insert");

        let recent = store.recent_feedback(10).await.expect("recent");
        let found = recent
            .iter()
            .find(|r| r.scan_id == rec.scan_id && r.label == FeedbackLabel::FalsePositive)
            .expect("inserted record readable back");
        assert_eq!(found.engine, Some(Engine::Rule));

        let (fp, _fn) = store.feedback_counts().await.expect("counts");
        assert!(fp >= 1, "counted at least the record just inserted");
    }
}
