//! Redis-backed result cache.

use redis::aio::ConnectionManager;
use redis::AsyncCommands;

use crate::cache::{Cache, CacheFuture};
use crate::config::CacheConfig;
use crate::pipeline::ScanReport;
use crate::{Error, Result};

/// A Redis connection pool wrapper.
pub struct RedisCache {
    conn: ConnectionManager,
    ttl_secs: u64,
}

impl RedisCache {
    /// Connect to Redis and verify the connection is usable.
    pub async fn connect(cfg: &CacheConfig) -> Result<Self> {
        let client = redis::Client::open(cfg.url.as_str())
            .map_err(|e| Error::Cache(format!("invalid redis url: {e}")))?;

        let mut conn = client
            .get_connection_manager()
            .await
            .map_err(|e| Error::Cache(format!("redis connect failed: {e}")))?;

        // Round-trip a PING so a misconfigured URL fails at startup rather
        // than on the first scan.
        let _: String = redis::cmd("PING")
            .query_async(&mut conn)
            .await
            .map_err(|e| Error::Cache(format!("redis ping failed: {e}")))?;

        Ok(Self {
            conn,
            ttl_secs: cfg.ttl_secs,
        })
    }
}

impl Cache for RedisCache {
    fn get<'a>(&'a self, key: &'a str) -> CacheFuture<'a, Option<ScanReport>> {
        Box::pin(async move {
            let mut conn = self.conn.clone();
            let raw: Option<String> = conn
                .get(key)
                .await
                .map_err(|e| Error::Cache(format!("redis get failed: {e}")))?;

            match raw {
                Some(json) => {
                    let mut report: ScanReport = serde_json::from_str(&json)
                        .map_err(|e| Error::Cache(format!("cached report is corrupt: {e}")))?;
                    report.cached = true;
                    Ok(Some(report))
                }
                None => Ok(None),
            }
        })
    }

    fn set<'a>(&'a self, key: &'a str, report: &'a ScanReport) -> CacheFuture<'a, ()> {
        Box::pin(async move {
            let json = serde_json::to_string(report)
                .map_err(|e| Error::Cache(format!("serialize report failed: {e}")))?;

            let mut conn = self.conn.clone();
            conn.set_ex::<_, _, ()>(key, json, self.ttl_secs)
                .await
                .map_err(|e| Error::Cache(format!("redis set failed: {e}")))?;

            Ok(())
        })
    }
}
