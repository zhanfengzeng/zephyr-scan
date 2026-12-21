//! Redis cache store (L1).

use async_trait::async_trait;
use redis::aio::ConnectionManager;
use redis::AsyncCommands;

use crate::cache::{CacheStore, CachedEntry};
use crate::config::RedisConfig;
use crate::{Error, Result};

/// Redis-backed cache store.
pub struct RedisStore {
    conn: ConnectionManager,
    ttl_secs: u64,
}

impl RedisStore {
    /// Connect to Redis and verify the connection is usable.
    pub async fn connect(cfg: &RedisConfig) -> Result<Self> {
        let client = redis::Client::open(cfg.url.as_str())
            .map_err(|e| Error::Cache(format!("invalid redis url: {e}")))?;

        let mut conn = client
            .get_connection_manager()
            .await
            .map_err(|e| Error::Cache(format!("redis connection failed: {e}")))?;

        // Round-trip a PING so a misconfigured URL fails at startup
        // rather than on the first scan.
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

#[async_trait]
impl CacheStore for RedisStore {
    async fn get(&self, key: &str) -> Result<Option<CachedEntry>> {
        let mut conn = self.conn.clone();
        let raw: Option<String> = conn
            .get(key)
            .await
            .map_err(|e| Error::Cache(format!("redis get failed: {e}")))?;

        match raw {
            Some(json) => {
                let entry: CachedEntry = serde_json::from_str(&json)
                    .map_err(|e| Error::Cache(format!("corrupt cache entry: {e}")))?;
                Ok(Some(entry))
            }
            None => Ok(None),
        }
    }

    async fn set(&self, key: &str, entry: &CachedEntry) -> Result<()> {
        let json = serde_json::to_string(entry)
            .map_err(|e| Error::Cache(format!("entry serialization failed: {e}")))?;

        let mut conn = self.conn.clone();
        conn.set_ex::<_, _, ()>(key, json, self.ttl_secs)
            .await
            .map_err(|e| Error::Cache(format!("redis set failed: {e}")))?;

        Ok(())
    }

    fn name(&self) -> &str {
        "redis"
    }
}
