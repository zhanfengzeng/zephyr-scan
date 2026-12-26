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
        conn.set_ex::<_, _, ()>(key, json, jittered_ttl(self.ttl_secs))
            .await
            .map_err(|e| Error::Cache(format!("redis set failed: {e}")))?;

        Ok(())
    }

    fn name(&self) -> &str {
        "redis"
    }
}

/// TTL with ±10% jitter (P1-6).
///
/// A fixed TTL makes every key written in one burst expire in the same
/// instant — the cache empties for a flood of concurrent misses (a
/// stampede) instead of draining gradually. Jitter spreads the expiries;
/// ±10% keeps the operator's configured horizon honest. The CSDRNG is
/// already a dependency (task ids); fall back to the unjittered value if
/// it is unavailable, since jitter is an optimisation, not a guarantee.
fn jittered_ttl(ttl_secs: u64) -> u64 {
    if ttl_secs == 0 {
        return 0;
    }
    let mut buf = [0u8; 8];
    if getrandom::fill(&mut buf).is_err() {
        return ttl_secs;
    }
    // Factor in per-mille on [900, 1100) — a uniform ±10% band.
    let r = u64::from_be_bytes(buf) % 200;
    // Never round a positive TTL down to 0 — SET EX 0 is invalid.
    ((ttl_secs * (900 + r)) / 1_000).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Positive (P1-6): jitter stays within ±10% of the configured TTL and
    /// respects the floor, so the operator's horizon stays honest.
    #[test]
    fn jittered_ttl_stays_within_band() {
        for ttl in [60u64, 3600, 86_400] {
            for _ in 0..50 {
                let j = jittered_ttl(ttl);
                let lo = ttl * 9 / 10;
                let hi = ttl * 11 / 10 + 1;
                assert!(
                    j >= lo && j < hi,
                    "jitter {j} outside [{lo}, {hi}) for ttl {ttl}"
                );
            }
        }
    }

    /// Boundary (P1-6): zero TTL stays zero (the caller treats it as "no
    /// expiry"), and a 1-second TTL never rounds down to 0.
    #[test]
    fn jittered_ttl_boundaries() {
        assert_eq!(jittered_ttl(0), 0);
        assert!(jittered_ttl(1) >= 1);
    }
}
