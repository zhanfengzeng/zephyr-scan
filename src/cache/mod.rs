//! Scan-result caching.
//!
//! Caching is keyed on a hash of the payload, so identical content is scanned
//! once per TTL window. The cache is strictly an optimization: **any cache
//! error degrades to a fresh scan**, never to a wrong verdict.

pub mod redis_cache;

use bytes::Bytes;

use crate::config::CacheConfig;
use crate::pipeline::ScanReport;

pub use self::future::CacheFuture;

/// A boxed future, used so [`Cache`] stays object-safe without pulling in
/// the `async_trait` macro crate.
pub mod future {
    use std::future::Future;
    use std::pin::Pin;

    pub type CacheFuture<'a, T> = Pin<Box<dyn Future<Output = crate::Result<T>> + Send + 'a>>;
}

/// A cache backend.
///
/// Implementations must be `Send + Sync` and must never panic.
pub trait Cache: Send + Sync {
    /// Look up a previously computed report.
    fn get<'a>(&'a self, key: &'a str) -> CacheFuture<'a, Option<ScanReport>>;

    /// Store a report. Failures are logged and swallowed by the caller.
    fn set<'a>(&'a self, key: &'a str, report: &'a ScanReport) -> CacheFuture<'a, ()>;
}

/// The do-nothing cache used when caching is disabled.
#[derive(Debug, Default)]
pub struct NullCache;

impl Cache for NullCache {
    fn get<'a>(&'a self, _key: &'a str) -> CacheFuture<'a, Option<ScanReport>> {
        Box::pin(async { Ok(None) })
    }

    fn set<'a>(&'a self, _key: &'a str, _report: &'a ScanReport) -> CacheFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

/// Build the cache backend selected by configuration.
pub async fn build(cfg: &CacheConfig) -> std::sync::Arc<dyn Cache> {
    if !cfg.enabled {
        tracing::info!("result cache disabled");
        return std::sync::Arc::new(NullCache);
    }

    match redis_cache::RedisCache::connect(cfg).await {
        Ok(cache) => {
            tracing::info!(url = %cfg.url, "redis result cache connected");
            std::sync::Arc::new(cache)
        }
        Err(err) => {
            // Fail open on the *cache*, not on the scan: losing the cache
            // costs performance, not correctness.
            tracing::warn!(error = %err, "redis unavailable; continuing without cache");
            std::sync::Arc::new(NullCache)
        }
    }
}

/// Derive a cache key from payload bytes.
///
/// Uses a stable FNV-1a hash so the key is reproducible across restarts and
/// processes. Collisions are possible in principle; the consequence is a
/// stale verdict for a different payload, so the TTL is kept short.
pub fn key_for(prefix: &str, body: &Bytes) -> String {
    format!("{prefix}:scan:{:016x}", fnv1a(body))
}

fn fnv1a(bytes: &[u8]) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;

    let mut hash = OFFSET;
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_cache_always_misses() {
        let cache = NullCache;
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            assert!(cache.get("k").await.unwrap().is_none());
        });
    }

    #[test]
    fn key_is_stable_and_prefixed() {
        let body = Bytes::from_static(b"hello");
        let a = key_for("zephyr", &body);
        let b = key_for("zephyr", &body);
        assert_eq!(a, b);
        assert!(a.starts_with("zephyr:scan:"));
    }

    #[test]
    fn different_bodies_give_different_keys() {
        let a = key_for("z", &Bytes::from_static(b"aaa"));
        let b = key_for("z", &Bytes::from_static(b"bbb"));
        assert_ne!(a, b);
    }

    #[test]
    fn fnv1a_matches_known_vector() {
        // FNV-1a("") == offset basis
        assert_eq!(fnv1a(b""), 0xcbf2_9ce4_8422_2325);
    }
}
