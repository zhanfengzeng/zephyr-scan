//! Multi-level scan result cache.
//!
//! Read path: **Redis (L1) → Persistence store (L2) → Scan engine (L3)**.
//!
//! On an L2 hit, the entry is backfilled to L1 so the next request returns
//! from Redis. Writes fan out to both layers; write failures are logged
//! and swallowed — cache is an optimization, never a correctness dependency.
//!
//! # Hashing
//!
//! Cache keys are SHA-256 of the payload. The full hash is stored with the
//! report and verified on read, so a hash collision cannot return a verdict
//! computed for different content.

pub mod mongo;
pub mod redis;
pub mod relational;

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::pipeline::ScanReport;
use crate::Result;

/// A cached scan result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedEntry {
    /// SHA-256 of the payload. Verified on read to detect collisions.
    pub payload_hash: String,
    /// The scan report.
    pub report: ScanReport,
    /// When this entry was written.
    pub created_at: DateTime<Utc>,
}

impl CachedEntry {
    /// Build an entry for a freshly computed report.
    pub fn new(payload_hash: String, report: ScanReport) -> Self {
        Self {
            payload_hash,
            report,
            created_at: Utc::now(),
        }
    }
}

/// A cache storage backend.
#[async_trait]
pub trait CacheStore: Send + Sync {
    /// Get an entry by key. Returns `None` on miss.
    async fn get(&self, key: &str) -> Result<Option<CachedEntry>>;

    /// Store an entry.
    async fn set(&self, key: &str, entry: &CachedEntry) -> Result<()>;

    /// Backend name for logging.
    fn name(&self) -> &str;
}

/// Multi-level cache manager.
///
/// Reads go L1 → L2; on L2 hit, backfills L1. Writes fan out to both layers.
pub struct CacheManager {
    redis: Option<Arc<dyn CacheStore>>,
    persistence: Option<Arc<dyn CacheStore>>,
}

impl CacheManager {
    /// Build a manager from the configured layers.
    ///
    /// Either layer may be absent; a manager with both absent is a no-op.
    pub fn new(
        redis: Option<Arc<dyn CacheStore>>,
        persistence: Option<Arc<dyn CacheStore>>,
    ) -> Self {
        Self { redis, persistence }
    }

    /// Manager with no layers — every read misses, every write is a no-op.
    pub fn disabled() -> Self {
        Self::new(None, None)
    }

    /// Whether any layer is active.
    pub fn is_enabled(&self) -> bool {
        self.redis.is_some() || self.persistence.is_some()
    }

    /// Look up a cached report.
    ///
    /// Checks L1 then L2. On L2 hit, backfills L1. Hash mismatch is treated
    /// as a miss — the entry belongs to different content.
    pub async fn get(&self, key: &str, payload_hash: &str) -> Option<ScanReport> {
        // L1: Redis
        if let Some(redis) = &self.redis {
            match redis.get(key).await {
                Ok(Some(entry)) => {
                    if entry.payload_hash == payload_hash {
                        return Some(entry.report);
                    }
                    tracing::warn!(
                        backend = redis.name(),
                        "L1 cache hash mismatch, ignoring entry"
                    );
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(backend = redis.name(), error = %err, "L1 read failed");
                }
            }
        }

        // L2: Persistence
        if let Some(db) = &self.persistence {
            match db.get(key).await {
                Ok(Some(entry)) => {
                    if entry.payload_hash != payload_hash {
                        tracing::warn!(
                            backend = db.name(),
                            "L2 cache hash mismatch, ignoring entry"
                        );
                        return None;
                    }

                    // Backfill L1 so the next request returns from Redis.
                    if let Some(redis) = &self.redis {
                        if let Err(err) = redis.set(key, &entry).await {
                            tracing::warn!(
                                backend = redis.name(),
                                error = %err,
                                "L1 backfill failed"
                            );
                        }
                    }

                    return Some(entry.report);
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(backend = db.name(), error = %err, "L2 read failed");
                }
            }
        }

        None
    }

    /// Store a report in every layer.
    ///
    /// Failures are logged and swallowed — a cache write must never fail a scan.
    pub async fn set(&self, key: &str, entry: &CachedEntry) {
        if let Some(redis) = &self.redis {
            if let Err(err) = redis.set(key, entry).await {
                tracing::warn!(backend = redis.name(), error = %err, "L1 write failed");
            }
        }

        if let Some(db) = &self.persistence {
            if let Err(err) = db.set(key, entry).await {
                tracing::warn!(backend = db.name(), error = %err, "L2 write failed");
            }
        }
    }
}

/// Compute SHA-256 of the payload, hex-encoded.
pub fn hash_payload(body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(body);
    format!("{:x}", hasher.finalize())
}

/// Build a cache key for a payload.
///
/// The key is the SHA-256 hex digest with a namespace prefix.
pub fn key_for(prefix: &str, body: &[u8]) -> String {
    format!(
        "{prefix}:scan:g{}:{}",
        policy_generation(),
        hash_payload(body)
    )
}

/// Process-global policy generation.
///
/// Bumped whenever anything that changes verdicts swaps at runtime — a
/// config reload or a rule-set hot update. Cache keys embed it, so a verdict
/// computed under the old policy stops being served the moment the new one
/// is live; previously a cached verdict could outlive its policy by the full
/// TTL (an hour by default) after a threshold change or rule update.
static POLICY_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// The current policy generation (embedded in every cache key).
pub fn policy_generation() -> u64 {
    POLICY_GENERATION.load(std::sync::atomic::Ordering::Relaxed)
}

/// Invalidate every cached verdict: bumps the generation embedded in cache
/// keys. Called by the config reloader and the rule hot-reload path.
pub fn bump_policy_generation() {
    POLICY_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Build a cache key scoped to a tenant.
///
/// Verdicts are a function of the payload **and the policy applied to it**.
/// Two tenants with different block thresholds, exception prefixes or
/// allowed types must never share a cached verdict, so the tenant label is
/// part of the key. Without this, a payload scanned under a permissive
/// tenant's policy would be served from cache to a strict tenant — a real
/// isolation break, not a theoretical one.
///
/// The default tenant keeps the historical un-scoped key, so enabling
/// tenancy does not invalidate an existing cache for deployments that serve a
/// single policy.
pub fn key_for_tenant(prefix: &str, tenant: &str, body: &[u8]) -> String {
    if tenant.is_empty() || tenant == "default" {
        return key_for(prefix, body);
    }
    format!(
        "{prefix}:scan:{tenant}:g{}:{}",
        policy_generation(),
        hash_payload(body)
    )
}

#[cfg(test)]
mod tests {
    // ── R6: policy generation in keys ──────────────────────────────────

    /// Positive: bumping the policy generation changes every cache key, so a
    /// verdict cached under the old policy cannot be served under the new
    /// one — the fix for "stale up to TTL after reload / rule hot-update".
    #[test]
    fn generation_bump_changes_keys() {
        let a = key_for_tenant("zc", "t1", b"payload");
        bump_policy_generation();
        let b = key_for_tenant("zc", "t1", b"payload");
        assert_ne!(a, b, "keys must rotate with the policy generation");
        // And the payload hash is still in there — same generation, same key.
        bump_policy_generation();
        let c1 = key_for_tenant("zc", "t1", b"payload");
        let c2 = key_for_tenant("zc", "t1", b"payload");
        assert_eq!(c1, c2);
    }

    use super::*;
    use crate::pipeline::{ScanReport, Verdict};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Positive: a tenant-scoped key differs from the un-scoped one and
    /// between tenants, so verdicts cannot be shared across policies.
    #[test]
    fn tenant_keys_are_isolated() {
        let body = b"<root>x</root>";
        let a = key_for_tenant("z", "acme", body);
        let b = key_for_tenant("z", "widgets", body);
        assert_ne!(a, b, "different tenants must not share a cache key");
        assert_ne!(
            a,
            key_for("z", body),
            "tenant key must differ from unscoped"
        );
    }

    /// Boundary: the default tenant keeps the historical un-scoped key, so
    /// enabling tenancy does not invalidate an existing single-policy cache.
    #[test]
    fn default_tenant_keeps_unscoped_key() {
        // Compare the post-generation suffix: the policy generation is a
        // process global that sibling tests bump concurrently, so including
        // it verbatim would make this test racy rather than wrong.
        let body = b"<root>x</root>";
        let strip = |k: String| {
            // "z:scan:g<digits>:<hash>" -> "<hash>"
            k.split_once(":g")
                .and_then(|(_, rest)| rest.split_once(':').map(|(_, hash)| hash.to_string()))
                .unwrap_or(k)
        };
        assert_eq!(
            strip(key_for_tenant("z", "default", body)),
            strip(key_for("z", body))
        );
        assert_eq!(
            strip(key_for_tenant("z", "", body)),
            strip(key_for("z", body))
        );
    }

    /// Boundary: the same tenant and payload always produce the same key.
    #[test]
    fn tenant_key_is_deterministic() {
        let body = b"<root>x</root>";
        assert_eq!(
            key_for_tenant("z", "acme", body),
            key_for_tenant("z", "acme", body)
        );
    }

    fn report() -> ScanReport {
        ScanReport {
            id: "test".into(),
            verdict: Verdict::Clean,
            score: 0.0,
            findings: Vec::new(),
            elapsed_ms: 0,
            cached: false,
            action: crate::pipeline::Action::Allow,
            shadowed: false,
        }
    }

    /// Store that counts calls and returns a fixed entry.
    struct MockStore {
        name: &'static str,
        entry: Option<CachedEntry>,
        gets: AtomicUsize,
        sets: AtomicUsize,
    }

    impl MockStore {
        fn new(name: &'static str, entry: Option<CachedEntry>) -> Self {
            Self {
                name,
                entry,
                gets: AtomicUsize::new(0),
                sets: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl CacheStore for MockStore {
        async fn get(&self, _key: &str) -> Result<Option<CachedEntry>> {
            self.gets.fetch_add(1, Ordering::Relaxed);
            Ok(self.entry.clone())
        }

        async fn set(&self, _key: &str, _entry: &CachedEntry) -> Result<()> {
            self.sets.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn name(&self) -> &str {
            self.name
        }
    }

    #[test]
    fn hash_is_stable() {
        assert_eq!(hash_payload(b"hello"), hash_payload(b"hello"));
        assert_ne!(hash_payload(b"hello"), hash_payload(b"world"));
    }

    #[test]
    fn hash_is_sha256_length() {
        // SHA-256 hex is 64 characters.
        assert_eq!(hash_payload(b"test").len(), 64);
    }

    #[test]
    fn key_is_prefixed() {
        let key = key_for("zephyr", b"payload");
        assert!(key.starts_with("zephyr:scan:"));
    }

    #[tokio::test]
    async fn disabled_manager_always_misses() {
        let manager = CacheManager::disabled();
        assert!(!manager.is_enabled());
        assert!(manager.get("k", "hash").await.is_none());
    }

    #[tokio::test]
    async fn l1_hit_short_circuits() {
        let entry = CachedEntry::new("hash".into(), report());
        let redis = Arc::new(MockStore::new("redis", Some(entry)));
        let db = Arc::new(MockStore::new("db", None));

        let manager = CacheManager::new(Some(redis.clone()), Some(db.clone()));
        let result = manager.get("k", "hash").await;

        assert!(result.is_some());
        assert_eq!(redis.gets.load(Ordering::Relaxed), 1);
        // L2 should not be queried on an L1 hit.
        assert_eq!(db.gets.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn l2_hit_backfills_l1() {
        let entry = CachedEntry::new("hash".into(), report());
        let redis = Arc::new(MockStore::new("redis", None));
        let db = Arc::new(MockStore::new("db", Some(entry)));

        let manager = CacheManager::new(Some(redis.clone()), Some(db.clone()));
        let result = manager.get("k", "hash").await;

        assert!(result.is_some());
        assert_eq!(db.gets.load(Ordering::Relaxed), 1);
        // L1 should be backfilled.
        assert_eq!(redis.sets.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn hash_mismatch_is_a_miss() {
        let entry = CachedEntry::new("other-hash".into(), report());
        let redis = Arc::new(MockStore::new("redis", Some(entry)));

        let manager = CacheManager::new(Some(redis), None);
        assert!(manager.get("k", "expected-hash").await.is_none());
    }

    #[tokio::test]
    async fn set_fans_out_to_all_layers() {
        let redis = Arc::new(MockStore::new("redis", None));
        let db = Arc::new(MockStore::new("db", None));

        let manager = CacheManager::new(Some(redis.clone()), Some(db.clone()));
        let entry = CachedEntry::new("hash".into(), report());
        manager.set("k", &entry).await;

        assert_eq!(redis.sets.load(Ordering::Relaxed), 1);
        assert_eq!(db.sets.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn miss_in_both_layers() {
        let redis = Arc::new(MockStore::new("redis", None));
        let db = Arc::new(MockStore::new("db", None));

        let manager = CacheManager::new(Some(redis), Some(db));
        assert!(manager.get("k", "hash").await.is_none());
    }
}
