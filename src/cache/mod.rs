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

use std::collections::HashMap;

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

    /// Delete entries created before `cutoff` (P1-5). Returns the number
    /// removed. Backends without time-based storage (the L1 Redis layer)
    /// expire via their own TTL and report zero.
    async fn purge_older_than(&self, _cutoff: DateTime<Utc>) -> Result<u64> {
        Ok(0)
    }

    /// Backend name for logging.
    fn name(&self) -> &str;
}

/// Multi-level cache manager.
///
/// Reads go L1 → L2; on L2 hit, backfills L1. Writes fan out to both layers.
pub struct CacheManager {
    redis: Option<Arc<dyn CacheStore>>,
    persistence: Option<Arc<dyn CacheStore>>,
    /// Per-key singleflight gates (P1-6). See [`CacheManager::singleflight_gate`].
    inflight: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl CacheManager {
    /// Build a manager from the configured layers.
    ///
    /// Either layer may be absent; a manager with both absent is a no-op.
    pub fn new(
        redis: Option<Arc<dyn CacheStore>>,
        persistence: Option<Arc<dyn CacheStore>>,
    ) -> Self {
        Self {
            redis,
            persistence,
            inflight: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Manager with no layers — every read misses, every write is a no-op.
    pub fn disabled() -> Self {
        Self::new(None, None)
    }

    /// Whether any layer is active.
    pub fn is_enabled(&self) -> bool {
        self.redis.is_some() || self.persistence.is_some()
    }

    /// Sweep the persistence layer (P1-5): rows past `retention_days` (or,
    /// for Redis, its own TTL) are deleted in bulk. Called by the hourly
    /// background task started in main; safe to call at any time — it only
    /// ever removes entries older than the cutoff.
    pub async fn purge_expired(&self, cutoff: DateTime<Utc>) -> u64 {
        let Some(db) = &self.persistence else {
            return 0;
        };
        match db.purge_older_than(cutoff).await {
            Ok(n) => {
                if n > 0 {
                    tracing::info!(backend = db.name(), removed = n, "cache sweep");
                }
                n
            }
            Err(err) => {
                tracing::warn!(backend = db.name(), error = %err, "cache sweep failed");
                0
            }
        }
    }

    /// Per-key singleflight gate (P1-6): stampede protection.
    ///
    /// When a hot key's TTL expires, every concurrent request misses and
    /// would each run the full (CPU-bound, possibly L3-deep) scan. The
    /// caller pattern is *get → gate → get again*: the first request holds
    /// the gate while scanning and populating the cache; the others wake
    /// from the gate and hit the freshly written entry.
    ///
    /// Returns `None` when no layer is enabled (nothing to protect) or the
    /// gate map is poisoned — this is a throughput optimisation, never a
    /// correctness gate. Orphaned gates (key with no holder and no waiter)
    /// are swept opportunistically on each call.
    pub async fn singleflight_gate(&self, key: &str) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        if !self.is_enabled() {
            return None;
        }
        let gate = {
            let mut map = self.inflight.lock().ok()?;
            // Sweep gates nobody holds or waits on (strong_count == 1 means
            // the map itself is the only reference).
            map.retain(|_, v| Arc::strong_count(v) > 1);
            map.entry(key.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        Some(gate.lock_owned().await)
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
                        crate::util::metrics::global()
                            .record_cache(crate::util::metrics::CacheOutcome::L1Hit);
                        return Some(entry.report);
                    }
                    tracing::warn!(
                        backend = redis.name(),
                        "L1 cache hash mismatch, ignoring entry"
                    );
                }
                Ok(None) => {}
                Err(err) => {
                    crate::util::metrics::global().record_cache_error();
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
                    crate::util::metrics::global()
                        .record_cache(crate::util::metrics::CacheOutcome::L2Hit);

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
                    crate::util::metrics::global().record_cache_error();
                    tracing::warn!(backend = db.name(), error = %err, "L2 read failed");
                }
            }
        }

        crate::util::metrics::global().record_cache(crate::util::metrics::CacheOutcome::Miss);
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
/// Hex-encode a digest (RustCrypto 0.11 dropped LowerHex on Output).
fn hex_lower(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0xf) as usize] as char);
    }
    out
}

pub fn hash_payload(body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(body);
    hex_lower(&hasher.finalize())
}

/// Build a cache key for a payload.
///
/// The key is the SHA-256 hex digest with a namespace prefix.
pub fn key_for(prefix: &str, body: &[u8]) -> String {
    key_for_hash(prefix, &hash_payload(body))
}

/// [`key_for`] for a hash the caller has already computed (P1-2: the ICAP
/// path used to run SHA-256 over the body once for the key and again for
/// the entry metadata — ~35 ms wasted per 10 MiB request).
pub fn key_for_hash(prefix: &str, payload_hash: &str) -> String {
    format!("{prefix}:scan:g{}:{payload_hash}", policy_generation())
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
    key_for_tenant_hash(prefix, tenant, &hash_payload(body))
}

/// [`key_for_tenant`] for a hash the caller has already computed.
pub fn key_for_tenant_hash(prefix: &str, tenant: &str, payload_hash: &str) -> String {
    if tenant.is_empty() || tenant == "default" {
        return key_for_hash(prefix, payload_hash);
    }
    format!(
        "{prefix}:scan:{tenant}:g{}:{payload_hash}",
        policy_generation()
    )
}

#[cfg(test)]
mod tests {
    // ── P1-6: singleflight gates ───────────────────────────────────────

    /// Positive: the gate is MUTEX-per-key — a second acquisition of the
    /// same key waits for the first to drop. This is the property the
    /// get-gate-double-check pattern relies on to collapse a stampede.
    #[tokio::test]
    async fn singleflight_gate_serializes_same_key() {
        let mgr = CacheManager::disabled(); // gates are a no-op when disabled
        assert!(mgr.singleflight_gate("k").await.is_none());

        // A manager with a (mock) layer is enabled and gates for real.
        let mgr = CacheManager::new(Some(Arc::new(MockStore::new("l1", None))), None);
        let g1 = mgr.singleflight_gate("same").await;
        assert!(g1.is_some());
        let second = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            mgr.singleflight_gate("same"),
        )
        .await;
        assert!(
            second.is_err(),
            "a second gate on the same key must WAIT while the first is held"
        );
        drop(g1);
        // After release the key is acquirable again.
        let g3 = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            mgr.singleflight_gate("same"),
        )
        .await
        .expect("gate must be acquirable after release");
        assert!(g3.is_some());
    }

    /// Positive: different keys do not contend — one slow key cannot stall
    /// unrelated traffic.
    #[tokio::test]
    async fn singleflight_gate_keys_are_independent() {
        let mgr = CacheManager::new(Some(Arc::new(MockStore::new("l1", None))), None);
        let _g1 = mgr.singleflight_gate("k1").await;
        let g2 = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            mgr.singleflight_gate("k2"),
        )
        .await
        .expect("a different key must not wait behind k1");
        assert!(g2.is_some());
    }

    // ── R6: policy generation in keys ──────────────────────────────────

    /// Serialises the tests in this module that change the process-global
    /// policy generation.
    ///
    /// `POLICY_GENERATION` is one `AtomicU64` for the whole process, and
    /// `cargo test` runs tests in parallel, so `generation_bump_changes_keys`
    /// used to bump it while other tests were deriving keys from it. Holding
    /// this lock for the duration keeps the mutation and its assertions
    /// together. Tests that only *read* a key still strip the generation before
    /// comparing, because they cannot rely on holding this lock.
    static GENERATION_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Positive: bumping the policy generation changes every cache key, so a
    /// verdict cached under the old policy cannot be served under the new
    /// one — the fix for "stale up to TTL after reload / rule hot-update".
    #[test]
    fn generation_bump_changes_keys() {
        let _guard = match GENERATION_LOCK.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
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

    /// Boundary: the same tenant and payload always produce the same key —
    /// within one policy generation.
    ///
    /// The generation is stripped before comparing, for the same reason
    /// `default_tenant_keeps_unscoped_key` above strips it: `policy_generation()`
    /// is a **process-global** counter, and `generation_bump_changes_keys`
    /// below increments it. Running the suite in parallel therefore made this
    /// test fail with `g1` against `g3` — not because key derivation is
    /// non-deterministic, but because a sibling test had bumped the counter
    /// between the two calls. The property being asserted (same inputs → same
    /// key, generation aside) is unchanged; only the shared mutable state is
    /// excluded from the comparison.
    #[test]
    fn tenant_key_is_deterministic() {
        let body = b"<root>x</root>";
        let strip = |k: String| {
            k.split_once(":g")
                .and_then(|(_, rest)| rest.split_once(':').map(|(_, hash)| hash.to_string()))
                .unwrap_or(k)
        };
        let a = key_for_tenant("z", "acme", body);
        let b = key_for_tenant("z", "acme", body);
        assert_eq!(
            strip(a.clone()),
            strip(b),
            "same tenant and payload, same key"
        );

        // And the generation that IS embedded must be the current one — the
        // stripping above must not be hiding a genuinely absent generation.
        let gen = policy_generation();
        assert!(
            a.contains(&format!(":g{gen}:")),
            "the key must embed the current policy generation {gen}, got {a}"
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
            explain: None,
            coverage: Vec::new(),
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
