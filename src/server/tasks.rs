//! Asynchronous scan task registry.
//!
//! The synchronous `/api/v1/scan` endpoint returns a verdict inline. For large
//! payloads or slow L3 (sandbox/LLM) analysis, callers instead submit a task
//! and poll its status:
//!
//! | Method | Path | Purpose |
//! |---|---|---|
//! | POST | `/api/v1/scan/async` | Submit a payload, returns a task id |
//! | GET | `/api/v1/scan/async/{id}` | Query task status and (when done) result |
//!
//! # Deduplication
//!
//! Identical payloads are not re-scanned: the task runner consults the
//! multi-level cache first (keyed by payload SHA-256) and reuses a cached
//! report when present. This satisfies "results are not re-scanned".
//!
//! # Tenancy
//!
//! A task belongs to the tenant that submitted it: the cache key is
//! tenant-scoped (a permissive tenant's verdict must not be served to a
//! strict one) and the status endpoint only answers the owning tenant —
//! an unknown id and someone else's id are indistinguishable (404).
//!
//! # Callbacks
//!
//! If the submitter supplies a `callback_url`, the finished result is POSTed
//! there as JSON. The callback channel is **off by default** and, when
//! enabled, restricted to an allowlist of host suffixes — it is otherwise an
//! SSRF and report-exfiltration channel into the caller's choice of network
//! destination. Requests may carry an HMAC-SHA256 signature header
//! (`X-ZephyrScan-Signature`) when a key is configured. Delivery is
//! best-effort, happens after the task is already complete, and never
//! affects the task's own state.
//!
//! # Retention
//!
//! Completed tasks are retained for `task_retention` then evicted on access
//! (and periodically). The registry is process-local and bounded.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::config::ScanConfig;
use crate::pipeline::{self, ScanReport, ScanRequest, Source};
use crate::server::AppState;

/// Lifecycle state of an asynchronous scan task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[allow(clippy::large_enum_variant)] // design choice
pub enum TaskStatus {
    /// Accepted, not yet started.
    Pending,
    /// Currently executing.
    Running,
    /// Finished successfully — `report` is populated.
    Completed,
    /// Finished with a terminal error — `error` is populated.
    Failed,
}

/// A single asynchronous scan task.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Task {
    pub id: String,
    /// Tenant that submitted the task; status reads are scoped to it.
    pub tenant: String,
    pub status: TaskStatus,
    /// The scan result, present once the task completes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report: Option<ScanReport>,
    /// Error message, present when the task fails.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// When the task was accepted (RFC 3339).
    pub created_at: String,
    /// When the task finished (RFC 3339), if it has.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
}

/// Submit request body for `/api/v1/scan/async`.
#[derive(Debug, Deserialize)]
pub struct AsyncScanRequest {
    /// Raw payload bytes, base64-encoded.
    #[serde(default)]
    pub body_b64: String,
    /// Optional caller-declared content type.
    #[serde(default)]
    pub content_type: Option<String>,
    /// Optional URL to POST the result to on completion.
    #[serde(default)]
    pub callback_url: Option<String>,
}

/// Submit request body for `/api/v1/scan/batch`.
#[derive(Debug, Deserialize)]
pub struct BatchScanRequest {
    /// One or more payloads to scan.
    pub items: Vec<BatchItem>,
}

/// A single item in a batch scan request.
#[derive(Debug, Deserialize)]
pub struct BatchItem {
    #[serde(default)]
    pub body_b64: String,
    #[serde(default)]
    pub content_type: Option<String>,
}

/// Result of one item in a batch scan.
#[derive(Debug, Serialize)]
pub struct BatchResult {
    /// Index of the item in the request.
    pub index: usize,
    /// The scan report, or an error string if the item could not be scanned.
    pub result: BatchOutcome,
}

/// Outcome of a single batch item.
#[derive(Debug, Serialize)]
#[serde(rename_all = "lowercase")]
#[allow(clippy::large_enum_variant)] // Report variant carries a full ScanReport by design
pub enum BatchOutcome {
    Report(ScanReport),
    Error(String),
}

/// Asynchronous task registry.
///
/// Holds the in-process map, and optionally an external backend shared between
/// replicas. Every method works against both: writes go to the map first — so
/// this replica can always answer for tasks it accepted — and then to the
/// backend; reads consult the map and fall back to the backend.
#[derive(Clone)]
pub struct TaskStore {
    inner: Arc<RwLock<HashMap<String, StoredTask>>>,
    /// How long finished tasks are retained before eviction.
    retention: Duration,
    /// Shared backend, when configured. `None` means this process is the only
    /// holder of task state — correct for a single instance, and the reason
    /// [`TaskStore::is_shared`] exists so an operator can see which they have.
    backend: Option<Arc<dyn crate::server::task_store::TaskBackend>>,
    /// Write/read failures, so a broken external store is visible rather than
    /// showing up as mysterious 404s.
    stats: Arc<crate::server::task_store::TaskStoreStats>,
}

struct StoredTask {
    task: Task,
    created: Instant,
}

/// Maximum number of tasks retained in memory; the oldest are evicted past this.
///
/// Only bounds the local map. With a shared backend the bound is the Redis key
/// TTL, which is the right place for it — the replica that would evict may
/// never receive the request.
const MAX_TASKS: usize = 10_000;

/// Maximum number of items accepted in a single batch scan request.
pub const MAX_BATCH_ITEMS: usize = 100;

impl TaskStore {
    /// A process-local store. No external dependencies.
    pub fn new(retention: Duration) -> Self {
        Self::with_backend(retention, None)
    }

    /// A store that also writes through to `backend`.
    pub fn with_backend(
        retention: Duration,
        backend: Option<Arc<dyn crate::server::task_store::TaskBackend>>,
    ) -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
            retention,
            backend,
            stats: Arc::new(crate::server::task_store::TaskStoreStats::default()),
        }
    }

    /// Which backend is in use, for logs and `/api/v1/status`.
    pub fn backend_name(&self) -> &str {
        match &self.backend {
            Some(b) => b.name(),
            None => "memory",
        }
    }

    /// True when task state is shared between replicas and survives a restart.
    pub fn is_shared(&self) -> bool {
        self.backend
            .as_ref()
            .map(|b| b.is_shared())
            .unwrap_or(false)
    }

    /// `(write_errors, read_errors, evicted)`.
    pub fn stats(&self) -> (u64, u64, u64) {
        self.stats.snapshot()
    }

    /// Write through to the external backend, if there is one.
    ///
    /// A failure here is logged at ERROR and counted, **not** swallowed the way
    /// a cache write failure is. The difference matters: a lost cache write
    /// costs one re-scan, while a lost task write means a caller who was told
    /// `202 Accepted` will poll an id nothing knows about.
    async fn write_through(&self, task: &Task) {
        let Some(backend) = &self.backend else { return };
        if let Err(err) = backend.put(task).await {
            self.stats.record_write_error();
            crate::util::metrics::global().record_task_store_error();
            tracing::error!(
                error = %err,
                task_id = %task.id,
                backend = backend.name(),
                "failed to persist task state; a caller polling this id may get 404 \
                 (the scan itself is unaffected)"
            );
        }
    }

    /// Register a task in the `pending` state and return its id.
    pub async fn register(&self, id: String, tenant: String) -> Task {
        let task = Task {
            id: id.clone(),
            tenant,
            status: TaskStatus::Pending,
            report: None,
            error: None,
            created_at: chrono::Utc::now().to_rfc3339(),
            finished_at: None,
        };
        // Amortised retention sweep (P1-8) — see sweep_expired.
        self.sweep_expired().await;

        {
            let mut guard = self.inner.write().await;
            // Evict the oldest if we are over the cap. Only relevant for the
            // in-memory map; a shared store relies on the key TTL.
            if guard.len() >= MAX_TASKS {
                if let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, t)| t.created)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest);
                    self.stats.record_eviction();
                }
            }
            guard.insert(
                id,
                StoredTask {
                    task: task.clone(),
                    created: Instant::now(),
                },
            );
        }
        self.write_through(&task).await;
        task
    }

    /// Mark a task as running.
    pub async fn mark_running(&self, id: &str) {
        self.update(id, |t| t.status = TaskStatus::Running).await;
    }

    /// Store the finished report and mark the task completed.
    pub async fn complete(&self, id: &str, report: ScanReport) {
        self.update(id, |t| {
            t.status = TaskStatus::Completed;
            t.report = Some(report.clone());
            t.finished_at = Some(chrono::Utc::now().to_rfc3339());
        })
        .await;
    }

    /// Mark a task failed.
    pub async fn fail(&self, id: &str, error: String) {
        self.update(id, |t| {
            t.status = TaskStatus::Failed;
            t.error = Some(error.clone());
            t.finished_at = Some(chrono::Utc::now().to_rfc3339());
        })
        .await;
    }

    /// Apply a change to a task and persist it.
    ///
    /// The closure runs exactly once, wherever the record is found. `FnOnce`
    /// cannot be used in two branches of a `match` — the compiler is right that
    /// it would be consumed twice — so the record is located first and the
    /// change applied once afterwards.
    async fn update(&self, id: &str, f: impl FnOnce(&mut Task)) {
        let found = {
            let guard = self.inner.read().await;
            guard.get(id).map(|stored| stored.task.clone())
        };
        // Not in this replica's map. With a shared backend the task is
        // perfectly real — it was submitted elsewhere, or the map was rebuilt —
        // so it is read back rather than the update being dropped, which would
        // leave a caller polling a task stuck at `running` forever.
        let found = match found {
            Some(task) => Some(task),
            None if self.backend.is_some() => self.get(id).await,
            None => None,
        };

        let Some(mut task) = found else {
            tracing::warn!(
                task_id = %id,
                "task state was lost before it could be updated; the result cannot be \
                 reported to the caller"
            );
            return;
        };

        f(&mut task);

        // Keep the local map in step, so this replica answers correctly for its
        // own tasks even if the external store is briefly unavailable.
        {
            let mut guard = self.inner.write().await;
            guard.insert(
                task.id.clone(),
                StoredTask {
                    task: task.clone(),
                    created: Instant::now(),
                },
            );
        }
        self.write_through(&task).await;
    }

    /// Look up a task by id. Returns `None` if unknown or expired.
    ///
    /// Takes the READ lock and no more (P1-8): status polling (typically
    /// once a second per client) used to take the write lock and run a
    /// full-table `retain` on every lookup, serialising every poller
    /// against the background `complete`/`fail` writes on the same lock.
    /// Retention is still enforced — expired entries are filtered here and
    /// swept in bulk by [`TaskStore::sweep_expired`] on the register path.
    ///
    /// The local map is consulted first and the shared backend second. An id
    /// that could never have been issued is rejected before it is used to build
    /// a backend key.
    pub async fn get(&self, id: &str) -> Option<Task> {
        if !crate::server::task_store::is_valid_task_id(id) {
            return None;
        }

        {
            let guard = self.inner.read().await;
            let retention = self.retention;
            if let Some(stored) = guard.get(id) {
                if stored.task.finished_at.is_none() || stored.created.elapsed() <= retention {
                    return Some(stored.task.clone());
                }
            }
        }

        let backend = self.backend.as_ref()?;
        match backend.get(id).await {
            Ok(Some(task)) => {
                // Cache it locally so a caller polling repeatedly does not pay a
                // network round-trip every time. `created` is reset to now,
                // which only affects local eviction — the backend's TTL is the
                // authoritative expiry.
                let mut guard = self.inner.write().await;
                guard.insert(
                    task.id.clone(),
                    StoredTask {
                        task: task.clone(),
                        created: Instant::now(),
                    },
                );
                Some(task)
            }
            Ok(None) => None,
            Err(err) => {
                self.stats.record_read_error();
                crate::util::metrics::global().record_task_store_error();
                tracing::error!(
                    error = %err,
                    task_id = %id,
                    backend = backend.name(),
                    "task store lookup failed; this is an infrastructure error, not a \
                     missing task"
                );
                None
            }
        }
    }

    /// Drop expired finished tasks in one pass (P1-8). Called from
    /// `register` so the sweep amortises across creations instead of
    /// running on every read.
    async fn sweep_expired(&self) {
        // Cheap pre-check under the read lock: nothing to do in the common
        // case of an all-pending registry.
        {
            let guard = self.inner.read().await;
            let retention = self.retention;
            let any_expired = guard
                .values()
                .any(|t| t.task.finished_at.is_some() && t.created.elapsed() > retention);
            if !any_expired {
                return;
            }
        }
        let mut guard = self.inner.write().await;
        let retention = self.retention;
        guard.retain(|_, t| {
            let expired = t.task.finished_at.is_some() && t.created.elapsed() > retention;
            !expired
        });
    }

    /// Look up a task by id for a tenant.
    ///
    /// `None` for unknown ids AND for another tenant's task — a mismatch is
    /// indistinguishable from absence, so the endpoint cannot be used to
    /// probe which task ids exist across tenants.
    pub async fn get_for_tenant(&self, id: &str, tenant: &str) -> Option<Task> {
        self.get(id).await.filter(|t| t.tenant == tenant)
    }

    /// Number of tasks currently retained (for tests/diagnostics).
    pub async fn len(&self) -> usize {
        self.inner.read().await.len()
    }

    /// Whether no tasks are retained.
    ///
    /// Present because a public `len` without `is_empty` is an API wart: it
    /// forces clippy's `len_without_is_empty` and leaves callers writing
    /// `len() == 0`.
    pub async fn is_empty(&self) -> bool {
        self.inner.read().await.is_empty()
    }
}

/// Submit a payload for asynchronous scanning and return the task id.
///
/// The scan runs on a background task: it consults the cache first (dedup),
/// scans if needed, stores the result, and fires the optional callback.
pub async fn submit(
    store: &TaskStore,
    state: &AppState,
    cfg: &Arc<ScanConfig>,
    tenant: &str,
    req: AsyncScanRequest,
) -> String {
    let id = pipeline::new_id();
    store.register(id.clone(), tenant.to_string()).await;

    let task_id = id.clone();
    let store = store.clone();
    let state = state.clone();
    let cfg = cfg.clone();
    let tenant = tenant.to_string();

    tokio::spawn(async move {
        store.mark_running(&task_id).await;

        let body = match decode_b64(&req.body_b64) {
            Some(b) => b,
            None => {
                store.fail(&task_id, "invalid base64 body".into()).await;
                return;
            }
        };

        // Async tasks exist for the slow path: this is the documented home
        // of L3 (sandbox/LLM) analysis, so the deep path runs when either
        // layer is enabled. Batch stays on the fast path by design.
        match scan_one(
            &state,
            &cfg,
            &tenant,
            body,
            req.content_type,
            ScanMode::Deep,
        )
        .await
        {
            Ok(report) => {
                // Complete FIRST: a slow or hanging callback must never
                // delay the task's own status polling.
                store.complete(&task_id, report.clone()).await;
                if let Some(url) = &req.callback_url {
                    fire_callback(url, &report, &state).await;
                }
            }
            Err(err) => {
                store.fail(&task_id, err).await;
            }
        }
    });

    id
}

/// Which pipeline depth a scan runs at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    /// L1 + L2 only (the batch endpoint: bulk throughput).
    Fast,
    /// L1 + L2 + L3 when either L3 layer is enabled (the async endpoint,
    /// whose documented purpose is hosting the slow analysis).
    Deep,
}

/// Shared HTTP client for async-scan callbacks (P3-6).
fn callback_client() -> &'static reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(reqwest::Client::new)
}

/// Scan a single payload, consulting the cache first so identical payloads are
/// not re-scanned.
///
/// The cache key is **tenant-scoped**: without it, a verdict cached for a
/// permissive tenant would be served to a strict one (and vice versa).
/// Every scan — async or batch — is recorded through [`AppState::record_scan`]
/// so these channels stay in metrics, reports, SIEM and SLO like the
/// synchronous path.
pub async fn scan_one(
    state: &AppState,
    cfg: &ScanConfig,
    tenant: &str,
    body: Vec<u8>,
    content_type: Option<String>,
    mode: ScanMode,
) -> Result<ScanReport, String> {
    let body_size = body.len();

    // The tenant's size limit applies on THIS channel too (P1-4): the sync
    // /api/v1/scan endpoint enforces `cfg.max_body_bytes` while streaming,
    // but async/batch used to accept anything under the global body limit —
    // a tenant that tightened the limit could be bypassed by switching
    // endpoints.
    if body_size > cfg.max_body_bytes {
        return Err(format!(
            "payload is {body_size} bytes; the effective max_body_bytes for this tenant is {}",
            cfg.max_body_bytes
        ));
    }

    let payload_hash = crate::cache::hash_payload(&body);
    let key = crate::cache::key_for_tenant(&state.settings().cache.key_prefix, tenant, &body);

    // Dedup: reuse a cached report for the same payload.
    if state.cache.is_enabled() {
        if let Some(mut cached) = state.cache.get(&key, &payload_hash).await {
            cached.cached = true;
            state
                .record_scan(
                    &cached,
                    crate::server::ScanContext {
                        source: Source::Http,
                        content_type: content_type.as_deref(),
                        body_size,
                        cache_hit: true,
                        payload_hash: &payload_hash,
                        tenant,
                        client_ip: None,
                    },
                )
                .await;
            return Ok(cached);
        }
    }

    // One copy into the request; size was captured before the move.
    let scan_req = ScanRequest::new(Source::Http, content_type.clone(), Bytes::from(body));
    let settings = state.settings();

    // Singleflight (P1-6): identical async/batch submissions for one
    // payload scan once, not once per submission.
    let report = {
        let _gate = state.cache.singleflight_gate(&key).await;
        let second = if state.cache.is_enabled() {
            state.cache.get(&key, &payload_hash).await
        } else {
            None
        };
        match second {
            Some(mut hit) => {
                hit.cached = true;
                hit
            }
            None => {
                let report = match mode {
                    ScanMode::Deep if settings.llm.enabled || settings.sandbox.enabled => {
                        pipeline::run_deep(&scan_req, cfg, &settings.llm, &settings.sandbox, &key)
                            .await
                    }
                    // CPU-bound scan on the blocking pool (P1-2).
                    _ => pipeline::run_blocking(scan_req.clone(), cfg.clone()).await,
                };

                if state.cache.is_enabled() {
                    let entry =
                        crate::cache::CachedEntry::new(payload_hash.clone(), report.clone());
                    state.cache.set(&key, &entry).await;
                }
                report
            }
        }
    };

    state
        .record_scan(
            &report,
            crate::server::ScanContext {
                source: Source::Http,
                content_type: content_type.as_deref(),
                body_size,
                cache_hit: false,
                payload_hash: &payload_hash,
                tenant,
                client_ip: None,
            },
        )
        .await;

    Ok(report)
}

/// Scan a batch of payloads, one result per item, in order.
pub async fn scan_batch(
    state: &AppState,
    cfg: &ScanConfig,
    tenant: &str,
    items: &[BatchItem],
) -> Vec<BatchResult> {
    let mut results = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let outcome = match decode_b64(&item.body_b64) {
            Some(body) => {
                match scan_one(
                    state,
                    cfg,
                    tenant,
                    body,
                    item.content_type.clone(),
                    ScanMode::Fast,
                )
                .await
                {
                    Ok(report) => BatchOutcome::Report(report),
                    Err(err) => BatchOutcome::Error(err),
                }
            }
            None => BatchOutcome::Error("invalid base64 body".into()),
        };
        results.push(BatchResult {
            index,
            result: outcome,
        });
    }
    results
}

/// POST the finished report to the callback URL (best-effort).
///
/// # Why the checks exist
///
/// An unrestricted callback is two channels in one: an **SSRF** channel (the
/// scanner POSTs to any URL the caller names — including internal services,
/// cloud metadata, or loopback admin panels) and a **report-exfiltration**
/// channel (scan verdicts for one tenant shipped to another party's
/// listener). Both are closed the same way:
///
/// - the whole feature is off unless `async_tasks.callback_enabled = true`;
/// - the host must match a configured allowlist suffix
///   (`async_tasks.callback_allow_hosts`);
/// - loopback, link-local, private and unspecified IP literals are refused
///   outright unless the allowlist names them;
/// - only `http`/`https` schemes, and no credentials in the URL;
/// - when a signing key is configured, the body carries
///   `X-ZephyrScan-Signature: hmac-sha256=<hex>` so the receiver can
///   authenticate the delivery.
async fn fire_callback(url: &str, report: &ScanReport, state: &AppState) {
    let cfg = state.settings().async_tasks.clone();
    if !cfg.callback_enabled {
        tracing::warn!("async scan callback requested but async_tasks.callback_enabled is false");
        return;
    }
    let Some(parsed) = validate_callback_url(url, &cfg) else {
        return; // already logged
    };

    let body = match serde_json::to_vec(report) {
        Ok(b) => b,
        Err(err) => {
            tracing::warn!(error = %err, "async scan callback body could not be serialized");
            return;
        }
    };

    // P3-6: one shared client (connection pooling, TLS session reuse) —
    // a fresh client per callback re-handshooked every time.
    let mut request = callback_client()
        .post(parsed.as_str())
        .timeout(Duration::from_secs(10))
        .header(reqwest::header::CONTENT_TYPE, "application/json");
    if !cfg.callback_hmac_key.is_empty() {
        let sig =
            crate::pipeline::rule_dist::hmac_sha256_hex(cfg.callback_hmac_key.as_bytes(), &body);
        request = request.header("X-ZephyrScan-Signature", format!("hmac-sha256={sig}"));
    }
    if let Err(err) = request.body(body).send().await {
        tracing::warn!(error = %err, "async scan callback failed");
    }
}

/// Validate a callback URL against the configured policy. Returns the
/// normalized URL on success; every rejection is logged and yields `None`.
fn validate_callback_url(url: &str, cfg: &crate::config::AsyncTasksConfig) -> Option<url::Url> {
    let parsed = match url::Url::parse(url) {
        Ok(u) => u,
        Err(err) => {
            tracing::warn!(error = %err, "callback URL is not parseable");
            return None;
        }
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        tracing::warn!(scheme = %parsed.scheme(), "callback URL scheme not allowed");
        return None;
    }
    // Credentials in the callback URL would be exfiltrated into logs.
    if parsed.username() != "" || parsed.password().is_some() {
        tracing::warn!("callback URL carries credentials; refused");
        return None;
    }
    let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
    if host.is_empty() {
        tracing::warn!("callback URL has no host");
        return None;
    }

    let allowlisted = cfg.callback_allow_hosts.iter().any(|suffix| {
        let suffix = suffix.to_ascii_lowercase();
        host == suffix || host.ends_with(&format!(".{suffix}"))
    });
    if !allowlisted {
        tracing::warn!(host = %host, "callback host is not in async_tasks.callback_allow_hosts");
        return None;
    }

    // Refuse IP literals in infrastructure ranges even when the suffix list
    // would match them mechanically (an allowlist entry like "254..." should
    // not be able to name a link-local address by accident).
    if let Some(ip) = parsed.host().and_then(|h| match h {
        url::Host::Ipv4(v) => Some(std::net::IpAddr::V4(v)),
        url::Host::Ipv6(v) => Some(std::net::IpAddr::V6(v)),
        url::Host::Domain(_) => None,
    }) {
        let infra = match ip {
            std::net::IpAddr::V4(v) => {
                v.is_loopback()
                    || v.is_link_local()
                    || v.is_private()
                    || v.is_unspecified()
                    || v.octets()[0] == 169 && v.octets()[1] == 254
            }
            std::net::IpAddr::V6(v) => v.is_loopback() || v.is_unspecified(),
        };
        if infra {
            tracing::warn!(%ip, "callback IP literal is in an infrastructure range");
            return None;
        }
    }

    Some(parsed)
}

/// Decode base64 (standard alphabet). Returns `None` on malformed input.
fn decode_b64(s: &str) -> Option<Vec<u8>> {
    crate::pipeline::decode::base64_decode(s.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    fn store() -> TaskStore {
        TaskStore::new(Duration::from_secs(60))
    }

    #[tokio::test]
    async fn register_then_complete() {
        let store = store();
        store.register("t1".into(), "default".into()).await;
        store.mark_running("t1").await;
        store.complete("t1", completed_report()).await;
        let task = store.get("t1").await.expect("task exists");
        assert_eq!(task.status, TaskStatus::Completed);
        assert!(task.report.is_some());
        assert!(task.finished_at.is_some());
    }

    #[tokio::test]
    async fn fail_records_error() {
        let store = store();
        store.register("t2".into(), "default".into()).await;
        store.fail("t2", "boom".into()).await;
        let task = store.get("t2").await.expect("task exists");
        assert_eq!(task.status, TaskStatus::Failed);
        assert_eq!(task.error.as_deref(), Some("boom"));
    }

    #[tokio::test]
    async fn unknown_task_is_none() {
        let store = store();
        assert!(store.get("nope").await.is_none());
    }

    #[tokio::test]
    async fn running_status_is_visible() {
        let store = store();
        store.register("t3".into(), "default".into()).await;
        store.mark_running("t3").await;
        assert_eq!(store.get("t3").await.unwrap().status, TaskStatus::Running);
    }

    // ── R2: callback URL validation ───────────────────────────────────

    fn cb_cfg(allow: &[&str]) -> crate::config::AsyncTasksConfig {
        // `..Default::default()` rather than listing every field: this test is
        // about callback URL validation, and spelling out the whole struct meant
        // adding a task-storage setting to the config broke it. Fields this
        // helper does not care about should track the defaults.
        crate::config::AsyncTasksConfig {
            callback_enabled: true,
            callback_allow_hosts: allow.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    /// Positive: an allowlisted https host passes.
    #[test]
    fn allowlisted_callback_url_passes() {
        let cfg = cb_cfg(&["collector.example.com"]);
        assert!(validate_callback_url("https://collector.example.com/hook", &cfg).is_some());
        // Subdomains of an allowlisted suffix pass.
        assert!(validate_callback_url("https://eu.collector.example.com/hook", &cfg).is_some());
    }

    /// Negative: non-allowlisted hosts, non-http(s) schemes, URLs with
    /// credentials and loopback/private IP literals are all refused —
    /// the callback is an SSRF channel and stays closed.
    #[test]
    fn disallowed_callback_urls_are_refused() {
        let cfg = cb_cfg(&["collector.example.com"]);
        assert!(validate_callback_url("https://evil.example.net/hook", &cfg).is_none());
        assert!(validate_callback_url("ftp://collector.example.com/hook", &cfg).is_none());
        assert!(
            validate_callback_url("https://user:pw@collector.example.com/hook", &cfg).is_none()
        );
        // A host that merely CONTAINS the suffix must not match.
        assert!(
            validate_callback_url("https://collector.example.com.evil.net/hook", &cfg).is_none()
        );
    }

    /// Negative: infrastructure IP literals are refused even when an
    /// allowlist entry would mechanically match the textual host.
    #[test]
    fn infrastructure_ip_literals_are_refused() {
        let cfg = cb_cfg(&["127.0.0.1", "169.254.169.254", "10.0.0.5"]);
        assert!(validate_callback_url("http://127.0.0.1:8080/hook", &cfg).is_none());
        assert!(validate_callback_url("http://169.254.169.254/latest/meta-data", &cfg).is_none());
        assert!(validate_callback_url("http://10.0.0.5/hook", &cfg).is_none());
        assert!(validate_callback_url("http://[::1]/hook", &cfg).is_none());
    }

    /// Switch: with callbacks disabled the validator is unreachable from the
    /// API (submission is refused earlier); the default config is off with
    /// an empty allowlist.
    #[test]
    fn callback_defaults_are_off() {
        let cfg = crate::config::AsyncTasksConfig::default();
        assert!(!cfg.callback_enabled);
        assert!(cfg.callback_allow_hosts.is_empty());
    }

    /// Boundary: an empty allowlist refuses everything — enabling the
    /// channel without naming hosts is not an implicit allow-all.
    #[test]
    fn empty_allowlist_refuses_everything() {
        let cfg = cb_cfg(&[]);
        assert!(validate_callback_url("https://collector.example.com/hook", &cfg).is_none());
    }

    /// Positive (R2): task ids come from the CSPRNG, not from timestamps —
    /// two consecutive ids share no visible structure.
    #[test]
    fn task_ids_are_not_timestamp_shaped() {
        let a = pipeline::new_id();
        let b = pipeline::new_id();
        assert_ne!(a, b);
        assert_eq!(a.len(), 32, "16 random bytes, hex-encoded");
        assert!(!a.contains('-'), "ids must not be timestamp-counter shaped");
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    /// Positive (R2): tasks record their tenant and answer only to it.
    #[tokio::test]
    async fn task_lookup_is_tenant_scoped() {
        let store = store();
        store.register("t-tenant".into(), "acme".into()).await;
        assert!(store.get_for_tenant("t-tenant", "acme").await.is_some());
        assert!(store.get_for_tenant("t-tenant", "other").await.is_none());
        assert!(store.get_for_tenant("t-tenant", "default").await.is_none());
    }

    fn completed_report() -> ScanReport {
        ScanReport {
            id: "r1".into(),
            verdict: pipeline::Verdict::Clean,
            score: 0.0,
            findings: vec![],
            elapsed_ms: 1,
            cached: false,
            action: pipeline::Action::Allow,
            shadowed: false,
            explain: None,
            coverage: Vec::new(),
        }
    }

    // ── shared (external) task state ───────────────────────────────────
    //
    // A mock backend rather than a real Redis, so the behaviour that matters —
    // a task submitted to one replica being visible to another — is covered by
    // tests that run anywhere, including CI, where no Redis is available. The
    // Redis backend itself is exercised by the connection tests in
    // `server::task_store`.

    /// A backend shared between two `TaskStore` instances, standing in for
    /// Redis. Optionally broken, to exercise the error paths.
    #[derive(Default)]
    struct MockBackend {
        data: std::sync::RwLock<HashMap<String, Task>>,
        fail_writes: std::sync::atomic::AtomicBool,
        fail_reads: std::sync::atomic::AtomicBool,
        reads: std::sync::atomic::AtomicU64,
    }

    impl MockBackend {
        fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }
        fn break_writes(&self, v: bool) {
            self.fail_writes.store(v, Ordering::SeqCst);
        }
        fn break_reads(&self, v: bool) {
            self.fail_reads.store(v, Ordering::SeqCst);
        }
    }

    #[async_trait::async_trait]
    impl crate::server::task_store::TaskBackend for MockBackend {
        async fn get(&self, id: &str) -> crate::Result<Option<Task>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if self.fail_reads.load(Ordering::SeqCst) {
                return Err(crate::Error::Cache("mock read failure".into()));
            }
            Ok(self.data.read().unwrap().get(id).cloned())
        }
        async fn put(&self, task: &Task) -> crate::Result<()> {
            if self.fail_writes.load(Ordering::SeqCst) {
                return Err(crate::Error::Cache("mock write failure".into()));
            }
            self.data
                .write()
                .unwrap()
                .insert(task.id.clone(), task.clone());
            Ok(())
        }
        fn name(&self) -> &str {
            "mock"
        }
        fn is_shared(&self) -> bool {
            true
        }
    }

    /// Positive: a task submitted on one replica is visible on another. This is
    /// the entire feature — without it, `POST /scan/async` and the follow-up
    /// `GET /scan/async/{id}` land on different replicas under any load balancer
    /// and the caller gets 404 for a task that exists.
    #[tokio::test]
    async fn a_task_is_visible_from_another_replica() {
        let shared = MockBackend::new();
        let replica_a = TaskStore::with_backend(Duration::from_secs(60), Some(shared.clone()));
        let replica_b = TaskStore::with_backend(Duration::from_secs(60), Some(shared.clone()));

        replica_a
            .register("shared-1".into(), "default".into())
            .await;
        replica_a.mark_running("shared-1").await;
        replica_a.complete("shared-1", completed_report()).await;

        // Replica B has never seen this id locally.
        assert!(replica_b.is_empty().await, "replica B must start empty");
        let seen = replica_b.get("shared-1").await.expect(
            "a task submitted to replica A must be visible from replica B; without shared \
             task state every multi-replica deployment returns 404 for valid task ids",
        );
        assert_eq!(seen.status, TaskStatus::Completed);
        assert!(seen.report.is_some());
    }

    /// Positive: an update made on one replica is visible on the other, not
    /// just the original registration.
    #[tokio::test]
    async fn an_update_is_visible_from_another_replica() {
        let shared = MockBackend::new();
        let replica_a = TaskStore::with_backend(Duration::from_secs(60), Some(shared.clone()));
        let replica_b = TaskStore::with_backend(Duration::from_secs(60), Some(shared.clone()));

        replica_a
            .register("shared-2".into(), "default".into())
            .await;
        assert_eq!(
            replica_b.get("shared-2").await.unwrap().status,
            TaskStatus::Pending
        );
        replica_a.fail("shared-2", "upstream exploded".into()).await;

        // Clear B's local copy so this really reads the backend again.
        replica_b.inner.write().await.clear();
        let seen = replica_b
            .get("shared-2")
            .await
            .expect("must still be found");
        assert_eq!(seen.status, TaskStatus::Failed);
        assert_eq!(seen.error.as_deref(), Some("upstream exploded"));
    }

    /// Positive: tenancy survives the trip through a shared backend — the
    /// tenant is part of the stored record, so one tenant cannot read another's
    /// task on any replica.
    #[tokio::test]
    async fn tenancy_is_enforced_across_replicas() {
        let shared = MockBackend::new();
        let replica_a = TaskStore::with_backend(Duration::from_secs(60), Some(shared.clone()));
        let replica_b = TaskStore::with_backend(Duration::from_secs(60), Some(shared.clone()));

        replica_a.register("tenant-1".into(), "acme".into()).await;

        assert!(
            replica_b.get_for_tenant("tenant-1", "acme").await.is_some(),
            "the owning tenant must see its own task on another replica"
        );
        assert!(
            replica_b
                .get_for_tenant("tenant-1", "widgets")
                .await
                .is_none(),
            "another tenant must not read it, on this replica or any other"
        );
    }

    /// Positive: a local hit does not touch the backend, so a single-instance
    /// deployment configured with a shared store pays no round-trip for tasks it
    /// accepted itself.
    #[tokio::test]
    async fn a_local_hit_does_not_query_the_backend() {
        let shared = MockBackend::new();
        let store = TaskStore::with_backend(Duration::from_secs(60), Some(shared.clone()));

        store.register("local-1".into(), "default".into()).await;
        let reads_before = shared.reads.load(Ordering::SeqCst);
        assert!(store.get("local-1").await.is_some());
        assert!(store.get("local-1").await.is_some());
        assert_eq!(
            shared.reads.load(Ordering::SeqCst),
            reads_before,
            "a task held locally must not be fetched from the backend"
        );
    }

    /// Positive: `is_shared` and `backend_name` report what is actually in use,
    /// so `/api/v1/status` can tell an operator whether their deployment has
    /// the property they think it has.
    #[tokio::test]
    async fn the_store_reports_whether_it_is_shared() {
        let local = TaskStore::new(Duration::from_secs(60));
        assert!(!local.is_shared(), "the default store is process-local");
        assert_eq!(local.backend_name(), "memory");

        let shared = TaskStore::with_backend(Duration::from_secs(60), Some(MockBackend::new()));
        assert!(shared.is_shared());
        assert_eq!(shared.backend_name(), "mock");
    }

    /// Negative: a backend write failure is counted and does not lose the local
    /// record. The scan verdict is unaffected; what matters is that the failure
    /// is visible rather than silent.
    #[tokio::test]
    async fn a_failed_backend_write_is_counted_and_the_local_copy_survives() {
        let shared = MockBackend::new();
        shared.break_writes(true);
        let store = TaskStore::with_backend(Duration::from_secs(60), Some(shared.clone()));

        store.register("w-1".into(), "default".into()).await;
        store.complete("w-1", completed_report()).await;

        let (write_errors, _, _) = store.stats();
        assert!(
            write_errors >= 2,
            "both failed writes must be counted, got {write_errors}"
        );

        // The local record is still correct — a broken external store must not
        // also break the replica that accepted the task.
        let task = store.get("w-1").await.expect("local copy must survive");
        assert_eq!(task.status, TaskStatus::Completed);
    }

    /// Negative: a backend read failure is counted and reported to the caller as
    /// "not found", but is distinguishable from a genuine miss in the counters —
    /// a store outage presenting as a wave of 404s must not look like a wave of
    /// client bugs.
    #[tokio::test]
    async fn a_failed_backend_read_is_counted_separately_from_a_miss() {
        let shared = MockBackend::new();
        let store = TaskStore::with_backend(Duration::from_secs(60), Some(shared.clone()));

        assert!(store.get("never-existed").await.is_none());
        assert_eq!(store.stats().1, 0, "a genuine miss is not an error");

        shared.break_reads(true);
        assert!(store.get("some-other-id").await.is_none());
        assert_eq!(
            store.stats().1,
            1,
            "an unreachable store must be counted as an error, not as a missing task"
        );
    }

    /// Negative: a malformed id never reaches the backend, so a crafted URL
    /// cannot probe or overwrite keys outside the task namespace.
    #[tokio::test]
    async fn a_malformed_id_never_reaches_the_backend() {
        let shared = MockBackend::new();
        let store = TaskStore::with_backend(Duration::from_secs(60), Some(shared.clone()));

        for bad in ["../../etc/passwd", "zephyr:scan:abc", "a b", ""] {
            assert!(store.get(bad).await.is_none(), "{bad:?} must be rejected");
        }
        assert_eq!(
            shared.reads.load(Ordering::SeqCst),
            0,
            "a malformed id must be rejected before the backend is consulted"
        );
    }

    /// Boundary: with no backend, behaviour is exactly what it was before this
    /// feature existed — so the default configuration is unchanged.
    #[tokio::test]
    async fn without_a_backend_the_store_is_purely_local() {
        let store = TaskStore::new(Duration::from_secs(60));
        store.register("plain-1".into(), "default".into()).await;
        assert_eq!(store.len().await, 1);
        assert!(store.get("plain-1").await.is_some());
        assert!(!store.is_shared());
        assert_eq!(store.stats(), (0, 0, 0));
    }

    /// Switch: the default configuration is process-local, so a fresh clone
    /// needs no Redis and behaves exactly as documented.
    #[test]
    fn the_default_config_is_process_local() {
        let cfg = crate::config::AsyncTasksConfig::default();
        assert_eq!(
            cfg.store,
            crate::server::task_store::TaskStoreKind::Memory,
            "the default must need no external service"
        );
        assert_eq!(cfg.retention_secs, 300);
        assert!(cfg.validate().is_ok(), "the defaults must be valid");
    }

    /// Boundary: a zero retention is refused, because a task that expires the
    /// instant it finishes is indistinguishable from one that was lost.
    #[test]
    fn a_zero_retention_is_refused() {
        let cfg = crate::config::AsyncTasksConfig {
            retention_secs: 0,
            ..Default::default()
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("retention_secs"), "unhelpful message: {err}");
    }

    /// Boundary: an absurdly long retention is refused, because task records
    /// hold verdicts about payloads and keeping them for months is rarely
    /// intended.
    #[test]
    fn an_unbounded_retention_is_refused() {
        let cfg = crate::config::AsyncTasksConfig {
            retention_secs: 365 * 24 * 3600,
            ..Default::default()
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("retention_secs"), "unhelpful message: {err}");
    }

    /// Boundary: the key prefix derives from the cache prefix when unset, so
    /// task records are namespaced apart from scan results in the same Redis.
    #[test]
    fn the_task_key_prefix_defaults_to_the_cache_prefix() {
        let cfg = crate::config::AsyncTasksConfig::default();
        assert_eq!(cfg.resolved_key_prefix("zephyr"), "zephyr");

        let explicit = crate::config::AsyncTasksConfig {
            key_prefix: "  other  ".into(),
            ..Default::default()
        };
        assert_eq!(explicit.resolved_key_prefix("zephyr"), "other");
    }
}
