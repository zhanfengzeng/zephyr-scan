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

/// Process-local task registry.
#[derive(Clone)]
pub struct TaskStore {
    inner: Arc<RwLock<HashMap<String, StoredTask>>>,
    /// How long finished tasks are retained before eviction.
    retention: Duration,
}

struct StoredTask {
    task: Task,
    created: Instant,
}

/// Maximum number of tasks retained; the oldest are evicted past this.
const MAX_TASKS: usize = 10_000;

/// Maximum number of items accepted in a single batch scan request.
pub const MAX_BATCH_ITEMS: usize = 100;

impl TaskStore {
    pub fn new(retention: Duration) -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
            retention,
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

        let mut guard = self.inner.write().await;
        // Evict the oldest if we are over the cap.
        if guard.len() >= MAX_TASKS {
            if let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, t)| t.created)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest);
            }
        }
        guard.insert(
            id,
            StoredTask {
                task: task.clone(),
                created: Instant::now(),
            },
        );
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

    async fn update(&self, id: &str, f: impl FnOnce(&mut Task)) {
        let mut guard = self.inner.write().await;
        if let Some(stored) = guard.get_mut(id) {
            f(&mut stored.task);
        }
    }

    /// Look up a task by id. Returns `None` if unknown or expired.
    ///
    /// Takes the READ lock and no more (P1-8): status polling (typically
    /// once a second per client) used to take the write lock and run a
    /// full-table `retain` on every lookup, serialising every poller
    /// against the background `complete`/`fail` writes on the same lock.
    /// Retention is still enforced — expired entries are filtered here and
    /// swept in bulk by [`TaskStore::sweep_expired`] on the register path.
    pub async fn get(&self, id: &str) -> Option<Task> {
        let guard = self.inner.read().await;
        let retention = self.retention;
        guard
            .get(id)
            .filter(|t| !(t.task.finished_at.is_some() && t.created.elapsed() > retention))
            .map(|t| t.task.clone())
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
        crate::config::AsyncTasksConfig {
            callback_enabled: true,
            callback_allow_hosts: allow.iter().map(|s| s.to_string()).collect(),
            callback_hmac_key: String::new(),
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
}
