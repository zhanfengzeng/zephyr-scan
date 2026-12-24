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
//! # Callbacks
//!
//! If the submitter supplies a `callback_url`, the finished result is POSTed
//! there as JSON. Callback delivery is best-effort and never affects the task's
//! own state.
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
    pub async fn register(&self, id: String) -> Task {
        let task = Task {
            id: id.clone(),
            status: TaskStatus::Pending,
            report: None,
            error: None,
            created_at: chrono::Utc::now().to_rfc3339(),
            finished_at: None,
        };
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
    pub async fn get(&self, id: &str) -> Option<Task> {
        let mut guard = self.inner.write().await;
        // Evict expired finished tasks opportunistically.
        let retention = self.retention;
        guard.retain(|_, t| {
            let expired = t.task.finished_at.is_some() && t.created.elapsed() > retention;
            !expired
        });
        guard.get(id).map(|t| t.task.clone())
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
    req: AsyncScanRequest,
) -> String {
    let id = pipeline::new_id();
    store.register(id.clone()).await;

    let task_id = id.clone();
    let store = store.clone();
    let state = state.clone();
    let cfg = cfg.clone();

    tokio::spawn(async move {
        store.mark_running(&task_id).await;

        let body = match decode_b64(&req.body_b64) {
            Some(b) => b,
            None => {
                store.fail(&task_id, "invalid base64 body".into()).await;
                return;
            }
        };

        match scan_one(&state, &cfg, body, req.content_type).await {
            Ok(report) => {
                // Best-effort callback — never affects task state.
                if let Some(url) = &req.callback_url {
                    fire_callback(url, &report).await;
                }
                store.complete(&task_id, report).await;
            }
            Err(err) => {
                store.fail(&task_id, err).await;
            }
        }
    });

    id
}

/// Scan a single payload, consulting the cache first so identical payloads are
/// not re-scanned.
pub async fn scan_one(
    state: &AppState,
    cfg: &ScanConfig,
    body: Vec<u8>,
    content_type: Option<String>,
) -> Result<ScanReport, String> {
    let payload_hash = crate::cache::hash_payload(&body);
    let key = crate::cache::key_for(&state.settings().cache.key_prefix, &body);

    // Dedup: reuse a cached report for the same payload.
    if state.cache.is_enabled() {
        if let Some(mut cached) = state.cache.get(&key, &payload_hash).await {
            cached.cached = true;
            return Ok(cached);
        }
    }

    let scan_req = ScanRequest::new(Source::Http, content_type, Bytes::from(body));
    let report = pipeline::run(&scan_req, cfg);

    if state.cache.is_enabled() {
        let entry = crate::cache::CachedEntry::new(payload_hash, report.clone());
        state.cache.set(&key, &entry).await;
    }

    Ok(report)
}

/// Scan a batch of payloads, one result per item, in order.
pub async fn scan_batch(
    state: &AppState,
    cfg: &ScanConfig,
    items: &[BatchItem],
) -> Vec<BatchResult> {
    let mut results = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let outcome = match decode_b64(&item.body_b64) {
            Some(body) => match scan_one(state, cfg, body, item.content_type.clone()).await {
                Ok(report) => BatchOutcome::Report(report),
                Err(err) => BatchOutcome::Error(err),
            },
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
async fn fire_callback(url: &str, report: &ScanReport) {
    if let Err(err) = reqwest::Client::new()
        .post(url)
        .json(report)
        .timeout(Duration::from_secs(10))
        .send()
        .await
    {
        tracing::warn!(error = %err, "async scan callback failed");
    }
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
        store.register("t1".into()).await;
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
        store.register("t2".into()).await;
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
        store.register("t3".into()).await;
        store.mark_running("t3").await;
        assert_eq!(store.get("t3").await.unwrap().status, TaskStatus::Running);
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
        }
    }
}
