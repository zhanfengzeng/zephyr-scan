//! Stage 4.7 — Dynamic analysis sandbox (L3).
//!
//! Pluggable module for behavioral analysis in isolated execution environments.
//! Connects to external sandbox services (Cuckoo Sandbox, Joe Sandbox, etc.)
//! to observe runtime behavior of suspicious files.
//!
//! # Architecture
//!
//! The sandbox module defines a trait [`SandboxAnalyzer`] for pluggable backends.
//! Implementations are HTTP clients that connect to external sandbox services.
//!
//! # Configuration
//!
//! ```toml
//! [sandbox]
//! enabled = false
//! backend = "cuckoo"  # cuckoo | joe | custom
//! endpoint = "http://sandbox:8090"
//! api_key = ""
//! timeout_secs = 120
//! ```
//!
//! # Usage
//!
//! Sandbox analysis is async and slow (minutes). It runs in `run_deep()`
//! after the fast path, similar to LLM analysis.
//!
//! # Fail-closed
//!
//! Sandbox failures produce `Severity::Warn` findings, never silent passes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::cache::{CacheManager, CachedEntry};
use crate::pipeline::{Engine, Finding, Severity};
use crate::{Error, Result};

/// Tracks pending sandbox analyses (task_id → [`PendingTask`]).
static PENDING_TASKS: OnceLock<Mutex<HashMap<String, PendingTask>>> = OnceLock::new();

/// A submitted sandbox task awaiting its result.
///
/// Everything the poller needs to finish the loop: where to write the merged
/// report, and the configuration to re-fuse the verdict with.
#[derive(Debug, Clone)]
pub struct PendingTask {
    /// Full cache key (`{prefix}:scan:{sha256}`) for result writeback.
    /// This must match the key the scan path looks up, or the enriched
    /// verdict is never seen.
    pub cache_key: String,
    /// SHA-256 of the payload, stored with the cached entry.
    pub payload_hash: String,
    /// The original scan report, merged with sandbox findings on completion.
    pub scan_report: crate::pipeline::ScanReport,
    /// Scan configuration captured at submit time. Re-fusing with the live
    /// config (not `ScanConfig::default()`) keeps the cached verdict
    /// consistent with what a fresh scan would compute.
    pub fusion_cfg: crate::config::ScanConfig,
    /// When the task was submitted. Tasks the sandbox never finishes are
    /// expired after the configured timeout instead of leaking memory.
    pub submitted_at: std::time::Instant,
}

/// Cap on tracked pending tasks (P1-3). Each entry holds a full report
/// clone; an unbounded map lets a submission flood fill memory for the
/// whole TTL window. At capacity the submission is refused — which the
/// scan path reports as `sandbox.submit_error` (a fail-closed stage error
/// since P0-4).
const MAX_PENDING_TASKS: usize = 1_000;

/// Register a pending sandbox task. `Err(())` when the registry is at
/// capacity or its lock is poisoned — the caller surfaces it as a
/// submission failure rather than silently dropping the tracking.
fn register_pending_task(task_id: String, task: PendingTask) -> std::result::Result<(), ()> {
    let tasks = PENDING_TASKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = tasks.lock().map_err(|_| {
        tracing::warn!("pending-task registry lock poisoned; refusing submission");
    })?;
    if map.len() >= MAX_PENDING_TASKS {
        tracing::warn!(
            pending = map.len(),
            cap = MAX_PENDING_TASKS,
            "sandbox pending-task registry at capacity; refusing submission"
        );
        return Err(());
    }
    map.insert(task_id, task);
    Ok(())
}

/// Remove and return the pending task for a completed task.
fn take_pending_task(task_id: &str) -> Option<PendingTask> {
    let tasks = PENDING_TASKS.get()?;
    let mut map = tasks.lock().ok()?;
    map.remove(task_id)
}

/// Get a copy of a pending task without removing it.
fn peek_pending_task(task_id: &str) -> Option<PendingTask> {
    let tasks = PENDING_TASKS.get()?;
    let map = tasks.lock().ok()?;
    map.get(task_id).cloned()
}

/// Get count of pending tasks (for monitoring).
pub fn pending_task_count() -> usize {
    PENDING_TASKS
        .get()
        .and_then(|t| t.lock().ok().map(|m| m.len()))
        .unwrap_or(0)
}

/// Sandbox analysis configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SandboxConfig {
    /// Enable sandbox analysis.
    pub enabled: bool,
    /// Backend type: "cuckoo", "joe", "custom".
    pub backend: String,
    /// Sandbox service endpoint.
    pub endpoint: String,
    /// API key for sandbox service.
    pub api_key: String,
    /// Timeout for sandbox analysis (seconds).
    pub timeout_secs: u64,
    /// Maximum file size to submit (bytes).
    pub max_file_size: usize,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            backend: "cuckoo".to_string(),
            endpoint: String::new(),
            api_key: String::new(),
            timeout_secs: 120,
            max_file_size: 100 * 1024 * 1024, // 100 MB
        }
    }
}

/// Sandbox analysis verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxVerdict {
    /// Analysis is still in progress.
    Pending,
    /// No malicious behavior detected.
    Clean,
    /// Suspicious behavior detected.
    Suspicious,
    /// Malicious behavior detected.
    Malicious,
    /// Analysis failed or timed out.
    Error,
}

/// Task execution state on the sandbox side.
///
/// A lighter check than [`SandboxAnalyzer::status`]: it reports *whether* the
/// analysis is done, without fetching the report. The poller uses it so a
/// completed task downloads its report exactly once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    /// Analysis is still queued or running.
    Pending,
    /// Analysis finished; the report can be fetched.
    Finished,
    /// Analysis failed.
    Failed,
}

/// Sandbox analysis result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxReport {
    /// Overall verdict.
    pub verdict: SandboxVerdict,
    /// Confidence score 0.0-1.0.
    pub score: f32,
    /// Behavioral indicators found.
    pub behaviors: Vec<BehaviorIndicator>,
    /// Network activity observed.
    pub network: Vec<NetworkActivity>,
    /// File system activity observed.
    pub filesystem: Vec<FileActivity>,
    /// Registry activity observed.
    pub registry: Vec<RegistryActivity>,
    /// Analysis duration in milliseconds.
    pub duration_ms: u64,
    /// Sandbox-specific task ID.
    pub task_id: String,
}

/// Behavioral indicator from sandbox analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorIndicator {
    /// Category: "execution", "persistence", "evasion", "collection", etc.
    pub category: String,
    /// Specific behavior name.
    pub name: String,
    /// Severity: "low", "medium", "high", "critical".
    pub severity: String,
    /// Human-readable description.
    pub description: String,
}

/// Network activity observed during execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkActivity {
    /// Protocol: "tcp", "udp", "http", "dns", etc.
    pub protocol: String,
    /// Destination address.
    pub destination: String,
    /// Destination port.
    pub port: u16,
    /// Domain name if applicable.
    pub domain: String,
}

/// File system activity observed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileActivity {
    /// Action: "create", "modify", "delete", "read".
    pub action: String,
    /// File path.
    pub path: String,
}

/// Registry activity observed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryActivity {
    /// Action: "create", "modify", "delete".
    pub action: String,
    /// Registry key path.
    pub key: String,
    /// Value name.
    pub value: String,
}

/// Trait for pluggable sandbox backends.
///
/// Implementations connect to external sandbox services (Cuckoo, Joe Sandbox, etc.)
/// and analyze files in isolated execution environments.
#[async_trait::async_trait]
pub trait SandboxAnalyzer: Send + Sync {
    /// Submit a file for analysis and wait for results.
    ///
    /// This is async and may take minutes. The implementation should handle
    /// timeouts appropriately.
    async fn analyze(&self, payload: &[u8], filename: &str) -> Result<SandboxReport>;

    /// Submit a file for analysis without waiting (fire-and-forget).
    async fn submit(&self, payload: &[u8], filename: &str) -> Result<String>;

    /// Check analysis status.
    async fn status(&self, task_id: &str) -> Result<SandboxVerdict>;

    /// Lightweight state check — does not fetch the report.
    async fn task_state(&self, task_id: &str) -> Result<TaskState>;

    /// Get full analysis report.
    async fn get_report(&self, task_id: &str) -> Result<SandboxReport>;

    /// Get backend name.
    fn backend_name(&self) -> &str;
}

/// HTTP client for sandbox services.
///
/// Supports Cuckoo Sandbox and compatible APIs.
pub struct HttpSandboxClient {
    client: reqwest::Client,
    endpoint: String,
    api_key: String,
    backend: String,
    timeout: Duration,
    max_file_size: usize,
}

impl HttpSandboxClient {
    /// Create a new HTTP sandbox client.
    pub fn new(cfg: &SandboxConfig) -> Result<Self> {
        if cfg.endpoint.is_empty() {
            return Err(Error::Other(anyhow::anyhow!("sandbox endpoint is empty")));
        }

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(cfg.timeout_secs))
            .build()
            .map_err(|e| Error::Other(anyhow::anyhow!("sandbox client build failed: {e}")))?;

        Ok(Self {
            client,
            endpoint: cfg.endpoint.clone(),
            api_key: cfg.api_key.clone(),
            backend: cfg.backend.clone(),
            timeout: Duration::from_secs(cfg.timeout_secs),
            max_file_size: cfg.max_file_size,
        })
    }

    /// Attach backend-appropriate authentication to a request.
    fn apply_auth(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if self.api_key.is_empty() {
            return request;
        }
        if self.backend == "joe" {
            request.header("apikey", &self.api_key)
        } else {
            request.bearer_auth(&self.api_key)
        }
    }

    /// GET a JSON document, retrying once on transport errors.
    async fn get_json<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T> {
        let mut last_err: Option<reqwest::Error> = None;

        for attempt in 0..2 {
            let request = self.apply_auth(self.client.get(url));
            match request.send().await {
                Ok(response) => {
                    if !response.status().is_success() {
                        return Err(Error::Other(anyhow::anyhow!(
                            "sandbox returned HTTP {}",
                            response.status()
                        )));
                    }
                    return response.json::<T>().await.map_err(|e| {
                        Error::Other(anyhow::anyhow!("sandbox response parse failed: {e}"))
                    });
                }
                Err(err) => {
                    last_err = Some(err);
                    if attempt == 0 {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
        }

        Err(Error::Other(anyhow::anyhow!(
            "sandbox request failed: {}",
            last_err.map(|e| e.to_string()).unwrap_or_default()
        )))
    }

    /// Submit a file, retrying once on transport errors.
    async fn submit_file(&self, url: &str, payload: &[u8], filename: &str) -> Result<String> {
        if payload.len() > self.max_file_size {
            return Err(Error::Other(anyhow::anyhow!(
                "file size {} exceeds maximum {}",
                payload.len(),
                self.max_file_size
            )));
        }

        let mut last_err: Option<reqwest::Error> = None;

        for attempt in 0..2 {
            // The multipart form cannot be cloned, so it is rebuilt per attempt.
            let form = reqwest::multipart::Form::new().part(
                "file",
                reqwest::multipart::Part::bytes(payload.to_vec()).file_name(filename.to_string()),
            );
            let request = self.apply_auth(self.client.post(url).multipart(form));

            match request.send().await {
                Ok(response) => {
                    if !response.status().is_success() {
                        return Err(Error::Other(anyhow::anyhow!(
                            "sandbox returned HTTP {}",
                            response.status()
                        )));
                    }
                    let body: serde_json::Value = response.json().await.map_err(|e| {
                        Error::Other(anyhow::anyhow!("sandbox response parse failed: {e}"))
                    })?;
                    return body
                        .get("task_id")
                        .or_else(|| body.get("webid"))
                        .and_then(|v| {
                            v.as_str()
                                .map(str::to_owned)
                                .or_else(|| Some(v.to_string()))
                        })
                        .ok_or_else(|| {
                            Error::Other(anyhow::anyhow!("sandbox submit response missing task id"))
                        });
                }
                Err(err) => {
                    last_err = Some(err);
                    if attempt == 0 {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
        }

        Err(Error::Other(anyhow::anyhow!(
            "sandbox submit failed: {}",
            last_err.map(|e| e.to_string()).unwrap_or_default()
        )))
    }

    /// Analyze using Cuckoo Sandbox API: submit, then poll until done.
    ///
    /// This is the blocking API; the gateway hot path uses
    /// [`submit_and_track`] instead.
    async fn analyze_cuckoo(&self, payload: &[u8], filename: &str) -> Result<SandboxReport> {
        let submit_url = format!("{}/tasks/create/file", self.endpoint);
        let task_id = self.submit_file(&submit_url, payload, filename).await?;
        self.poll_until_done(&task_id).await
    }

    /// Poll a Cuckoo task until it finishes, then fetch the report.
    async fn poll_until_done(&self, task_id: &str) -> Result<SandboxReport> {
        let deadline = std::time::Instant::now() + self.timeout;

        loop {
            match self.task_state(task_id).await? {
                TaskState::Finished => return self.get_report(task_id).await,
                TaskState::Failed => {
                    return Ok(SandboxReport {
                        verdict: SandboxVerdict::Error,
                        score: 1.0,
                        behaviors: vec![],
                        network: vec![],
                        filesystem: vec![],
                        registry: vec![],
                        duration_ms: 0,
                        task_id: task_id.to_string(),
                    });
                }
                TaskState::Pending => {
                    if std::time::Instant::now() > deadline {
                        return Err(Error::Other(anyhow::anyhow!(
                            "sandbox analysis timeout after {}s",
                            self.timeout.as_secs()
                        )));
                    }
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    }

    /// Fetch a Cuckoo report and convert it.
    async fn get_cuckoo_report(&self, task_id: &str) -> Result<SandboxReport> {
        let report_url = format!("{}/tasks/report/{}/json", self.endpoint, task_id);
        let report: serde_json::Value = self.get_json(&report_url).await?;
        parse_cuckoo_report(&report, task_id)
    }

    /// Analyze using Joe Sandbox API (jbxapi v2): submit, then poll until done.
    ///
    /// Implemented against the documented jbxapi v2 REST contract
    /// (`POST /v2/submit`, `GET /v2/analysis/{webid}`,
    /// `GET /v2/analysis/{webid}/report`). Verify against a live instance
    /// before production use.
    async fn analyze_joe(&self, payload: &[u8], filename: &str) -> Result<SandboxReport> {
        let submit_url = format!("{}/v2/submit", self.endpoint);
        let task_id = self.submit_file(&submit_url, payload, filename).await?;

        let deadline = std::time::Instant::now() + self.timeout;
        loop {
            match self.task_state(&task_id).await? {
                TaskState::Finished => return self.get_report(&task_id).await,
                TaskState::Failed => {
                    return Ok(SandboxReport {
                        verdict: SandboxVerdict::Error,
                        score: 1.0,
                        behaviors: vec![],
                        network: vec![],
                        filesystem: vec![],
                        registry: vec![],
                        duration_ms: 0,
                        task_id: task_id.clone(),
                    });
                }
                TaskState::Pending => {
                    if std::time::Instant::now() > deadline {
                        return Err(Error::Other(anyhow::anyhow!(
                            "sandbox analysis timeout after {}s",
                            self.timeout.as_secs()
                        )));
                    }
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    }

    /// Fetch a Joe Sandbox report and convert it.
    async fn get_joe_report(&self, task_id: &str) -> Result<SandboxReport> {
        let report_url = format!("{}/v2/analysis/{}/report", self.endpoint, task_id);
        let report: serde_json::Value = self.get_json(&report_url).await?;
        parse_joe_report(&report, task_id)
    }
}

#[async_trait::async_trait]
impl SandboxAnalyzer for HttpSandboxClient {
    async fn analyze(&self, payload: &[u8], filename: &str) -> Result<SandboxReport> {
        match self.backend.as_str() {
            "cuckoo" => self.analyze_cuckoo(payload, filename).await,
            "joe" => self.analyze_joe(payload, filename).await,
            other => Err(Error::Other(anyhow::anyhow!(
                "unsupported sandbox backend: {}",
                other
            ))),
        }
    }

    async fn submit(&self, payload: &[u8], filename: &str) -> Result<String> {
        match self.backend.as_str() {
            "cuckoo" => {
                let submit_url = format!("{}/tasks/create/file", self.endpoint);
                self.submit_file(&submit_url, payload, filename).await
            }
            "joe" => {
                let submit_url = format!("{}/v2/submit", self.endpoint);
                self.submit_file(&submit_url, payload, filename).await
            }
            other => Err(Error::Other(anyhow::anyhow!(
                "unsupported sandbox backend: {}",
                other
            ))),
        }
    }

    async fn status(&self, task_id: &str) -> Result<SandboxVerdict> {
        match self.task_state(task_id).await? {
            TaskState::Finished => Ok(self.get_report(task_id).await?.verdict),
            TaskState::Failed => Ok(SandboxVerdict::Error),
            TaskState::Pending => Ok(SandboxVerdict::Pending),
        }
    }

    async fn task_state(&self, task_id: &str) -> Result<TaskState> {
        match self.backend.as_str() {
            "cuckoo" => {
                let status_url = format!("{}/tasks/view/{}", self.endpoint, task_id);
                let status: CuckooTaskResponse = self.get_json(&status_url).await?;
                Ok(match status.task.status.as_str() {
                    "reported" | "completed" => TaskState::Finished,
                    "failed_analysis" | "failed_processing" => TaskState::Failed,
                    _ => TaskState::Pending,
                })
            }
            "joe" => {
                let status_url = format!("{}/v2/analysis/{}", self.endpoint, task_id);
                let status: serde_json::Value = self.get_json(&status_url).await?;
                let s = status
                    .pointer("/analysis/status")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                if s.eq_ignore_ascii_case("finished") {
                    Ok(TaskState::Finished)
                } else if s.to_ascii_lowercase().contains("fail") {
                    Ok(TaskState::Failed)
                } else {
                    Ok(TaskState::Pending)
                }
            }
            other => Err(Error::Other(anyhow::anyhow!(
                "unsupported sandbox backend: {}",
                other
            ))),
        }
    }

    async fn get_report(&self, task_id: &str) -> Result<SandboxReport> {
        match self.backend.as_str() {
            "cuckoo" => self.get_cuckoo_report(task_id).await,
            "joe" => self.get_joe_report(task_id).await,
            other => Err(Error::Other(anyhow::anyhow!(
                "unsupported sandbox backend: {}",
                other
            ))),
        }
    }

    fn backend_name(&self) -> &str {
        &self.backend
    }
}

// ---------------------------------------------------------------------------
// Cuckoo Sandbox API response types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CuckooTaskResponse {
    task: CuckooTask,
}

#[derive(Debug, Deserialize)]
struct CuckooTask {
    status: String,
}

// ---------------------------------------------------------------------------
// Report parsing
// ---------------------------------------------------------------------------

/// Caps on parsed report data. A hostile report must not be able to explode
/// the findings list (one finding per behavior) or the cache entry.
const MAX_BEHAVIORS: usize = 20;
const MAX_NETWORK: usize = 50;
const MAX_FILESYSTEM: usize = 100;
const MAX_REGISTRY: usize = 50;
const MAX_DESCRIPTION: usize = 300;

/// Categories that indicate high-risk behavior.
const HIGH_RISK_CATEGORIES: &[&str] = &[
    "inject",
    "persistence",
    "autorun",
    "rootkit",
    "ransom",
    "drop",
    "download",
    "execute",
    "command",
    "service",
    "shell",
    "executable",
];

/// Map a 0.0-1.0 score to a verdict.
fn verdict_from_score(score: f32) -> SandboxVerdict {
    if score >= 0.8 {
        SandboxVerdict::Malicious
    } else if score >= 0.5 {
        SandboxVerdict::Suspicious
    } else {
        SandboxVerdict::Clean
    }
}

/// Truncate a string to at most `max` characters.
fn truncate(s: String, max: usize) -> String {
    if s.chars().count() <= max {
        return s;
    }
    s.chars().take(max).collect::<String>() + "…"
}

/// Parse a Cuckoo JSON report into a [`SandboxReport`].
///
/// Parsing is tolerant: behavioral sections vary across Cuckoo versions, so
/// every section is best-effort and capped. A missing score is an error —
/// an unscoreable analysis must not read as clean.
fn parse_cuckoo_report(v: &serde_json::Value, task_id: &str) -> Result<SandboxReport> {
    // Cuckoo scores 0-10.
    let raw = v
        .pointer("/info/score")
        .and_then(serde_json::Value::as_f64)
        .ok_or_else(|| Error::Other(anyhow::anyhow!("cuckoo report missing info.score")))?;
    let score = ((raw / 10.0) as f32).clamp(0.0, 1.0);

    Ok(SandboxReport {
        verdict: verdict_from_score(score),
        score,
        behaviors: parse_behavior_summary(v),
        network: parse_network(v),
        filesystem: parse_filesystem(v),
        registry: parse_registry(v),
        duration_ms: 0,
        task_id: task_id.to_string(),
    })
}

/// Parse a Joe Sandbox JSON report into a [`SandboxReport`].
///
/// Joe reports a 0-100 maliciousness score; behavioral detail is parsed
/// best-effort from the `behavior.malware` / `behavior.suspicious` lists.
fn parse_joe_report(v: &serde_json::Value, task_id: &str) -> Result<SandboxReport> {
    let raw = v
        .pointer("/score")
        .and_then(serde_json::Value::as_f64)
        .ok_or_else(|| Error::Other(anyhow::anyhow!("joe report missing score")))?;
    let score = ((raw / 100.0) as f32).clamp(0.0, 1.0);

    let mut behaviors = Vec::new();
    for (key, severity) in [("malware", "high"), ("suspicious", "medium")] {
        if let Some(items) = v
            .pointer(&format!("/behavior/{key}"))
            .and_then(serde_json::Value::as_array)
        {
            for item in items.iter().filter_map(serde_json::Value::as_str) {
                behaviors.push(BehaviorIndicator {
                    category: key.to_string(),
                    name: item.to_string(),
                    severity: severity.to_string(),
                    description: item.to_string(),
                });
            }
        }
    }
    behaviors.truncate(MAX_BEHAVIORS);

    Ok(SandboxReport {
        verdict: verdict_from_score(score),
        score,
        behaviors,
        network: vec![],
        filesystem: vec![],
        registry: vec![],
        duration_ms: 0,
        task_id: task_id.to_string(),
    })
}

/// Parse `behavior.summary` (category → list of observed actions).
fn parse_behavior_summary(v: &serde_json::Value) -> Vec<BehaviorIndicator> {
    let Some(summary) = v
        .pointer("/behavior/summary")
        .and_then(serde_json::Value::as_object)
    else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (category, items) in summary {
        let names: Vec<&str> = items
            .as_array()
            .map(|a| a.iter().filter_map(serde_json::Value::as_str).collect())
            .unwrap_or_default();
        if names.is_empty() {
            continue;
        }

        let severity = if HIGH_RISK_CATEGORIES.iter().any(|k| category.contains(k)) {
            "high"
        } else {
            "medium"
        };

        out.push(BehaviorIndicator {
            category: category.clone(),
            name: names.first().map(|s| s.to_string()).unwrap_or_default(),
            severity: severity.to_string(),
            description: truncate(names.join("; "), MAX_DESCRIPTION),
        });
        if out.len() >= MAX_BEHAVIORS {
            break;
        }
    }
    out
}

/// Parse observed network activity (DNS + HTTP).
fn parse_network(v: &serde_json::Value) -> Vec<NetworkActivity> {
    let mut out = Vec::new();

    if let Some(dns) = v
        .pointer("/network/dns")
        .and_then(serde_json::Value::as_array)
    {
        for entry in dns {
            let request = entry
                .get("request")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            if request.is_empty() {
                continue;
            }
            out.push(NetworkActivity {
                protocol: "dns".to_string(),
                destination: request.to_string(),
                port: 53,
                domain: request.to_string(),
            });
        }
    }

    if let Some(http) = v
        .pointer("/network/http")
        .and_then(serde_json::Value::as_array)
    {
        for entry in http {
            let host = entry
                .get("host")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            if host.is_empty() {
                continue;
            }
            out.push(NetworkActivity {
                protocol: "http".to_string(),
                destination: host.to_string(),
                port: entry
                    .get("port")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(80) as u16,
                domain: host.to_string(),
            });
        }
    }

    out.truncate(MAX_NETWORK);
    out
}

/// Parse observed file system activity (action → paths).
fn parse_filesystem(v: &serde_json::Value) -> Vec<FileActivity> {
    let mut out = Vec::new();
    let Some(files) = v
        .pointer("/behavior/files")
        .and_then(serde_json::Value::as_object)
    else {
        return out;
    };

    for (action, paths) in files {
        if let Some(arr) = paths.as_array() {
            for path in arr.iter().filter_map(serde_json::Value::as_str) {
                out.push(FileActivity {
                    action: action.clone(),
                    path: path.to_string(),
                });
            }
        }
    }

    out.truncate(MAX_FILESYSTEM);
    out
}

/// Parse observed registry activity. Cuckoo records it as
/// `behavior.summary` categories containing "registry".
fn parse_registry(v: &serde_json::Value) -> Vec<RegistryActivity> {
    let mut out = Vec::new();
    let Some(summary) = v
        .pointer("/behavior/summary")
        .and_then(serde_json::Value::as_object)
    else {
        return out;
    };

    for (category, items) in summary {
        if !category.contains("registry") {
            continue;
        }
        let action = category.replace("registry_", "");
        if let Some(arr) = items.as_array() {
            for key in arr.iter().filter_map(serde_json::Value::as_str) {
                out.push(RegistryActivity {
                    action: action.clone(),
                    key: key.to_string(),
                    value: String::new(),
                });
            }
        }
    }

    out.truncate(MAX_REGISTRY);
    out
}

// ---------------------------------------------------------------------------
// Pipeline integration
// ---------------------------------------------------------------------------

/// Convert sandbox report to pipeline findings.
pub fn to_findings(report: &SandboxReport) -> Vec<Finding> {
    let mut findings = Vec::new();

    match report.verdict {
        SandboxVerdict::Malicious => {
            findings.push(Finding::new(
                Engine::Sandbox,
                "sandbox.malicious",
                Severity::Critical,
                format!(
                    "Sandbox detected malicious behavior (score={:.2}, task={})",
                    report.score, report.task_id
                ),
            ));
        }
        SandboxVerdict::Suspicious => {
            findings.push(Finding::new(
                Engine::Sandbox,
                "sandbox.suspicious",
                Severity::Warn,
                format!(
                    "Sandbox detected suspicious behavior (score={:.2}, task={})",
                    report.score, report.task_id
                ),
            ));
        }
        SandboxVerdict::Error => {
            findings.push(Finding::new(
                Engine::Sandbox,
                "sandbox.error",
                Severity::Warn,
                format!("Sandbox analysis failed (task={})", report.task_id),
            ));
        }
        SandboxVerdict::Pending | SandboxVerdict::Clean => {
            // No finding for clean or pending verdict
        }
    }

    // Add behavioral indicators as findings
    for behavior in &report.behaviors {
        let severity = match behavior.severity.as_str() {
            "critical" => Severity::Critical,
            "high" => Severity::Critical,
            "medium" => Severity::Warn,
            _ => Severity::Info,
        };
        findings.push(Finding::new(
            Engine::Sandbox,
            format!("sandbox.{}", behavior.category),
            severity,
            behavior.description.clone(),
        ));
    }

    findings
}

// ---------------------------------------------------------------------------
// Global sandbox analyzer
// ---------------------------------------------------------------------------

static SANDBOX: OnceLock<Box<dyn SandboxAnalyzer>> = OnceLock::new();

/// Install the process-wide sandbox analyzer.
pub fn init_global(analyzer: Box<dyn SandboxAnalyzer>) -> Result<()> {
    SANDBOX
        .set(analyzer)
        .map_err(|_| Error::Other(anyhow::anyhow!("sandbox analyzer already initialized")))
}

/// Process-wide sandbox analyzer, if installed.
pub fn global() -> Option<&'static dyn SandboxAnalyzer> {
    SANDBOX.get().map(|a| a.as_ref())
}

/// Submit a file to the sandbox and track it for background polling.
///
/// Returns immediately after submission. The background poller polls for
/// results, merges them into the original report, and writes the enriched
/// report to the scan cache under the caller-supplied `cache_key`.
pub async fn submit_and_track(
    payload: &[u8],
    cache_key: String,
    payload_hash: String,
    scan_report: crate::pipeline::ScanReport,
    fusion_cfg: &crate::config::ScanConfig,
    filename: &str,
) -> Result<String> {
    let sandbox =
        global().ok_or_else(|| Error::Other(anyhow::anyhow!("sandbox not initialized")))?;

    let task_id = sandbox.submit(payload, filename).await?;
    if let Err(_overflow) = register_pending_task(
        task_id.clone(),
        PendingTask {
            cache_key,
            payload_hash,
            scan_report,
            fusion_cfg: fusion_cfg.clone(),
            submitted_at: std::time::Instant::now(),
        },
    ) {
        // Registry at capacity: the sandbox WILL run, but nobody will merge
        // the result — report it as a submission failure so the payload is
        // not silently left with partial coverage.
        return Err(Error::Other(anyhow::anyhow!(
            "sandbox pending-task registry at capacity ({MAX_PENDING_TASKS})"
        )));
    }

    tracing::info!(task_id = %task_id, "sandbox analysis submitted and tracked");
    Ok(task_id)
}

/// Start the background polling task for pending sandbox analyses.
///
/// Runs forever. Tasks that exceed `task_ttl` are expired with a warning
/// finding rather than leaking memory or stalling the verdict forever.
/// Should be spawned once at startup.
pub async fn start_poller(cache: Arc<CacheManager>, task_ttl: Duration) {
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        if let Some(sandbox) = global() {
            poll_once(sandbox, cache.as_ref(), task_ttl).await;
        }
    }
}

/// How often the poller checks on pending tasks.
const POLL_INTERVAL: Duration = Duration::from_secs(10);

/// Poll every pending task once. Extracted from the poller loop so tests can
/// drive it directly.
pub async fn poll_once(sandbox: &dyn SandboxAnalyzer, cache: &CacheManager, task_ttl: Duration) {
    let task_ids: Vec<String> = {
        let Some(tasks) = PENDING_TASKS.get() else {
            return;
        };
        match tasks.lock() {
            Ok(m) => m.keys().cloned().collect(),
            Err(_) => return,
        }
    };

    if task_ids.is_empty() {
        return;
    }

    tracing::debug!(count = task_ids.len(), "polling sandbox tasks");

    for task_id in task_ids {
        poll_task(&task_id, sandbox, cache, task_ttl).await;
    }
}

/// Poll a single task: expire, advance, or finish it.
async fn poll_task(
    task_id: &str,
    sandbox: &dyn SandboxAnalyzer,
    cache: &CacheManager,
    task_ttl: Duration,
) {
    // Expiry applies regardless of sandbox state: a task the sandbox never
    // finishes must not leak memory or hold the verdict hostage forever.
    if let Some(task) = peek_pending_task(task_id) {
        if task.submitted_at.elapsed() > task_ttl {
            let Some(task) = take_pending_task(task_id) else {
                return;
            };
            let report = merge_failure(&task, "sandbox.timeout", "sandbox analysis timed out");
            tracing::warn!(task_id = %task_id, "sandbox task expired");
            write_back(&task, &report, cache).await;
            return;
        }
    }

    let state = match sandbox.task_state(task_id).await {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(task_id = %task_id, error = %err, "sandbox state check failed");
            return;
        }
    };

    match state {
        TaskState::Pending => {
            tracing::debug!(task_id = %task_id, "sandbox task still pending");
        }
        TaskState::Failed => {
            let Some(task) = take_pending_task(task_id) else {
                return;
            };
            let report = merge_failure(&task, "sandbox.error", "sandbox analysis failed");
            tracing::warn!(task_id = %task_id, "sandbox task failed");
            write_back(&task, &report, cache).await;
        }
        TaskState::Finished => {
            // Fetch the report BEFORE removing the task: a transient fetch
            // failure keeps the task for the next poll instead of losing the
            // analysis.
            let sandbox_report = match sandbox.get_report(task_id).await {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(
                        task_id = %task_id,
                        error = %err,
                        "sandbox report fetch failed; will retry"
                    );
                    return;
                }
            };

            let Some(task) = take_pending_task(task_id) else {
                return;
            };

            let report = merge_findings(&task, &sandbox_report);
            tracing::info!(
                task_id = %task_id,
                verdict = ?sandbox_report.verdict,
                "sandbox analysis completed"
            );
            write_back(&task, &report, cache).await;
        }
    }
}

/// Merge sandbox findings into the original report and re-decide the policy
/// with the configuration captured at submit time.
///
/// Uses `verdict::decide` (NOT bare `fuse`) and then escalates stage errors,
/// exactly like the synchronous scan path: `fuse` only recomputes
/// verdict/score and leaves `action`/`shadowed` at their first-scan values —
/// a payload first scanned Clean (`action: Allow`) that the sandbox later
/// judges malicious would keep `Allow` and be delivered straight from the
/// cache on every subsequent hit (P0-1). `decide` is idempotent here: the
/// exception prefixes were already applied to the first-scan findings, and
/// re-applying them downgrades nothing twice.
fn merge_findings(
    task: &PendingTask,
    sandbox_report: &SandboxReport,
) -> crate::pipeline::ScanReport {
    let mut report = task.scan_report.clone();
    report.findings.extend(to_findings(sandbox_report));
    refinalize(&mut report, &task.fusion_cfg);
    report
}

/// Record a sandbox failure against the original report and re-decide.
fn merge_failure(task: &PendingTask, rule_id: &str, message: &str) -> crate::pipeline::ScanReport {
    let mut report = task.scan_report.clone();
    report.findings.push(Finding::new(
        Engine::Sandbox,
        rule_id,
        Severity::Warn,
        message,
    ));
    refinalize(&mut report, &task.fusion_cfg);
    report
}

/// Recompute the full policy decision for a merged report: fusion, tiered
/// action, shadow handling and the fail-closed stage-error escalation —
/// one helper so the two merge paths cannot drift apart again.
fn refinalize(report: &mut crate::pipeline::ScanReport, cfg: &crate::config::ScanConfig) {
    let decision = crate::pipeline::verdict::decide(&mut report.findings, cfg);
    report.verdict = decision.verdict;
    report.score = decision.score;
    report.action = decision.action;
    report.shadowed = decision.shadowed;
    crate::pipeline::escalate_stage_errors(report, cfg);
}

/// Write the enriched report to the scan cache under the task's cache key.
async fn write_back(
    task: &PendingTask,
    report: &crate::pipeline::ScanReport,
    cache: &CacheManager,
) {
    if !cache.is_enabled() {
        return;
    }
    let entry = CachedEntry::new(task.payload_hash.clone(), report.clone());
    cache.set(&task.cache_key, &entry).await;
    tracing::info!(
        task_id = %task.scan_report.id,
        key = %task.cache_key,
        verdict = ?report.verdict,
        "sandbox result written to cache"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_disabled() {
        let cfg = SandboxConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.backend, "cuckoo");
    }

    #[test]
    fn sandbox_verdict_serializes() {
        let v = SandboxVerdict::Malicious;
        let json = serde_json::to_string(&v).unwrap();
        assert!(json.contains("malicious"));
    }

    #[test]
    fn sandbox_report_serializes() {
        let report = SandboxReport {
            verdict: SandboxVerdict::Suspicious,
            score: 0.6,
            behaviors: vec![],
            network: vec![],
            filesystem: vec![],
            registry: vec![],
            duration_ms: 5000,
            task_id: "123".to_string(),
        };
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("suspicious"));
        assert!(json.contains("123"));
    }

    /// Helper: a PendingTask whose first scan came back Clean/Allow.
    fn clean_scan_task(cfg: crate::config::ScanConfig) -> PendingTask {
        let scan_report = crate::pipeline::ScanReport {
            id: "scan-1".to_string(),
            verdict: crate::pipeline::Verdict::Clean,
            score: 0.0,
            findings: vec![],
            elapsed_ms: 5,
            cached: false,
            action: crate::pipeline::Action::Allow,
            shadowed: false,
            explain: None,
            coverage: Vec::new(),
        };
        PendingTask {
            cache_key: "prefix:scan:deadbeef".to_string(),
            payload_hash: "deadbeef".to_string(),
            scan_report,
            fusion_cfg: cfg,
            submitted_at: std::time::Instant::now(),
        }
    }

    fn sandbox_report(verdict: SandboxVerdict, score: f32) -> SandboxReport {
        SandboxReport {
            verdict,
            score,
            behaviors: vec![],
            network: vec![],
            filesystem: vec![],
            registry: vec![],
            duration_ms: 5000,
            task_id: "123".to_string(),
        }
    }

    /// Positive (P0-1): a first-scan Clean/Allow payload that the sandbox
    /// later judges malicious must have its ACTION recomputed — the cached
    /// report blocks, it is not delivered with the stale `Allow`.
    #[test]
    fn merge_malicious_recomputes_action_to_block() {
        let task = clean_scan_task(crate::config::ScanConfig::default());
        let merged = merge_findings(&task, &sandbox_report(SandboxVerdict::Malicious, 0.9));
        assert_eq!(merged.verdict, crate::pipeline::Verdict::Malicious);
        assert_eq!(merged.action, crate::pipeline::Action::Block);
        assert!(!merged.shadowed);
        assert!(merged.should_block(), "cached hit must enforce the block");
    }

    /// Negative (P0-1): a sandbox Clean result adds no finding — the merged
    /// report stays Clean/Allow (no false escalation).
    #[test]
    fn merge_clean_keeps_allow() {
        let task = clean_scan_task(crate::config::ScanConfig::default());
        let merged = merge_findings(&task, &sandbox_report(SandboxVerdict::Clean, 0.1));
        assert_eq!(merged.verdict, crate::pipeline::Verdict::Clean);
        assert_eq!(merged.action, crate::pipeline::Action::Allow);
        assert!(!merged.should_block());
    }

    /// Switch (P0-1): shadow mode still governs the merged decision — a
    /// malicious sandbox verdict is recorded (Monitor, shadowed) but not
    /// enforced.
    #[test]
    fn merge_honors_shadow_mode() {
        let cfg = crate::config::ScanConfig {
            shadow_mode: true,
            ..Default::default()
        };
        let task = clean_scan_task(cfg.clone());
        let merged = merge_findings(&task, &sandbox_report(SandboxVerdict::Malicious, 0.9));
        assert_eq!(merged.verdict, crate::pipeline::Verdict::Malicious);
        assert_eq!(merged.action, crate::pipeline::Action::Monitor);
        assert!(merged.shadowed);
        assert!(!merged.should_block());
    }

    /// Boundary / fail-closed (P0-1): a sandbox failure is a stage error —
    /// with the default `fail_closed_on_stage_error = true` the merged
    /// report escalates to Error/Block instead of staying at the first
    /// scan's Warn-level Suspicious/Monitor.
    #[test]
    fn merge_failure_escalates_under_fail_closed() {
        let task = clean_scan_task(crate::config::ScanConfig::default());
        let merged = merge_failure(&task, "sandbox.timeout", "sandbox timed out");
        assert_eq!(merged.verdict, crate::pipeline::Verdict::Error);
        assert_eq!(merged.action, crate::pipeline::Action::Block);
        assert!(merged.should_block());
    }

    /// Switch (P0-1): operators who opted out of fail-closed stage errors
    /// get the fused (Suspicious/Monitor) outcome, not a silent Allow.
    #[test]
    fn merge_failure_without_fail_closed_still_monitors() {
        let cfg = crate::config::ScanConfig {
            fail_closed_on_stage_error: false,
            ..Default::default()
        };
        let task = clean_scan_task(cfg);
        let merged = merge_failure(&task, "sandbox.error", "sandbox unreachable");
        // sandbox.error alone is a Warn -> Suspicious -> Monitor (recorded).
        assert_eq!(merged.verdict, crate::pipeline::Verdict::Suspicious);
        assert_eq!(merged.action, crate::pipeline::Action::Monitor);
        assert!(!merged.should_block());
    }

    #[test]
    fn to_findings_converts_malicious() {
        let report = SandboxReport {
            verdict: SandboxVerdict::Malicious,
            score: 0.9,
            behaviors: vec![],
            network: vec![],
            filesystem: vec![],
            registry: vec![],
            duration_ms: 5000,
            task_id: "123".to_string(),
        };
        let findings = to_findings(&report);
        assert!(!findings.is_empty());
        assert_eq!(findings[0].severity, Severity::Critical);
    }

    #[test]
    fn to_findings_converts_suspicious() {
        let report = SandboxReport {
            verdict: SandboxVerdict::Suspicious,
            score: 0.6,
            behaviors: vec![],
            network: vec![],
            filesystem: vec![],
            registry: vec![],
            duration_ms: 5000,
            task_id: "123".to_string(),
        };
        let findings = to_findings(&report);
        assert!(!findings.is_empty());
        assert_eq!(findings[0].severity, Severity::Warn);
    }

    #[test]
    fn to_findings_skips_clean() {
        let report = SandboxReport {
            verdict: SandboxVerdict::Clean,
            score: 0.1,
            behaviors: vec![],
            network: vec![],
            filesystem: vec![],
            registry: vec![],
            duration_ms: 5000,
            task_id: "123".to_string(),
        };
        let findings = to_findings(&report);
        assert!(findings.is_empty());
    }

    #[test]
    fn client_rejects_empty_endpoint() {
        let cfg = SandboxConfig::default();
        let result = HttpSandboxClient::new(&cfg);
        assert!(result.is_err());
    }

    #[test]
    fn client_accepts_valid_config() {
        let cfg = SandboxConfig {
            endpoint: "http://localhost:8090".to_string(),
            ..Default::default()
        };
        let result = HttpSandboxClient::new(&cfg);
        assert!(result.is_ok());
    }

    #[test]
    fn to_findings_skips_pending() {
        let report = SandboxReport {
            verdict: SandboxVerdict::Pending,
            score: 0.0,
            behaviors: vec![],
            network: vec![],
            filesystem: vec![],
            registry: vec![],
            duration_ms: 0,
            task_id: "123".to_string(),
        };
        let findings = to_findings(&report);
        assert!(findings.is_empty());
    }

    #[test]
    fn to_findings_converts_error() {
        let report = SandboxReport {
            verdict: SandboxVerdict::Error,
            score: 1.0,
            behaviors: vec![],
            network: vec![],
            filesystem: vec![],
            registry: vec![],
            duration_ms: 0,
            task_id: "123".to_string(),
        };
        let findings = to_findings(&report);
        assert!(!findings.is_empty());
        assert_eq!(findings[0].severity, Severity::Warn);
    }

    #[test]
    fn to_findings_includes_behaviors() {
        let report = SandboxReport {
            verdict: SandboxVerdict::Malicious,
            score: 0.9,
            behaviors: vec![BehaviorIndicator {
                category: "execution".to_string(),
                name: "shell_exec".to_string(),
                severity: "high".to_string(),
                description: "Executed shell command".to_string(),
            }],
            network: vec![],
            filesystem: vec![],
            registry: vec![],
            duration_ms: 5000,
            task_id: "123".to_string(),
        };
        let findings = to_findings(&report);
        assert_eq!(findings.len(), 2); // 1 verdict + 1 behavior
    }

    #[test]
    fn to_findings_behavior_severity_mapping() {
        // critical → Critical
        let report = SandboxReport {
            verdict: SandboxVerdict::Malicious,
            score: 0.9,
            behaviors: vec![BehaviorIndicator {
                category: "persistence".to_string(),
                name: "autorun".to_string(),
                severity: "critical".to_string(),
                description: "Installed autorun".to_string(),
            }],
            network: vec![],
            filesystem: vec![],
            registry: vec![],
            duration_ms: 5000,
            task_id: "123".to_string(),
        };
        let findings = to_findings(&report);
        let behavior_finding = findings
            .iter()
            .find(|f| f.rule_id.contains("persistence"))
            .unwrap();
        assert_eq!(behavior_finding.severity, Severity::Critical);

        // medium → Warn
        let report = SandboxReport {
            verdict: SandboxVerdict::Suspicious,
            score: 0.6,
            behaviors: vec![BehaviorIndicator {
                category: "evasion".to_string(),
                name: "sleep".to_string(),
                severity: "medium".to_string(),
                description: "Used sleep for evasion".to_string(),
            }],
            network: vec![],
            filesystem: vec![],
            registry: vec![],
            duration_ms: 5000,
            task_id: "123".to_string(),
        };
        let findings = to_findings(&report);
        let behavior_finding = findings
            .iter()
            .find(|f| f.rule_id.contains("evasion"))
            .unwrap();
        assert_eq!(behavior_finding.severity, Severity::Warn);

        // low → Info
        let report = SandboxReport {
            verdict: SandboxVerdict::Clean,
            score: 0.1,
            behaviors: vec![BehaviorIndicator {
                category: "collection".to_string(),
                name: "read_file".to_string(),
                severity: "low".to_string(),
                description: "Read system file".to_string(),
            }],
            network: vec![],
            filesystem: vec![],
            registry: vec![],
            duration_ms: 5000,
            task_id: "123".to_string(),
        };
        let findings = to_findings(&report);
        let behavior_finding = findings
            .iter()
            .find(|f| f.rule_id.contains("collection"))
            .unwrap();
        assert_eq!(behavior_finding.severity, Severity::Info);
    }

    #[test]
    fn sandbox_verdict_pending_serializes() {
        let v = SandboxVerdict::Pending;
        let json = serde_json::to_string(&v).unwrap();
        assert!(json.contains("pending"));
    }

    // -----------------------------------------------------------------------
    // Report parsing
    // -----------------------------------------------------------------------

    #[test]
    fn parse_cuckoo_report_populates_all_sections() {
        let v = serde_json::json!({
            "info": {"score": 7.5},
            "behavior": {
                "summary": {
                    "executes_commands": ["cmd.exe /c whoami"],
                    "writes_files": ["C:\\evil.exe"],
                    "registry_written": ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"]
                },
                "files": {"created": ["C:\\evil.exe"]}
            },
            "network": {
                "dns": [{"request": "evil.example.com", "type": "A"}],
                "http": [{"host": "evil.example.com", "port": 8080}]
            }
        });

        let report = parse_cuckoo_report(&v, "t1").unwrap();
        assert_eq!(report.verdict, SandboxVerdict::Suspicious); // 0.75
        assert!((report.score - 0.75).abs() < 1e-6);
        assert!(report
            .behaviors
            .iter()
            .any(|b| b.category == "executes_commands" && b.severity == "high"));
        assert!(report
            .behaviors
            .iter()
            .any(|b| b.category == "registry_written"));
        assert!(report
            .network
            .iter()
            .any(|n| n.protocol == "dns" && n.domain == "evil.example.com"));
        assert!(report
            .network
            .iter()
            .any(|n| n.protocol == "http" && n.port == 8080));
        assert!(report
            .filesystem
            .iter()
            .any(|f| f.action == "created" && f.path == "C:\\evil.exe"));
        assert!(report.registry.iter().any(|r| r.key.contains("Run")));
    }

    #[test]
    fn parse_cuckoo_report_missing_score_is_error() {
        let v = serde_json::json!({"info": {}});
        assert!(parse_cuckoo_report(&v, "t1").is_err());
    }

    #[test]
    fn parse_cuckoo_report_caps_behaviors() {
        let mut summary = serde_json::Map::new();
        for i in 0..30 {
            summary.insert(
                format!("category_{i}"),
                serde_json::json!([format!("action_{i}")]),
            );
        }
        let v = serde_json::json!({"info": {"score": 9.0}, "behavior": {"summary": summary}});
        let report = parse_cuckoo_report(&v, "t1").unwrap();
        assert_eq!(report.verdict, SandboxVerdict::Malicious);
        assert!(report.behaviors.len() <= MAX_BEHAVIORS);
    }

    #[test]
    fn parse_joe_report_maps_score_and_behaviors() {
        let v = serde_json::json!({
            "score": 85,
            "behavior": {"malware": ["Ransomware activity"]}
        });
        let report = parse_joe_report(&v, "t2").unwrap();
        assert_eq!(report.verdict, SandboxVerdict::Malicious); // 0.85
        assert_eq!(report.behaviors.len(), 1);
        assert_eq!(report.behaviors[0].severity, "high");
    }

    #[test]
    fn parse_joe_report_missing_score_is_error() {
        assert!(parse_joe_report(&serde_json::json!({}), "t2").is_err());
    }

    // -----------------------------------------------------------------------
    // Pending task registry + poller
    // -----------------------------------------------------------------------

    /// Serializes tests that touch the process-global pending-task registry.
    ///
    /// A `tokio::sync::Mutex` rather than a `std::sync::Mutex`: five of the
    /// callers are `async` tests that hold the guard across an `.await` on
    /// `poll_once`. Blocking a thread while holding a non-async mutex across an
    /// await point is a real deadlock pattern — if the runtime ever needed to
    /// schedule another task on that thread, it could not, and the guard would
    /// never be released. An async-aware mutex yields instead of blocking, so
    /// the serialization this test needs is preserved without the hazard.
    static REGISTRY_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Acquire the registry lock in an async test. One place, so the five async
    /// tests and the one synchronous test (which must use `blocking_lock`) cannot
    /// drift apart.
    async fn registry_guard() -> tokio::sync::MutexGuard<'static, ()> {
        REGISTRY_LOCK.lock().await
    }

    /// In-memory cache store that records what was written.
    #[derive(Default)]
    struct MemoryStore {
        entries: std::sync::Mutex<std::collections::HashMap<String, CachedEntry>>,
    }

    #[async_trait::async_trait]
    impl crate::cache::CacheStore for MemoryStore {
        async fn get(&self, key: &str) -> crate::Result<Option<CachedEntry>> {
            Ok(self.entries.lock().unwrap().get(key).cloned())
        }
        async fn set(&self, key: &str, entry: &CachedEntry) -> crate::Result<()> {
            self.entries
                .lock()
                .unwrap()
                .insert(key.to_owned(), entry.clone());
            Ok(())
        }
        fn name(&self) -> &str {
            "memory"
        }
    }

    /// Configurable sandbox backend for poller tests.
    struct MockSandbox {
        state: TaskState,
        /// `None` makes `get_report` fail (transient fetch error).
        report: Option<SandboxReport>,
    }

    #[async_trait::async_trait]
    impl SandboxAnalyzer for MockSandbox {
        async fn analyze(&self, _payload: &[u8], _filename: &str) -> Result<SandboxReport> {
            Err(Error::Other(anyhow::anyhow!("not used in tests")))
        }
        async fn submit(&self, _payload: &[u8], _filename: &str) -> Result<String> {
            Ok("mock-task".to_string())
        }
        async fn status(&self, _task_id: &str) -> Result<SandboxVerdict> {
            Ok(match self.state {
                TaskState::Finished => SandboxVerdict::Clean,
                TaskState::Failed => SandboxVerdict::Error,
                TaskState::Pending => SandboxVerdict::Pending,
            })
        }
        async fn task_state(&self, _task_id: &str) -> Result<TaskState> {
            Ok(self.state)
        }
        async fn get_report(&self, task_id: &str) -> Result<SandboxReport> {
            self.report
                .clone()
                .ok_or_else(|| Error::Other(anyhow::anyhow!("report fetch failed for {task_id}")))
        }
        fn backend_name(&self) -> &str {
            "mock"
        }
    }

    fn sample_report(verdict: SandboxVerdict) -> SandboxReport {
        let score = match verdict {
            SandboxVerdict::Malicious => 0.9,
            SandboxVerdict::Suspicious => 0.6,
            SandboxVerdict::Clean => 0.1,
            SandboxVerdict::Pending => 0.0,
            SandboxVerdict::Error => 1.0,
        };
        SandboxReport {
            verdict,
            score,
            behaviors: vec![],
            network: vec![],
            filesystem: vec![],
            registry: vec![],
            duration_ms: 0,
            task_id: "mock-task".to_string(),
        }
    }

    fn sample_pending(cache_key: &str, submitted_ago: Duration) -> PendingTask {
        PendingTask {
            cache_key: cache_key.to_string(),
            payload_hash: "hash123".to_string(),
            scan_report: crate::pipeline::ScanReport {
                id: "scan-1".to_string(),
                verdict: crate::pipeline::Verdict::Clean,
                score: 0.0,
                findings: vec![],
                elapsed_ms: 1,
                cached: false,
                action: crate::pipeline::Action::Allow,
                shadowed: false,
                explain: None,
                coverage: Vec::new(),
            },
            fusion_cfg: crate::config::ScanConfig::default(),
            submitted_at: std::time::Instant::now() - submitted_ago,
        }
    }

    #[test]
    fn pending_task_registry_roundtrip() {
        let _guard = REGISTRY_LOCK.blocking_lock();
        let _ = register_pending_task("task-reg".into(), sample_pending("key-x", Duration::ZERO));
        let task = peek_pending_task("task-reg").expect("registered task");
        assert_eq!(task.cache_key, "key-x");
        let taken = take_pending_task("task-reg").expect("taken task");
        assert_eq!(taken.cache_key, "key-x");
        assert!(peek_pending_task("task-reg").is_none());
    }

    #[test]
    fn merge_findings_uses_captured_config() {
        // A sandbox Suspicious verdict contributes a Warn finding (weight 0.4).
        // With the default suspect threshold (0.3) that reads Suspicious; with
        // a captured threshold of 0.95 it must stay Clean — proving the merge
        // uses the live config, not ScanConfig::default().
        let report = sample_report(SandboxVerdict::Suspicious);

        let default_task = sample_pending("k", Duration::ZERO);
        let merged_default = merge_findings(&default_task, &report);
        assert_eq!(merged_default.verdict, crate::pipeline::Verdict::Suspicious);

        let mut custom_task = sample_pending("k", Duration::ZERO);
        custom_task.fusion_cfg = crate::config::ScanConfig {
            suspect_threshold: 0.95,
            ..Default::default()
        };
        let merged_custom = merge_findings(&custom_task, &report);
        assert_eq!(merged_custom.verdict, crate::pipeline::Verdict::Clean);
        assert!(merged_custom
            .findings
            .iter()
            .any(|f| f.rule_id == "sandbox.suspicious"));
    }

    #[tokio::test]
    async fn poll_once_writes_result_under_full_cache_key() {
        // Regression: the writeback must use the full scan-path cache key
        // (`{prefix}:scan:{sha256}`), not the bare payload hash.
        let _guard = registry_guard().await;
        let store = Arc::new(MemoryStore::default());
        let cache = CacheManager::new(Some(store.clone()), None);
        let cache_key = "zephyr:scan:abc123";

        let _ = register_pending_task(
            "task-finished".into(),
            sample_pending(cache_key, Duration::from_secs(1)),
        );
        let mock = MockSandbox {
            state: TaskState::Finished,
            report: Some(sample_report(SandboxVerdict::Malicious)),
        };

        poll_once(&mock, &cache, Duration::from_secs(60)).await;

        assert!(peek_pending_task("task-finished").is_none());
        let entry = store
            .entries
            .lock()
            .unwrap()
            .get(cache_key)
            .cloned()
            .expect("result must be cached under the scan path's cache key");
        assert!(entry
            .report
            .findings
            .iter()
            .any(|f| f.rule_id == "sandbox.malicious"));
        assert_eq!(entry.report.verdict, crate::pipeline::Verdict::Malicious);
    }

    #[tokio::test]
    async fn poll_once_keeps_task_on_report_fetch_failure() {
        // Regression: a transient report-fetch failure must not lose the
        // analysis — the task stays registered for the next poll.
        let _guard = registry_guard().await;
        let cache = CacheManager::disabled();

        let _ = register_pending_task(
            "task-fetchfail".into(),
            sample_pending("k2", Duration::from_secs(1)),
        );
        let mock = MockSandbox {
            state: TaskState::Finished,
            report: None, // get_report fails
        };

        poll_once(&mock, &cache, Duration::from_secs(60)).await;

        assert!(
            peek_pending_task("task-fetchfail").is_some(),
            "task must survive a transient report fetch failure"
        );
        take_pending_task("task-fetchfail"); // cleanup
    }

    #[tokio::test]
    async fn poll_once_failed_task_writes_error_finding() {
        let _guard = registry_guard().await;
        let store = Arc::new(MemoryStore::default());
        let cache = CacheManager::new(Some(store.clone()), None);

        let _ = register_pending_task(
            "task-failed".into(),
            sample_pending("k3", Duration::from_secs(1)),
        );
        let mock = MockSandbox {
            state: TaskState::Failed,
            report: None,
        };

        poll_once(&mock, &cache, Duration::from_secs(60)).await;

        assert!(peek_pending_task("task-failed").is_none());
        let entry = store
            .entries
            .lock()
            .unwrap()
            .get("k3")
            .cloned()
            .expect("failed analysis must be surfaced, not silently dropped");
        assert!(entry
            .report
            .findings
            .iter()
            .any(|f| f.rule_id == "sandbox.error"));
    }

    #[tokio::test]
    async fn poll_once_expires_stale_tasks() {
        let _guard = registry_guard().await;
        let store = Arc::new(MemoryStore::default());
        let cache = CacheManager::new(Some(store.clone()), None);

        let _ = register_pending_task(
            "task-expired".into(),
            sample_pending("k4", Duration::from_secs(3600)),
        );
        let mock = MockSandbox {
            state: TaskState::Pending,
            report: None,
        };

        poll_once(&mock, &cache, Duration::from_secs(60)).await;

        assert!(
            peek_pending_task("task-expired").is_none(),
            "tasks older than the TTL must be expired"
        );
        let entry = store
            .entries
            .lock()
            .unwrap()
            .get("k4")
            .cloned()
            .expect("expiry must be surfaced as a finding");
        assert!(entry
            .report
            .findings
            .iter()
            .any(|f| f.rule_id == "sandbox.timeout"));
    }

    #[tokio::test]
    async fn poll_once_keeps_pending_tasks() {
        let _guard = registry_guard().await;
        let cache = CacheManager::disabled();

        let _ = register_pending_task(
            "task-pending".into(),
            sample_pending("k5", Duration::from_secs(1)),
        );
        let mock = MockSandbox {
            state: TaskState::Pending,
            report: None,
        };

        poll_once(&mock, &cache, Duration::from_secs(60)).await;

        assert!(peek_pending_task("task-pending").is_some());
        take_pending_task("task-pending"); // cleanup
    }
}
