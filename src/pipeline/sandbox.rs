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

/// Tracks pending sandbox analyses (task_id → (payload_hash, scan_report)).
static PENDING_TASKS: OnceLock<Mutex<HashMap<String, PendingTask>>> = OnceLock::new();

/// Pending sandbox task with original scan report for merging.
#[derive(Debug, Clone)]
pub struct PendingTask {
    pub payload_hash: String,
    pub scan_report: crate::pipeline::ScanReport,
}

/// Register a pending sandbox task.
fn register_pending_task(task_id: String, payload_hash: String, scan_report: crate::pipeline::ScanReport) {
    let tasks = PENDING_TASKS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut map) = tasks.lock() {
        map.insert(task_id, PendingTask {
            payload_hash,
            scan_report,
        });
    }
}

/// Remove and return pending task for a completed task.
fn take_pending_task(task_id: &str) -> Option<PendingTask> {
    let tasks = PENDING_TASKS.get()?;
    let mut map = tasks.lock().ok()?;
    map.remove(task_id)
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
            return Err(Error::Other(anyhow::anyhow!(
                "sandbox endpoint is empty"
            )));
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

    /// Analyze using Cuckoo Sandbox API.
    async fn analyze_cuckoo(&self, payload: &[u8], filename: &str) -> Result<SandboxReport> {
        if payload.len() > self.max_file_size {
            return Err(Error::Other(anyhow::anyhow!(
                "file size {} exceeds maximum {}",
                payload.len(),
                self.max_file_size
            )));
        }

        // Submit file to Cuckoo
        let submit_url = format!("{}/tasks/create/file", self.endpoint);
        let form = reqwest::multipart::Form::new()
            .part("file", reqwest::multipart::Part::bytes(payload.to_vec()).file_name(filename.to_string()));

        let mut request = self.client.post(&submit_url).multipart(form);
        if !self.api_key.is_empty() {
            request = request.bearer_auth(&self.api_key);
        }

        let response = request
            .send()
            .await
            .map_err(|e| Error::Other(anyhow::anyhow!("cuckoo submit failed: {e}")))?;

        if !response.status().is_success() {
            return Err(Error::Other(anyhow::anyhow!(
                "cuckoo returned HTTP {}",
                response.status()
            )));
        }

        let submit_result: CuckooSubmitResponse = response
            .json()
            .await
            .map_err(|e| Error::Other(anyhow::anyhow!("cuckoo response parse failed: {e}")))?;

        let task_id = submit_result.task_id.to_string();

        // Poll for results
        let report = self.poll_cuckoo_report(&task_id).await?;
        Ok(report)
    }

    /// Poll Cuckoo for analysis results.
    async fn poll_cuckoo_report(&self, task_id: &str) -> Result<SandboxReport> {
        let status_url = format!("{}/tasks/view/{}", self.endpoint, task_id);
        let deadline = std::time::Instant::now() + self.timeout;

        loop {
            if std::time::Instant::now() > deadline {
                return Err(Error::Other(anyhow::anyhow!(
                    "sandbox analysis timeout after {}s",
                    self.timeout.as_secs()
                )));
            }

            let response = self
                .client
                .get(&status_url)
                .send()
                .await
                .map_err(|e| Error::Other(anyhow::anyhow!("cuckoo status check failed: {e}")))?;

            let status: CuckooTaskResponse = response
                .json()
                .await
                .map_err(|e| Error::Other(anyhow::anyhow!("cuckoo status parse failed: {e}")))?;

            match status.task.status.as_str() {
                "reported" | "completed" => {
                    return self.get_cuckoo_report(task_id).await;
                }
                "failed_analysis" | "failed_processing" => {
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
                _ => {
                    // Still running, wait and retry
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    }

    /// Fetch completed Cuckoo report.
    async fn get_cuckoo_report(&self, task_id: &str) -> Result<SandboxReport> {
        let report_url = format!("{}/tasks/report/{}/json", self.endpoint, task_id);
        let response = self
            .client
            .get(&report_url)
            .send()
            .await
            .map_err(|e| Error::Other(anyhow::anyhow!("cuckoo report fetch failed: {e}")))?;

        let report: CuckooReport = response
            .json()
            .await
            .map_err(|e| Error::Other(anyhow::anyhow!("cuckoo report parse failed: {e}")))?;

        // Convert Cuckoo report to our format
        let score = report.info.score / 10.0; // Cuckoo uses 0-10 scale
        let verdict = if score >= 0.8 {
            SandboxVerdict::Malicious
        } else if score >= 0.5 {
            SandboxVerdict::Suspicious
        } else {
            SandboxVerdict::Clean
        };

        // Parse behavioral data from Cuckoo report
        let behaviors = parse_cuckoo_behaviors(&report);
        let network = parse_cuckoo_network(&report);
        let filesystem = parse_cuckoo_filesystem(&report);
        let registry = parse_cuckoo_registry(&report);

        Ok(SandboxReport {
            verdict,
            score,
            behaviors,
            network,
            filesystem,
            registry,
            duration_ms: 0,
            task_id: task_id.to_string(),
        })
    }

    /// Analyze using Joe Sandbox API.
    async fn analyze_joe(&self, payload: &[u8], filename: &str) -> Result<SandboxReport> {
        // Joe Sandbox API implementation
        // Similar pattern to Cuckoo but different endpoint format
        Err(Error::Other(anyhow::anyhow!(
            "Joe Sandbox backend not yet implemented"
        )))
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
        if payload.len() > self.max_file_size {
            return Err(Error::Other(anyhow::anyhow!(
                "file size {} exceeds maximum {}",
                payload.len(),
                self.max_file_size
            )));
        }

        let submit_url = format!("{}/tasks/create/file", self.endpoint);
        let form = reqwest::multipart::Form::new()
            .part("file", reqwest::multipart::Part::bytes(payload.to_vec()).file_name(filename.to_string()));

        let mut request = self.client.post(&submit_url).multipart(form);
        if !self.api_key.is_empty() {
            request = request.bearer_auth(&self.api_key);
        }

        let response = request
            .send()
            .await
            .map_err(|e| Error::Other(anyhow::anyhow!("sandbox submit failed: {e}")))?;

        if !response.status().is_success() {
            return Err(Error::Other(anyhow::anyhow!(
                "sandbox returned HTTP {}",
                response.status()
            )));
        }

        let result: CuckooSubmitResponse = response
            .json()
            .await
            .map_err(|e| Error::Other(anyhow::anyhow!("sandbox response parse failed: {e}")))?;

        Ok(result.task_id.to_string())
    }

    async fn status(&self, task_id: &str) -> Result<SandboxVerdict> {
        let status_url = format!("{}/tasks/view/{}", self.endpoint, task_id);
        let response = self
            .client
            .get(&status_url)
            .send()
            .await
            .map_err(|e| Error::Other(anyhow::anyhow!("sandbox status check failed: {e}")))?;

        let status: CuckooTaskResponse = response
            .json()
            .await
            .map_err(|e| Error::Other(anyhow::anyhow!("sandbox status parse failed: {e}")))?;

        Ok(match status.task.status.as_str() {
            "reported" | "completed" => {
                // Fetch the actual report to determine verdict
                self.get_cuckoo_report(task_id).await?.verdict
            }
            "failed_analysis" | "failed_processing" => SandboxVerdict::Error,
            _ => SandboxVerdict::Pending, // Still running
        })
    }

    async fn get_report(&self, task_id: &str) -> Result<SandboxReport> {
        self.get_cuckoo_report(task_id).await
    }

    fn backend_name(&self) -> &str {
        &self.backend
    }
}

// ---------------------------------------------------------------------------
// Cuckoo Sandbox API response types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CuckooSubmitResponse {
    task_id: i64,
}

#[derive(Debug, Deserialize)]
struct CuckooTaskResponse {
    task: CuckooTask,
}

#[derive(Debug, Deserialize)]
struct CuckooTask {
    status: String,
}

#[derive(Debug, Deserialize)]
struct CuckooReport {
    info: CuckooInfo,
}

#[derive(Debug, Deserialize)]
struct CuckooInfo {
    score: f32,
}

/// Parse behaviors from Cuckoo report.
fn parse_cuckoo_behaviors(report: &CuckooReport) -> Vec<BehaviorIndicator> {
    // Cuckoo behavior structure varies by version
    // For now, return empty - full parsing requires version-specific handling
    vec![]
}

/// Parse network activity from Cuckoo report.
fn parse_cuckoo_network(report: &CuckooReport) -> Vec<NetworkActivity> {
    // Cuckoo network structure varies by version
    vec![]
}

/// Parse filesystem activity from Cuckoo report.
fn parse_cuckoo_filesystem(report: &CuckooReport) -> Vec<FileActivity> {
    // Cuckoo filesystem structure varies by version
    vec![]
}

/// Parse registry activity from Cuckoo report.
fn parse_cuckoo_registry(report: &CuckooReport) -> Vec<RegistryActivity> {
    // Cuckoo registry structure varies by version
    vec![]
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
            Engine::Ai,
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

/// Submit file to sandbox and track for background polling.
///
/// Returns immediately after submission. Background task will poll for
/// results and write to cache when complete.
pub async fn submit_and_track(
    payload: &[u8],
    payload_hash: String,
    scan_report: crate::pipeline::ScanReport,
    filename: &str,
) -> Result<String> {
    let sandbox = global()
        .ok_or_else(|| Error::Other(anyhow::anyhow!("sandbox not initialized")))?;

    let task_id = sandbox.submit(payload, filename).await?;
    register_pending_task(task_id.clone(), payload_hash, scan_report);

    tracing::info!(task_id = %task_id, "sandbox analysis submitted and tracked");
    Ok(task_id)
}

/// Start background polling task for pending sandbox analyses.
///
/// This task runs forever, polling sandbox status and writing results to cache.
/// Should be spawned once at startup.
pub async fn start_poller(cache: Arc<CacheManager>) {
    loop {
        tokio::time::sleep(Duration::from_secs(10)).await;

        let task_ids: Vec<String> = {
            let tasks = match PENDING_TASKS.get() {
                Some(t) => t,
                None => continue,
            };
            match tasks.lock() {
                Ok(m) => m.keys().cloned().collect(),
                Err(_) => continue,
            }
        };

        if task_ids.is_empty() {
            continue;
        }

        tracing::debug!(count = task_ids.len(), "polling sandbox tasks");

        for task_id in task_ids {
            let sandbox = match global() {
                Some(s) => s,
                None => continue,
            };

            let status = match sandbox.status(&task_id).await {
                Ok(v) => v,
                Err(err) => {
                    tracing::warn!(task_id = %task_id, error = %err, "sandbox status check failed");
                    continue;
                }
            };

            // Skip if still pending
            if status == SandboxVerdict::Pending {
                continue;
            }

            // Analysis complete - fetch full report and write to cache
            let pending = match take_pending_task(&task_id) {
                Some(p) => p,
                None => continue,
            };

            // Fetch full sandbox report
            let sandbox_report = match sandbox.get_report(&task_id).await {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(task_id = %task_id, error = %err, "failed to fetch sandbox report");
                    continue;
                }
            };

            tracing::info!(
                task_id = %task_id,
                verdict = ?sandbox_report.verdict,
                "sandbox analysis completed"
            );

            // Merge sandbox findings into original scan report
            let mut report = pending.scan_report;
            let sandbox_findings = to_findings(&sandbox_report);
            report.findings.extend(sandbox_findings);

            // Re-fuse verdict with sandbox findings
            // Use default config for fusion - sandbox findings will affect the verdict
            let (verdict, score) = crate::pipeline::verdict::fuse(&report.findings, &crate::config::ScanConfig::default());
            report.verdict = verdict;
            report.score = score;

            // Write updated report to cache
            if cache.is_enabled() {
                let entry = crate::cache::CachedEntry::new(pending.payload_hash.clone(), report.clone());
                // Use payload_hash as key for now
                cache.set(&pending.payload_hash, &entry).await;
                tracing::debug!(
                    task_id = %task_id,
                    payload_hash = %pending.payload_hash,
                    verdict = ?report.verdict,
                    "sandbox result written to cache"
                );
            }
        }
    }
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
        let behavior_finding = findings.iter().find(|f| f.rule_id.contains("persistence")).unwrap();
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
        let behavior_finding = findings.iter().find(|f| f.rule_id.contains("evasion")).unwrap();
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
        let behavior_finding = findings.iter().find(|f| f.rule_id.contains("collection")).unwrap();
        assert_eq!(behavior_finding.severity, Severity::Info);
    }

    #[test]
    fn sandbox_verdict_pending_serializes() {
        let v = SandboxVerdict::Pending;
        let json = serde_json::to_string(&v).unwrap();
        assert!(json.contains("pending"));
    }
}
