//! Webhook alert system (X3): push notifications on verdicts.
//!
//! Operators should not have to poll the report API for malicious
//! verdicts. The alert system pushes a signed webhook when a scan's
//! verdict crosses the alert threshold (default: Malicious/Block).

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

/// Alert configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertConfig {
    /// Master switch.
    pub enabled: bool,
    /// Webhook URL (must be in the allowlist).
    pub url: String,
    /// HMAC key for signing the alert body.
    pub hmac_key: String,
    /// Which verdicts trigger an alert.
    pub on_verdicts: Vec<String>, // ["malicious", "error"]
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            hmac_key: String::new(),
            on_verdicts: vec!["malicious".to_string(), "error".to_string()],
        }
    }
}

static ALERT_CONFIG: OnceLock<std::sync::RwLock<AlertConfig>> = OnceLock::new();

fn config() -> &'static std::sync::RwLock<AlertConfig> {
    ALERT_CONFIG.get_or_init(|| std::sync::RwLock::new(AlertConfig::default()))
}

/// Set the alert configuration (called from the config loader and reload).
pub fn set_config(cfg: AlertConfig) {
    if let Ok(mut slot) = config().write() {
        *slot = cfg;
    }
}

/// The current config (for the status endpoint).
pub fn current() -> AlertConfig {
    match config().try_read() {
        Ok(guard) => guard.clone(),
        Err(_) => AlertConfig::default(),
    }
}

/// An outbound alert (no payload bytes — scan metadata only).
#[derive(Debug, Serialize)]
pub struct Alert {
    pub scan_id: String,
    pub verdict: String,
    pub score: f32,
    pub rule_ids: Vec<String>,
    pub timestamp: String,
    pub tenant: String,
}

/// Fire an alert if the verdict matches the configured trigger list.
/// Non-blocking: the alert is dispatched on a spawned task; a failed
/// webhook never fails the scan.
pub fn fire_if_matching(report: &crate::pipeline::ScanReport, tenant: &str) {
    let cfg = current();
    if !cfg.enabled || cfg.url.is_empty() {
        return;
    }
    let verdict_str = format!("{:?}", report.verdict).to_lowercase();
    if !cfg.on_verdicts.contains(&verdict_str) {
        return;
    }

    let alert = Alert {
        scan_id: report.id.clone(),
        verdict: verdict_str,
        score: report.score,
        rule_ids: report
            .findings
            .iter()
            .map(|f| f.rule_id.clone())
            .take(5)
            .collect(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        tenant: tenant.to_string(),
    };

    let url = cfg.url.clone();
    let key = cfg.hmac_key.clone();
    tokio::spawn(async move {
        dispatch(&url, &key, &alert).await;
    });
}

async fn dispatch(url: &str, hmac_key: &str, alert: &Alert) {
    let body = match serde_json::to_vec(alert) {
        Ok(b) => b,
        Err(_) => return,
    };

    // Sign the body if a key is configured.
    let client = reqwest::Client::new();
    let mut req = client
        .post(url)
        .timeout(std::time::Duration::from_secs(5))
        .header("content-type", "application/json");

    if !hmac_key.is_empty() {
        let sig = crate::pipeline::rule_dist::hmac_sha256_hex(hmac_key.as_bytes(), &body);
        req = req.header("x-zephyrscan-signature", format!("hmac-sha256={sig}"));
    }

    match req.body(body).send().await {
        Ok(resp) if resp.status().is_success() => {
            tracing::info!(scan_id = %alert.scan_id, "alert delivered");
            crate::util::metrics::global().record_alert_delivered();
        }
        Ok(resp) => {
            tracing::warn!(status = %resp.status(), scan_id = %alert.scan_id, "alert rejected");
        }
        Err(err) => {
            tracing::warn!(error = %err, scan_id = %alert.scan_id, "alert delivery failed");
            crate::util::metrics::global().record_alert_failure();
        }
    }
}
