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

/// The gating decision, as a pure function so it can be pinned by tests
/// independently of the spawned dispatch: an alert fires only when the
/// channel is on, a target exists, and the verdict is subscribed.
fn passes_gates(cfg: &AlertConfig, verdict_str: &str) -> bool {
    cfg.enabled && !cfg.url.is_empty() && cfg.on_verdicts.contains(&verdict_str.to_string())
}

/// Fire an alert if the verdict matches the configured trigger list.
/// Non-blocking: the alert is dispatched on a spawned task; a failed
/// webhook never fails the scan.
pub fn fire_if_matching(report: &crate::pipeline::ScanReport, tenant: &str) {
    let cfg = current();
    let verdict_str = format!("{:?}", report.verdict).to_lowercase();
    if !passes_gates(&cfg, &verdict_str) {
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

// ── Tests ─────────────────────────────────────────────────────────────
//
// The alert channel had no tests. Its failure modes are quiet ones: a
// gate that never opens (alerts silently off), a gate that never closes
// (a webhook per scan), and an unsigned/unsigned-ambiguously body the
// receiver cannot authenticate. The dispatch test below runs a real
// one-shot HTTP server on the loopback interface, so the positive path
// is exercised end to end without external network access.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{Action, Engine, Finding, ScanReport, Severity, Verdict};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn malicious_report(id: &str) -> ScanReport {
        ScanReport {
            id: id.to_string(),
            verdict: Verdict::Malicious,
            score: 0.9,
            findings: vec![Finding::new(
                Engine::Rule,
                "test.rule.1".to_string(),
                Severity::Critical,
                "test finding".to_string(),
            )],
            elapsed_ms: 1,
            cached: false,
            action: Action::Block,
            shadowed: false,
            explain: None,
            coverage: Vec::new(),
        }
    }

    fn cfg(enabled: bool, url: &str, key: &str, on: &[&str]) -> AlertConfig {
        AlertConfig {
            enabled,
            url: url.to_string(),
            hmac_key: key.to_string(),
            on_verdicts: on.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// Serialise the tests in this module that touch the process-global alert
    /// config, and restore it afterwards.
    ///
    /// # The bug this fixes
    ///
    /// `ALERT_CONFIG` is a `OnceLock<RwLock<AlertConfig>>` — one value for the
    /// whole process. Three tests here call `set_config`, and the old guard only
    /// reset it *on drop*; it did nothing to stop two tests running at once
    /// from writing and reading the same slot. Under `cargo test` with the
    /// default parallelism they therefore clobbered each other, and
    /// `default_is_off_and_config_round_trips` failed with
    /// `left: "" right: "secret"` — its own `hmac_key` had been reset by a
    /// sibling test dropping its `Restore` between the write and the assertion.
    ///
    /// It passed in isolation and failed in company, which is the worst shape a
    /// test bug can take: it looks like a flaky product rather than a broken
    /// test. Holding a mutex for the whole test fixes both halves — the
    /// serialisation while it runs, and the reset when it ends.
    struct Restore(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

    /// Guards `ALERT_CONFIG` across the tests in this module.
    static CONFIG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    impl Restore {
        fn acquire() -> Self {
            // A poisoned lock means a previous test panicked while holding it.
            // Recovering is right here: the config slot itself is a plain value
            // that `Drop` is about to overwrite anyway, so refusing to run the
            // remaining tests would turn one panic into many.
            let guard = match CONFIG_LOCK.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            // Start from a known state rather than whatever the last test left.
            set_config(AlertConfig::default());
            Restore(guard)
        }
    }

    impl Drop for Restore {
        fn drop(&mut self) {
            set_config(AlertConfig::default());
        }
    }

    // ── Positive: the gate opens for a subscribed verdict ─────────────

    #[test]
    fn gate_opens_for_subscribed_verdict() {
        let c = cfg(
            true,
            "http://127.0.0.1:9/hook",
            "k",
            &["malicious", "error"],
        );
        assert!(passes_gates(&c, "malicious"));
        assert!(passes_gates(&c, "error"));
    }

    // ── Negative: every gate clause is required ───────────────────────

    #[test]
    fn gate_stays_closed_for_unsubscribed_verdict() {
        let c = cfg(true, "http://127.0.0.1:9/hook", "k", &["malicious"]);
        assert!(!passes_gates(&c, "clean"));
        assert!(!passes_gates(&c, "suspicious"));
    }

    #[test]
    fn gate_stays_closed_when_disabled_or_unconfigured() {
        // Disabled switch — even with everything else set.
        assert!(!passes_gates(
            &cfg(false, "http://127.0.0.1:9/hook", "k", &["malicious"]),
            "malicious"
        ));
        // Enabled but no URL — nothing to deliver to.
        assert!(!passes_gates(
            &cfg(true, "", "k", &["malicious"]),
            "malicious"
        ));
        // Empty trigger list — nothing is subscribed.
        assert!(!passes_gates(
            &cfg(true, "http://127.0.0.1:9/hook", "k", &[]),
            "malicious"
        ));
    }

    /// Switch + config round-trip: the default is OFF, and set/current
    /// return exactly what was set (the status endpoint reports from it).
    #[test]
    fn default_is_off_and_config_round_trips() {
        let d = AlertConfig::default();
        assert!(!d.enabled);
        assert!(d.url.is_empty());
        assert!(d.hmac_key.is_empty());
        assert_eq!(
            d.on_verdicts,
            vec!["malicious".to_string(), "error".to_string()]
        );

        let _restore = Restore::acquire();
        set_config(cfg(true, "http://example/hook", "secret", &["malicious"]));
        assert_eq!(current().url, "http://example/hook");
        assert_eq!(current().hmac_key, "secret");
        assert!(current().enabled);
    }

    /// Boundary: fire_if_matching on the disabled default neither panics
    /// nor dispatches — the early return is the whole contract here.
    #[test]
    fn fire_on_disabled_config_is_a_silent_no_op() {
        let _restore = Restore::acquire();
        set_config(AlertConfig::default());
        fire_if_matching(&malicious_report("no-op"), "t");
    }

    /// Positive, end to end: a subscribed malicious verdict against a
    /// real one-shot loopback HTTP server — the webhook arrives as JSON
    /// with metadata only (no payload bytes), and is HMAC-signed with
    /// the configured key when one is set.
    #[tokio::test]
    async fn webhook_is_delivered_signed_and_metadata_only() {
        let _restore = Restore::acquire();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        // The receiver: accept one request, read it fully, answer 200.
        let receiver = tokio::spawn(async move {
            let (mut sock, _) =
                tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept())
                    .await
                    .expect("accept within timeout")
                    .expect("accept");
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n =
                    tokio::time::timeout(std::time::Duration::from_secs(10), sock.read(&mut chunk))
                        .await
                        .expect("read timeout")
                        .expect("read");
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                // The request ends with the body (content-length is small);
                // a blank line after the headers followed by more bytes.
                if let Ok(text) = std::str::from_utf8(&buf) {
                    if let Some(headers_end) = text.find("\r\n\r\n") {
                        let len: usize = text
                            .lines()
                            .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                            .and_then(|l| l.split(':').nth(1))
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                        if buf.len() >= headers_end + 4 + len {
                            break;
                        }
                    }
                }
            }
            sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                .await
                .expect("respond");
            buf
        });

        set_config(cfg(
            true,
            &format!("http://{addr}/hook"),
            "alert-test-key",
            &["malicious"],
        ));
        fire_if_matching(&malicious_report("alert-e2e"), "tenant-7");

        let raw = receiver.await.expect("receiver join");
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body) = text.split_once("\r\n\r\n").expect("request framing");

        // Signed with the configured key, verifiable by the receiver.
        let sig = head
            .lines()
            .find_map(|l| l.strip_prefix("x-zephyrscan-signature:"))
            .expect("signature header present")
            .trim()
            .to_string();
        let expected = format!(
            "hmac-sha256={}",
            crate::pipeline::rule_dist::hmac_sha256_hex(b"alert-test-key", body.as_bytes())
        );
        assert_eq!(sig, expected);

        let alert: serde_json::Value = serde_json::from_str(body).expect("json body");
        assert_eq!(alert["scan_id"], "alert-e2e");
        assert_eq!(alert["verdict"], "malicious");
        assert_eq!(alert["tenant"], "tenant-7");
        assert_eq!(alert["rule_ids"][0], "test.rule.1");
        // Metadata only: no field carries payload bytes.
        assert!(alert.get("body").is_none() && alert.get("payload").is_none());
    }
}
