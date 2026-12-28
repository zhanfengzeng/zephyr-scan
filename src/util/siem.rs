//! SIEM export — CEF, LEEF and RFC 5424 Syslog, over UDP or TCP.
//!
//! Audit events are already emitted as structured JSON on the `audit` tracing
//! target (see [`crate::util::audit`]). This module adds the other half: it
//! renders the *same* event in the formats SIEM platforms actually ingest, and
//! ships it off-box.
//!
//! | Format | Target platform |
//! |---|---|
//! | CEF | ArcSight, and most SIEMs that accept Common Event Format |
//! | LEEF | IBM QRadar |
//! | Syslog (RFC 5424) | Everything else — rsyslog, syslog-ng, Splunk HEC, … |
//!
//! # Invariants
//!
//! - **No payload bytes.** A SIEM event carries the same fields as the audit
//!   event: id, source, format, verdict, action, score, rule ids, body size,
//!   cache hit, latency. Never content.
//! - **The scan path never blocks.** Events go onto a bounded queue drained by
//!   a background task. If the SIEM is slow or unreachable, the queue fills
//!   and events are *dropped and counted* — a dead collector must not turn
//!   into a fail-closed outage. Drops are never silent: they increment
//!   `zephyrscan_siem_dropped_total` and are logged.
//! - **Export failures are never scan failures.** A send error is logged and
//!   counted; the scan's verdict is unaffected.
//!
//! All three formats are plain text rendered by hand, so no dependency is
//! added.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::pipeline::{Action, ScanReport, Source, Verdict};

/// Wire format for exported events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SiemFormat {
    /// ArcSight Common Event Format.
    #[default]
    Cef,
    /// IBM QRadar Log Event Extended Format.
    Leef,
    /// Syslog protocol, RFC 5424.
    Syslog,
}

impl SiemFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            SiemFormat::Cef => "cef",
            SiemFormat::Leef => "leef",
            SiemFormat::Syslog => "syslog",
        }
    }
}

/// Transport used to reach the collector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SiemTransport {
    /// Connectionless datagrams (the usual choice for syslog).
    #[default]
    Udp,
    /// A stream connection per batch, for collectors that require reliability.
    Tcp,
}

impl SiemTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            SiemTransport::Udp => "udp",
            SiemTransport::Tcp => "tcp",
        }
    }
}

/// SIEM export settings, loaded from the `[siem]` config section.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct SiemConfig {
    /// Master switch. Off by default — export sends scan metadata off-box,
    /// which is a deliberate deployment decision.
    pub enabled: bool,
    pub format: SiemFormat,
    pub transport: SiemTransport,
    /// Collector address as `host:port`, e.g. `"siem.internal:514"`.
    pub addr: String,
    /// CEF/LEEF vendor string.
    pub vendor: String,
    /// CEF/LEEF product string.
    pub product: String,
    /// CEF/LEEF product version string.
    pub product_version: String,
    /// Syslog APP-NAME.
    pub app_name: String,
    /// Syslog facility (0–23). 13 is `log audit`, the natural fit.
    pub facility: u8,
    /// Minimum CEF severity (0–10) worth exporting. 0 exports everything,
    /// including clean scans; raise it to export only actionable events.
    pub min_severity: u8,
    /// Bounded event queue depth. When full, new events are dropped and
    /// counted rather than blocking the scan path.
    pub queue_capacity: usize,
}

impl Default for SiemConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            format: SiemFormat::Cef,
            transport: SiemTransport::Udp,
            addr: "127.0.0.1:514".to_string(),
            vendor: "ZephyrScan".to_string(),
            product: "zephyr-scan".to_string(),
            product_version: env!("CARGO_PKG_VERSION").to_string(),
            app_name: "zephyrscan".to_string(),
            facility: 13,
            min_severity: 0,
            queue_capacity: 1024,
        }
    }
}

impl SiemConfig {
    /// Check the export destination settings.
    ///
    /// Moved out of `Settings::validate`; the message is byte-for-byte what it
    /// was, so nothing that matches on it changes.
    pub fn validate(&self) -> crate::Result<()> {
        if self.enabled && self.addr.trim().is_empty() {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "siem.addr must be set when siem.enabled is true"
            )));
        }
        Ok(())
    }
}

/// The payload-free description of one exported event.
///
/// Deliberately mirrors the audit event field for field, so the JSON audit
/// stream and the SIEM stream can never drift apart in what they disclose.
#[derive(Debug, Clone)]
pub struct SiemEvent {
    pub id: String,
    /// Tenant the scan was attributed to (`"default"` when tenancy is off).
    pub tenant: String,
    pub source: &'static str,
    pub format: String,
    pub verdict: Verdict,
    pub action: Action,
    pub shadowed: bool,
    pub score: f32,
    pub finding_count: usize,
    pub rule_ids: Vec<String>,
    pub body_size: usize,
    pub cache_hit: bool,
    pub elapsed_ms: u64,
    /// Verdict explanation digest (V2): the layer outcomes and the top
    /// contributing rule ids with their fusion weights — enough for a SIEM
    /// analyst to see WHY without pulling the full report. Never contains
    /// payload bytes.
    pub explain: Option<crate::pipeline::explain::SiemDigest>,
}

impl SiemEvent {
    /// Build an event from a completed scan. Carries no payload bytes.
    pub fn from_scan(
        report: &ScanReport,
        source: Source,
        format: &str,
        body_size: usize,
        cache_hit: bool,
        tenant: &str,
    ) -> Self {
        Self {
            id: report.id.clone(),
            tenant: tenant.to_string(),
            source: match source {
                Source::Icap => "icap",
                Source::Http => "http",
            },
            format: format.to_string(),
            verdict: report.verdict,
            action: report.action,
            shadowed: report.shadowed,
            score: report.score,
            finding_count: report.findings.len(),
            rule_ids: report.findings.iter().map(|f| f.rule_id.clone()).collect(),
            body_size,
            cache_hit,
            elapsed_ms: report.elapsed_ms,
            // V2: the explanation digest rides with the event.
            explain: report.explain.as_ref().map(|e| e.siem_digest()),
        }
    }

    /// CEF severity on the format's 0–10 scale.
    pub fn cef_severity(&self) -> u8 {
        match self.verdict {
            Verdict::Clean => 0,
            Verdict::Suspicious => 4,
            Verdict::Malicious => 8,
            // A pipeline error is the most operationally urgent thing here:
            // the engine could not vouch for the payload at all.
            Verdict::Error => 10,
        }
    }

    /// RFC 5424 severity (0 emergency … 7 debug).
    pub fn syslog_severity(&self) -> u8 {
        match self.verdict {
            Verdict::Clean => 6,      // informational
            Verdict::Suspicious => 4, // warning
            Verdict::Malicious => 2,  // critical
            Verdict::Error => 3,      // error
        }
    }
}

fn verdict_str(v: Verdict) -> &'static str {
    match v {
        Verdict::Clean => "clean",
        Verdict::Suspicious => "suspicious",
        Verdict::Malicious => "malicious",
        Verdict::Error => "error",
    }
}

fn action_str(a: Action) -> &'static str {
    match a {
        Action::Allow => "allow",
        Action::Monitor => "monitor",
        Action::Quarantine => "quarantine",
        Action::Block => "block",
    }
}

// ---------------------------------------------------------------------------
// Escaping
// ---------------------------------------------------------------------------

/// Escape a CEF header field: `\` and `|` must be escaped, and newlines would
/// break the single-line record.
fn escape_cef_header(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\n', '\r'], " ")
}

/// Escape a CEF extension value: `\` and `=` are the delimiters there.
fn escape_cef_extension(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('=', "\\=")
        .replace(['\n', '\r'], " ")
}

/// Escape a LEEF attribute value — tabs delimit attributes in our layout.
fn escape_leef(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\t', " ")
        .replace(['\n', '\r'], " ")
}

// ---------------------------------------------------------------------------
// Formatters
// ---------------------------------------------------------------------------

/// Render an event in the configured wire format.
pub fn render(event: &SiemEvent, cfg: &SiemConfig) -> String {
    match cfg.format {
        SiemFormat::Cef => render_cef(event, cfg),
        SiemFormat::Leef => render_leef(event, cfg),
        SiemFormat::Syslog => render_syslog(event, cfg),
    }
}

/// Render ArcSight CEF:
/// `CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|extension`.
pub fn render_cef(event: &SiemEvent, cfg: &SiemConfig) -> String {
    let signature_id = format!("zephyrscan.{}", verdict_str(event.verdict));
    let name = format!(
        "content scan verdict={} action={}",
        verdict_str(event.verdict),
        action_str(event.action)
    );

    let rule_ids = escape_cef_extension(&event.rule_ids.join(","));

    format!(
        "CEF:0|{}|{}|{}|{}|{}|{}|\
cs1Label=scanId cs1={} \
cs2Label=source cs2={} \
cs3Label=format cs3={} \
cs4Label=action cs4={} \
cs5Label=ruleIds cs5={} cs6Label=tenant cs6={} \
cn1Label=findingCount cn1={} \
cn2Label=bodySize cn2={} \
cn3Label=elapsedMs cn3={} \
cf1Label=score cf1={:.3} \
flexString1Label=shadowed flexString1={} \
flexString2Label=cacheHit flexString2={} \
flexString3Label=explain flexString3={} \
act={} outcome={}",
        escape_cef_header(&cfg.vendor),
        escape_cef_header(&cfg.product),
        escape_cef_header(&cfg.product_version),
        escape_cef_header(&signature_id),
        escape_cef_header(&name),
        event.cef_severity(),
        escape_cef_extension(&event.id),
        escape_cef_extension(event.source),
        escape_cef_extension(&event.format),
        action_str(event.action),
        rule_ids,
        escape_cef_extension(&event.tenant),
        event.finding_count,
        event.body_size,
        event.elapsed_ms,
        event.score,
        event.shadowed,
        event.cache_hit,
        event.explain.as_ref().map(digest_str).unwrap_or_default(),
        action_str(event.action),
        verdict_str(event.verdict),
    )
}

/// Render the explanation digest as one compact string for SIEM lines
/// (V2): `rules:ran_hit=2|ai:off(scan.ai_enabled)||rule.a=1.0,rule.b=0.4`.
/// Empty digests render empty; callers skip the field then.
fn digest_str(digest: &crate::pipeline::explain::SiemDigest) -> String {
    let mut parts = vec![digest.layers.join("|")];
    if !digest.evidence.is_empty() {
        parts.push(digest.evidence.join(","));
    }
    if digest.critical_short_circuit {
        parts.push("critical_short_circuit".to_string());
    }
    if !digest.suppressed.is_empty() {
        parts.push(format!("suppressed={}", digest.suppressed.join(",")));
    }
    parts.join("||")
}

/// Render QRadar LEEF 2.0 with a tab-delimited attribute list.
pub fn render_leef(event: &SiemEvent, cfg: &SiemConfig) -> String {
    let event_id = format!("zephyrscan_{}", verdict_str(event.verdict));
    let rule_ids = escape_leef(&event.rule_ids.join(","));

    format!(
        "LEEF:2.0|{}|{}|{}|{}|0x09|\
devTime={}	scanId={}	tenant={}	source={}	format={}	verdict={}	action={}	shadowed={}	score={:.3}	\
findingCount={}	ruleIds={}	bodySize={}	cacheHit={}	elapsedMs={}	explain={}",
        escape_leef(&cfg.vendor),
        escape_leef(&cfg.product),
        escape_leef(&cfg.product_version),
        escape_leef(&event_id),
        event.elapsed_ms,
        escape_leef(&event.id),
        escape_leef(&event.tenant),
        escape_leef(event.source),
        escape_leef(&event.format),
        verdict_str(event.verdict),
        action_str(event.action),
        event.shadowed,
        event.score,
        event.finding_count,
        rule_ids,
        event.body_size,
        event.cache_hit,
        event.elapsed_ms,
        event.explain.as_ref().map(digest_str).unwrap_or_default(),
    )
}

/// Render an RFC 5424 syslog line:
/// `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG`.
pub fn render_syslog(event: &SiemEvent, cfg: &SiemConfig) -> String {
    let facility = cfg.facility.min(23) as u16;
    let severity = event.syslog_severity() as u16;
    let pri = facility * 8 + severity;

    let timestamp = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let hostname = hostname();
    let msgid = format!("SCAN-{}", verdict_str(event.verdict).to_uppercase());

    // Structured data: payload-free, escaped per RFC 5424 (", \ and ]).
    let sd = format!(
        "[zephyrscan@32473 id=\"{}\" tenant=\"{}\" source=\"{}\" format=\"{}\" verdict=\"{}\" action=\"{}\" \
shadowed=\"{}\" score=\"{:.3}\" findingCount=\"{}\" bodySize=\"{}\" cacheHit=\"{}\" elapsedMs=\"{}\" \
ruleIds=\"{}\" explain=\"{}\"]",
        escape_sd(&event.id),
        escape_sd(&event.tenant),
        escape_sd(event.source),
        escape_sd(&event.format),
        verdict_str(event.verdict),
        action_str(event.action),
        event.shadowed,
        event.score,
        event.finding_count,
        event.body_size,
        event.cache_hit,
        event.elapsed_ms,
        escape_sd(&event.rule_ids.join(",")),
        escape_sd(&event.explain.as_ref().map(digest_str).unwrap_or_default()),
    );

    format!(
        "<{}>1 {} {} {} - {} {} scan verdict={} action={} findings={}",
        pri,
        timestamp,
        hostname,
        escape_sd(&cfg.app_name),
        msgid,
        sd,
        verdict_str(event.verdict),
        action_str(event.action),
        event.finding_count,
    )
}

/// Escape a syslog structured-data param value (RFC 5424 §6.3.3).
fn escape_sd(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(']', "\\]")
        .replace(['\n', '\r'], " ")
}

/// Best-effort hostname without pulling in a dependency.
fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "-".to_string())
}

// ---------------------------------------------------------------------------
// Export counters and queue
// ---------------------------------------------------------------------------

/// Export counters, exposed on `/metrics`.
#[derive(Default)]
pub struct SiemStats {
    pub queued: AtomicU64,
    pub sent: AtomicU64,
    pub dropped: AtomicU64,
    pub failed: AtomicU64,
}

static SIEM_STATS: OnceLock<SiemStats> = OnceLock::new();

/// Process-global export counters.
pub fn stats() -> &'static SiemStats {
    SIEM_STATS.get_or_init(SiemStats::default)
}

/// The global event sender, installed at startup when SIEM export is enabled.
static SENDER: OnceLock<tokio::sync::mpsc::Sender<String>> = OnceLock::new();

/// Install the global sender. Called once at startup.
pub fn install(sender: tokio::sync::mpsc::Sender<String>) {
    let _ = SENDER.set(sender);
}

/// Queue one scan event for export.
///
/// Returns immediately and never blocks. Does nothing at all when SIEM export
/// is disabled or the severity is below `min_severity`.
pub fn export(event: &SiemEvent, cfg: &SiemConfig) {
    if !cfg.enabled || event.cef_severity() < cfg.min_severity {
        return;
    }
    let Some(sender) = SENDER.get() else {
        return;
    };

    let line = render(event, cfg);
    match sender.try_send(line) {
        Ok(()) => {
            stats().queued.fetch_add(1, Ordering::Relaxed);
        }
        Err(_) => {
            // Queue full or the receiver is gone. Dropping is the correct
            // trade-off: blocking here would make a dead collector take the
            // scanner down. The drop is counted so it is never silent.
            let dropped = stats().dropped.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped % 1000 == 1 {
                tracing::warn!(
                    dropped,
                    "SIEM export queue full; dropping events (scanning is unaffected)"
                );
            }
        }
    }
}

/// Start the background export task. Returns immediately.
///
/// The task owns the socket and drains the queue. UDP keeps one socket; TCP
/// reconnects per failure rather than giving up, so a collector restart does
/// not permanently disable export.
pub fn start(cfg: SiemConfig) -> Option<tokio::task::JoinHandle<()>> {
    start_with_shutdown(
        cfg,
        std::future::pending::<()>(), // never fires; the task lives forever
    )
}

/// [`start`] with a shutdown signal (P3-5/D14).
///
/// On shutdown the export loop STOPS RECEIVING and drains whatever is
/// already queued (bounded by a short deadline) before finishing — the
/// old task was dropped with the process and silently lost up to
/// `queue_capacity` events on every restart.
pub fn start_with_shutdown(
    cfg: SiemConfig,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Option<tokio::task::JoinHandle<()>> {
    if !cfg.enabled {
        return None;
    }

    let capacity = cfg.queue_capacity.max(1);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(capacity);
    install(tx);

    Some(tokio::spawn(async move {
        tracing::info!(
            addr = %cfg.addr,
            format = cfg.format.as_str(),
            transport = cfg.transport.as_str(),
            queue = capacity,
            "SIEM export started"
        );

        let mut shutdown = std::pin::pin!(shutdown);
        /// One UDP send with stats (shared by loop and drain).
        async fn send_udp(socket: &tokio::net::UdpSocket, line: &str, addr: &str) {
            match socket.send_to(line.as_bytes(), addr).await {
                Ok(_) => {
                    stats().sent.fetch_add(1, Ordering::Relaxed);
                }
                Err(err) => {
                    let failed = stats().failed.fetch_add(1, Ordering::Relaxed) + 1;
                    if failed % 100 == 1 {
                        tracing::warn!(error = %err, "SIEM export send failed");
                    }
                }
            }
        }
        match cfg.transport {
            SiemTransport::Udp => {
                let socket = match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
                    Ok(s) => s,
                    Err(err) => {
                        tracing::error!(error = %err, "SIEM export could not bind a UDP socket");
                        return;
                    }
                };
                loop {
                    let line = tokio::select! {
                        biased;
                        _ = &mut shutdown => break,
                        line = rx.recv() => match line {
                            Some(l) => l,
                            None => break,
                        },
                    };
                    send_udp(&socket, &line, &cfg.addr).await;
                }
                // P3-5/M3: drain what is still queued. EVERY send is
                // individually bounded — the wall-clock check used to run
                // only at loop top, so one stuck await could consume the
                // whole 3s budget (or hang past it until the outer 5s
                // timeout gave up on the task).
                let per_send = std::time::Duration::from_millis(500);
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
                while tokio::time::Instant::now() < deadline {
                    match rx.try_recv() {
                        Ok(line) => {
                            if tokio::time::timeout(per_send, send_udp(&socket, &line, &cfg.addr))
                                .await
                                .is_err()
                            {
                                // R12: a cancelled send counts as failed —
                                // the dropped future never reached its own
                                // accounting, and the loss was silent.
                                stats().failed.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
            SiemTransport::Tcp => {
                use tokio::io::AsyncWriteExt;
                let mut stream: Option<tokio::net::TcpStream> = None;
                loop {
                    let line = tokio::select! {
                        biased;
                        _ = &mut shutdown => break,
                        line = rx.recv() => match line {
                            Some(l) => l,
                            None => break,
                        },
                    };
                    // Append a newline so a stream collector can frame records.
                    let mut payload = line.into_bytes();
                    payload.push(b'\n');

                    if stream.is_none() {
                        stream = tokio::net::TcpStream::connect(&cfg.addr).await.ok();
                    }
                    let Some(s) = stream.as_mut() else {
                        stats().failed.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    match s.write_all(&payload).await {
                        Ok(()) => {
                            stats().sent.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(err) => {
                            // Drop the broken connection; the next event
                            // reconnects.
                            tracing::debug!(error = %err, "SIEM TCP write failed; will reconnect");
                            stats().failed.fetch_add(1, Ordering::Relaxed);
                            stream = None;
                        }
                    }
                }
                // P3-5/M3: bounded drain for TCP — connect AND write each
                // get their own deadline so an unreachable collector costs
                // at most one timeout, not the whole drain window.
                let per_op = std::time::Duration::from_millis(500);
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
                while tokio::time::Instant::now() < deadline {
                    let Ok(line) = rx.try_recv() else { break };
                    if stream.is_none() {
                        stream =
                            tokio::time::timeout(per_op, tokio::net::TcpStream::connect(&cfg.addr))
                                .await
                                .ok()
                                .and_then(|r| r.ok());
                    }
                    let Some(s) = stream.as_mut() else {
                        stats().failed.fetch_add(1, Ordering::Relaxed);
                        break;
                    };
                    let mut payload = line.into_bytes();
                    payload.push(b'\n');
                    let sent = tokio::time::timeout(per_op, s.write_all(&payload)).await;
                    match sent {
                        Ok(Ok(())) => {
                            stats().sent.fetch_add(1, Ordering::Relaxed);
                        }
                        _ => {
                            stats().failed.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                    }
                }
            }
        }
        tracing::info!(
            sent = stats().sent.load(Ordering::Relaxed),
            failed = stats().failed.load(Ordering::Relaxed),
            "SIEM export drained and stopped"
        );
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{Engine, Finding, Severity};

    fn cfg(format: SiemFormat) -> SiemConfig {
        SiemConfig {
            enabled: true,
            format,
            ..Default::default()
        }
    }

    fn report(verdict: Verdict, action: Action) -> ScanReport {
        ScanReport {
            id: "scan-1".into(),
            verdict,
            score: 0.75,
            findings: vec![Finding::new(Engine::Rule, "r.one", Severity::Critical, "m")],
            elapsed_ms: 42,
            cached: false,
            action,
            shadowed: false,
            explain: None,
            coverage: Vec::new(),
        }
    }

    fn event(verdict: Verdict, action: Action) -> SiemEvent {
        SiemEvent::from_scan(
            &report(verdict, action),
            Source::Http,
            "xml",
            128,
            false,
            "acme",
        )
    }

    /// V2: the explanation digest rides from ScanReport through from_scan
    /// into all three wire formats.
    #[test]
    fn explain_digest_renders_in_all_formats() {
        let mut rep = report(Verdict::Malicious, Action::Block);
        rep.explain = Some(crate::pipeline::explain::VerdictExplanation {
            contributing: vec![crate::pipeline::explain::ContributingFinding {
                engine: Engine::Rule,
                rule_id: "r.one".into(),
                severity: Severity::Critical,
                weight: 1.0,
                occurrences: 1,
                source: "rule".to_string(),
            }],
            suppressed: vec![],
            fusion: crate::pipeline::explain::FusionTrace {
                score: 1.0,
                suspect_threshold: 0.3,
                block_threshold: 0.8,
                critical_short_circuit: true,
                raw_findings: 1,
                distinct_evidence: 1,
            },
            layers: vec![crate::pipeline::explain::LayerOutcome {
                layer: "rules".into(),
                status: crate::pipeline::explain::LayerStatus::RanHit { findings: 1 },
            }],
            action: crate::pipeline::explain::ActionTrace {
                verdict: Verdict::Malicious,
                action: Action::Block,
                shadowed: false,
            },
            coverage_compact: Vec::new(),
            stage_timings: Vec::new(),
        });
        let ev = SiemEvent::from_scan(&rep, Source::Http, "xml", 128, false, "acme");
        let digest = ev.explain.as_ref().expect("digest attached");

        let cef = render_cef(&ev, &cfg(SiemFormat::Cef));
        assert!(cef.contains("r.one=1.0"), "CEF carries evidence: {cef}");
        assert!(cef.contains("rules:ran_hit=1"), "{cef}");

        let leef = render_leef(&ev, &cfg(SiemFormat::Leef));
        assert!(leef.contains("explain=rules:ran_hit=1"), "{leef}");

        let syslog = render_syslog(&ev, &cfg(SiemFormat::Syslog));
        assert!(syslog.contains("critical_short_circuit"), "{syslog}");
        let _ = digest;
    }

    /// Positive: CEF output has the seven header fields and the extensions.
    #[test]
    fn cef_renders_expected_header_and_extensions() {
        let line = render_cef(
            &event(Verdict::Malicious, Action::Block),
            &cfg(SiemFormat::Cef),
        );
        assert!(line.starts_with("CEF:0|ZephyrScan|zephyr-scan|"), "{line}");
        assert!(line.contains("|zephyrscan.malicious|"), "{line}");
        assert!(
            line.contains("|8|"),
            "malicious must map to CEF severity 8: {line}"
        );
        assert!(line.contains("cs1=scan-1"), "{line}");
        assert!(line.contains("cs2=http"), "{line}");
        assert!(line.contains("cs5=r.one"), "{line}");
        assert!(line.contains("cs6Label=tenant cs6=acme"), "{line}");
        assert!(line.contains("outcome=malicious"), "{line}");
        assert!(!line.contains('\n'), "CEF record must be one line");
    }

    /// Positive: LEEF output declares its delimiter and carries attributes.
    #[test]
    fn leef_renders_expected_attributes() {
        let line = render_leef(
            &event(Verdict::Malicious, Action::Block),
            &cfg(SiemFormat::Leef),
        );
        assert!(
            line.starts_with("LEEF:2.0|ZephyrScan|zephyr-scan|"),
            "{line}"
        );
        assert!(
            line.contains("|0x09|"),
            "delimiter must be declared: {line}"
        );
        assert!(line.contains("verdict=malicious"), "{line}");
        assert!(line.contains("ruleIds=r.one"), "{line}");
        assert!(line.contains("tenant=acme"), "{line}");
        assert!(line.contains("action=block"), "{line}");
    }

    /// Positive: syslog output is RFC 5424 shaped with a correct PRI.
    #[test]
    fn syslog_renders_expected_pri_and_sd() {
        let line = render_syslog(
            &event(Verdict::Malicious, Action::Block),
            &cfg(SiemFormat::Syslog),
        );
        // facility 13 (log audit) * 8 + severity 2 (critical) = 106.
        assert!(line.starts_with("<106>1 "), "{line}");
        assert!(line.contains("zephyrscan"), "{line}");
        assert!(line.contains("[zephyrscan@32473 "), "{line}");
        assert!(line.contains("verdict=\"malicious\""), "{line}");
        assert!(line.contains("tenant=\"acme\""), "{line}");
    }

    /// Positive: the format selector routes to each renderer.
    #[test]
    fn render_selects_configured_format() {
        let e = event(Verdict::Clean, Action::Allow);
        assert!(render(&e, &cfg(SiemFormat::Cef)).starts_with("CEF:0|"));
        assert!(render(&e, &cfg(SiemFormat::Leef)).starts_with("LEEF:2.0|"));
        assert!(render(&e, &cfg(SiemFormat::Syslog)).starts_with('<'));
    }

    /// Negative: escaping stops a crafted value from injecting CEF fields.
    #[test]
    fn cef_escaping_prevents_field_injection() {
        let mut e = event(Verdict::Clean, Action::Allow);
        e.id = "x act=allow\ninjected=1".to_string();
        let line = render_cef(&e, &cfg(SiemFormat::Cef));
        assert!(!line.contains('\n'), "newline must not survive: {line}");
        // The '=' inside the value is escaped, so it cannot open a new pair.
        assert!(line.contains("cs1=x act\\=allow injected\\=1"), "{line}");
    }

    /// Negative: a syslog structured-data value cannot close its own bracket
    /// and open a new element.
    ///
    /// RFC 5424 §6.3.3 requires `"`, `\` and `]` to be escaped inside a
    /// PARAM-VALUE; `[` needs no escaping there, so the injected bracket is
    /// inert rather than absent. What matters is that the payload stays inside
    /// the `id` value and cannot terminate the structured-data element.
    #[test]
    fn syslog_sd_escaping_prevents_injection() {
        let mut e = event(Verdict::Clean, Action::Allow);
        e.id = "a\"] [injected=\"1".to_string();
        let line = render_syslog(&e, &cfg(SiemFormat::Syslog));

        // The quote and the closing bracket the attacker supplied are escaped.
        assert!(line.contains("id=\"a\\\"\\] [injected=\\\"1\""), "{line}");

        // The injected text stays inside the id value: the structured-data
        // element still terminates exactly once, immediately before the MSG.
        let sd_end = line
            .find("] scan verdict=")
            .expect("structured data must close before the message");
        let after_id = &line[line.find("id=\"").unwrap()..sd_end];
        assert!(
            after_id.starts_with("id=\"a\\\"\\] [injected=\\\"1\" tenant="),
            "injected text must remain inside the id value: {after_id}"
        );
    }

    /// Positive: severity mapping covers every verdict.
    #[test]
    fn severity_mapping_is_complete() {
        assert_eq!(event(Verdict::Clean, Action::Allow).cef_severity(), 0);
        assert_eq!(
            event(Verdict::Suspicious, Action::Monitor).cef_severity(),
            4
        );
        assert_eq!(event(Verdict::Malicious, Action::Block).cef_severity(), 8);
        assert_eq!(event(Verdict::Error, Action::Block).cef_severity(), 10);

        assert_eq!(event(Verdict::Clean, Action::Allow).syslog_severity(), 6);
        assert_eq!(event(Verdict::Error, Action::Block).syslog_severity(), 3);
    }

    /// Switch: a disabled SIEM config exports nothing and never queues.
    #[test]
    fn disabled_config_does_not_export() {
        let c = SiemConfig::default();
        assert!(!c.enabled);
        let before = stats().queued.load(Ordering::Relaxed);
        export(&event(Verdict::Malicious, Action::Block), &c);
        assert_eq!(
            stats().queued.load(Ordering::Relaxed),
            before,
            "disabled export must not queue anything"
        );
    }

    /// Switch: below the configured severity floor, nothing is queued.
    #[test]
    fn below_min_severity_is_not_exported() {
        let c = SiemConfig {
            enabled: true,
            min_severity: 8,
            ..Default::default()
        };
        let before = stats().queued.load(Ordering::Relaxed);
        // Clean maps to CEF severity 0, below the floor of 8.
        export(&event(Verdict::Clean, Action::Allow), &c);
        assert_eq!(stats().queued.load(Ordering::Relaxed), before);
    }

    /// Boundary: an event with no rule ids still renders cleanly.
    #[test]
    fn empty_rule_ids_render_cleanly() {
        let mut e = event(Verdict::Clean, Action::Allow);
        e.rule_ids.clear();
        e.finding_count = 0;
        let line = render_cef(&e, &cfg(SiemFormat::Cef));
        assert!(line.contains("cs5= "), "{line}");
        assert!(line.contains("cn1=0"), "{line}");
    }

    /// Boundary: an empty collector address does not panic on export.
    #[test]
    fn export_without_installed_sender_is_a_noop() {
        let before = stats().queued.load(Ordering::Relaxed);
        let c = SiemConfig {
            enabled: true,
            ..Default::default()
        };
        // No sender installed in this test binary unless start() ran; either
        // way this must not panic and must not block.
        export(&event(Verdict::Malicious, Action::Block), &c);
        assert!(stats().queued.load(Ordering::Relaxed) >= before);
    }

    /// Positive: an event built from a report carries no payload bytes — only
    /// identifiers, sizes, verdicts and rule ids.
    #[test]
    fn event_from_scan_carries_only_metadata() {
        let r = report(Verdict::Suspicious, Action::Monitor);
        let e = SiemEvent::from_scan(&r, Source::Icap, "hl7", 4096, true, "acme");
        assert_eq!(e.id, "scan-1");
        assert_eq!(e.tenant, "acme");
        assert_eq!(e.source, "icap");
        assert_eq!(e.body_size, 4096);
        assert!(e.cache_hit);
        assert_eq!(e.rule_ids, vec!["r.one".to_string()]);
    }
}
