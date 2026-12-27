//! Structured audit events for SIEM ingestion.
//!
//! Every scan emits one structured JSON audit record. The record is
//! SIEM-friendly (flat, stable keys) and **never contains payload bytes** —
//! only identifiers, sizes, verdicts, actions, and rule ids, honoring the
//! project's no-payload-in-logs invariant.
//!
//! # Transport
//!
//! Events are emitted on the `audit` tracing target at `info` level. With the
//! JSON log format enabled (the default), each event becomes one JSON line on
//! the audit sink — ready for ingestion by a SIEM (or a collector that ships
//! to Syslog/CEF/LEEF). No new dependency is required.

use crate::pipeline::{ScanReport, Source};

/// Emit a structured audit event for a completed scan.
///
/// Fields: event id, tenant, source, format, verdict, action, shadowed, score,
/// rule ids, finding count, body size, cache hit, and latency. Payload bytes
/// are never included.
pub fn scan_event(
    report: &ScanReport,
    source: Source,
    format: &str,
    body_size: usize,
    cache_hit: bool,
    tenant: &str,
    client_ip: Option<&str>,
) {
    let rule_ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();

    tracing::info!(
        target: "audit",
        event = "scan",
        id = %report.id,
        tenant = %tenant,
        client_ip = client_ip.unwrap_or(""),  // relayed by the frontend; empty when not supplied
        source = source_str(source),
        format = %format,
        verdict = verdict_str(report.verdict),
        action = action_str(report.action),
        shadowed = report.shadowed,
        score = report.score,
        finding_count = report.findings.len(),
        rule_ids = rule_ids.join(","),
        body_size = body_size,
        cache_hit = cache_hit,
        elapsed_ms = report.elapsed_ms,
    );
}

fn source_str(source: Source) -> &'static str {
    match source {
        Source::Icap => "icap",
        Source::Http => "http",
    }
}

fn verdict_str(v: crate::pipeline::Verdict) -> &'static str {
    use crate::pipeline::Verdict;
    match v {
        Verdict::Clean => "clean",
        Verdict::Suspicious => "suspicious",
        Verdict::Malicious => "malicious",
        Verdict::Error => "error",
    }
}

fn action_str(a: crate::pipeline::Action) -> &'static str {
    use crate::pipeline::Action;
    match a {
        Action::Allow => "allow",
        Action::Monitor => "monitor",
        Action::Quarantine => "quarantine",
        Action::Block => "block",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{Action, Engine, Finding, Severity, Verdict};

    fn report(verdict: Verdict, action: Action) -> ScanReport {
        ScanReport {
            id: "a1".into(),
            verdict,
            score: 0.0,
            findings: vec![Finding::new(Engine::Rule, "r.a", Severity::Warn, "m")],
            elapsed_ms: 5,
            cached: false,
            action,
            shadowed: false,
            explain: None,
            coverage: Vec::new(),
        }
    }

    /// Positive: the field mappers produce the expected strings.
    #[test]
    fn string_mappers_work() {
        assert_eq!(source_str(Source::Http), "http");
        assert_eq!(source_str(Source::Icap), "icap");
        assert_eq!(verdict_str(Verdict::Malicious), "malicious");
        assert_eq!(action_str(Action::Quarantine), "quarantine");
    }

    /// Positive: emitting an audit event does not panic (the actual JSON
    /// formatting is exercised by the tracing subscriber).
    #[test]
    fn scan_event_does_not_panic() {
        scan_event(
            &report(Verdict::Malicious, Action::Block),
            Source::Http,
            "xml",
            128,
            false,
            "acme",
            None,
        );
    }

    /// Boundary: a report with no findings still emits a valid event.
    #[test]
    fn scan_event_empty_findings() {
        let mut r = report(Verdict::Clean, Action::Allow);
        r.findings.clear();
        scan_event(
            &r,
            Source::Icap,
            "json",
            0,
            true,
            "default",
            Some("10.1.2.3"),
        );
    }
}
