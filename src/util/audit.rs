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

/// Emit an audit event: write the structured log record AND append it to the
/// tamper-evident chain, together.
///
/// # Why one function rather than two calls
///
/// There were two audit mechanisms and no rule connecting them. `tracing` on the
/// `audit` target emitted 15 kinds of event; `audit_chain::audit()` appended to
/// the HMAC chain at 7 call sites. Nothing made them agree, and the one place
/// it mattered most did not:
///
/// **`scan_event` below wrote the log line but never entered the chain.** It
/// runs on *every scan*, so the single most frequent audit event in the system
/// was absent from the tamper-evident record. The chain held rule reloads and
/// key denials — a handful of events a day — and could say nothing about the
/// traffic the gateway actually judged.
///
/// For an implementation whose stated capability is "tamper-evident audit
/// trail", that is a gap in the claim rather than a matter of taste.
///
/// This function is now the way to emit an audit event, and it does both
/// halves. A caller cannot do one without the other, which is what makes the
/// pairing a property of the code rather than a habit of the person writing it.
pub fn audit(event: &str) {
    // The chain first: if the process dies between the two, a chained event
    // without a log line is recoverable (the chain is queryable), whereas a log
    // line without a chain entry is exactly the gap this function closes.
    crate::util::audit_chain::audit(event);
    tracing::info!(target: "audit", event = %event, "audit");
}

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

    // And into the tamper-evident chain. This is the whole point of the fix:
    // the most frequent audit event in the system was the one event the chain
    // did not contain. The chained record is the event name only — identifiers
    // and counts, never payload bytes, consistent with invariant 2 and with the
    // rest of the chain.
    crate::util::audit_chain::audit("scan");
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

    /// Positive: the single entry point both logs and chains.
    #[test]
    fn the_single_entry_point_enters_the_chain() {
        let before = crate::util::audit_chain::global_chain()
            .lock()
            .map(|c| c.len())
            .unwrap_or(0);
        audit("test.event");
        let after = crate::util::audit_chain::global_chain()
            .lock()
            .map(|c| c.len())
            .unwrap_or(0);
        assert!(
            after > before,
            "audit() must append to the chain as well as log; before={before} after={after}"
        );
    }

    /// Positive — the point of the fix: a scan's audit event enters the chain.
    ///
    /// `scan_event` used to write only the tracing line, so the most frequent
    /// audit event in the system was the one event the tamper-evident chain did
    /// not contain.
    #[test]
    fn scan_events_enter_the_audit_chain() {
        let before = crate::util::audit_chain::global_chain()
            .lock()
            .map(|c| c.len())
            .unwrap_or(0);
        scan_event(
            &report(Verdict::Clean, Action::Allow),
            Source::Http,
            "xml",
            42,
            false,
            "acme",
            None,
        );
        let after = crate::util::audit_chain::global_chain()
            .lock()
            .map(|c| c.len())
            .unwrap_or(0);
        assert!(
            after > before,
            "every scan's audit event must enter the tamper-evident chain; before={before} after={after}"
        );
    }

    /// Boundary: the chained record is the event name only — no payload bytes,
    /// no identifiers from the request. Consistent with invariant 2.
    #[test]
    fn the_chained_record_contains_no_payload() {
        let mut r = report(Verdict::Clean, Action::Allow);
        r.findings[0].message = "SECRET-PAYLOAD-MARKER".into();
        r.id = "id-SECRET-PAYLOAD-MARKER".into();
        scan_event(&r, Source::Http, "xml", 42, false, "acme", None);

        let chain = crate::util::audit_chain::global_chain();
        let chain = chain.lock().unwrap();
        for link in chain.links() {
            assert!(
                !link.event.contains("SECRET-PAYLOAD-MARKER"),
                "the audit chain must never carry payload bytes or request identifiers; got {:?}",
                link.event
            );
        }
    }

    /// The structural guard: the code that emits audit events must reach the
    /// chain, so a future edit cannot quietly drop the chaining half.
    ///
    /// Reads the source, so it fails at test time rather than in production.
    #[test]
    fn scan_event_is_wired_to_the_chain() {
        let src = include_str!("audit.rs");
        let src = match src.find("#[cfg(test)]") {
            Some(i) => &src[..i],
            None => src,
        };
        let start = src
            .find("pub fn scan_event")
            .expect("scan_event must exist");
        let end = src[start..]
            .find("\n}")
            .map(|i| start + i)
            .unwrap_or(src.len());
        let body = &src[start..end];
        assert!(
            body.contains("audit_chain::audit("),
            "scan_event must append to the audit chain — without it the most frequent audit \
             event in the system is absent from the tamper-evident record. Body was:\n{body}"
        );
    }
}
