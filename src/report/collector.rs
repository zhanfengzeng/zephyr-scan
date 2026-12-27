//! Report collector — extracts metadata from scan results.
//!
//! Called after the pipeline completes, writing scan metadata to the report store.
//! **Payload content is never stored** — only metadata such as format,
//! verdict, and finding count is recorded.

use crate::pipeline::{Finding, ScanReport, Source};
use crate::report::ScanRecord;

/// Build a report record from a scan result.
pub fn from_report(
    report: &ScanReport,
    source: Source,
    format: &str,
    body_size: usize,
    cache_hit: bool,
) -> ScanRecord {
    from_report_with_hash(report, source, format, body_size, cache_hit, "", "default")
}

/// Build a report record, carrying the payload hash for correlation.
pub fn from_report_with_hash(
    report: &ScanReport,
    source: Source,
    format: &str,
    body_size: usize,
    cache_hit: bool,
    payload_hash: &str,
    tenant: &str,
) -> ScanRecord {
    let rule_ids: String = report
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect::<Vec<_>>()
        .join(",");

    let precheck_rejected = report
        .findings
        .iter()
        .any(|f| f.rule_id == "pipeline.error" || f.engine == crate::pipeline::Engine::Precheck);

    // Highest severity across findings.
    let max_severity = report
        .findings
        .iter()
        .map(|f| f.severity)
        .max()
        .map(|s| match s {
            crate::pipeline::Severity::Info => "info",
            crate::pipeline::Severity::Warn => "warn",
            crate::pipeline::Severity::Critical => "critical",
        })
        .unwrap_or("none")
        .to_string();

    // Distinct engines that contributed, in a stable order.
    let mut engines: Vec<&'static str> = report.findings.iter().map(|f| engine_str(f)).collect();
    engines.sort_unstable();
    engines.dedup();
    let engines = engines.join(",");

    ScanRecord {
        id: report.id.clone(),
        tenant: if tenant.is_empty() {
            "default".to_string()
        } else {
            tenant.to_string()
        },
        timestamp: chrono::Utc::now().to_rfc3339(),
        source: match source {
            Source::Icap => "icap".to_string(),
            Source::Http => "http".to_string(),
        },
        format: format.to_string(),
        verdict: verdict_str(report.verdict).to_string(),
        score: report.score,
        finding_count: report.findings.len(),
        rule_ids,
        cache_hit,
        precheck_rejected,
        elapsed_ms: report.elapsed_ms,
        body_size,
        max_severity,
        engines,
        payload_hash: payload_hash.to_string(),
        // V2: the full explanation persists with the record — the audit
        // trail answers "why" without re-scanning.
        explain: report
            .explain
            .as_ref()
            .map(|e| serde_json::to_string(e).unwrap_or_else(|_| "{}".to_string())),
        // W1: the coverage vector's compact form persists for trend queries.
        coverage: if report.coverage.is_empty() {
            None
        } else {
            Some(
                report
                    .coverage
                    .iter()
                    .map(|fc| {
                        format!(
                            "{}:{}",
                            fc.family,
                            fc.examined_by
                                .iter()
                                .map(|(l, r)| format!("{l}:{r}"))
                                .collect::<Vec<_>>()
                                .join("|")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(";"),
            )
        },
    }
}

/// Extract a format string from a content type.
///
/// M7: delegates to the ONE shared map (`parser::structured_kind_from_
/// content_type`) — this third copy checked `xml` before `hl7`, so an
/// `application/hl7+xml` payload scanned as HL7 while reports and SIEM
/// events said `xml`.
pub fn format_from_content_type(content_type: Option<&str>) -> String {
    content_type
        .and_then(crate::pipeline::parser::structured_kind_from_content_type)
        .map(|f| f.as_str().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn verdict_str(verdict: crate::pipeline::Verdict) -> &'static str {
    match verdict {
        crate::pipeline::Verdict::Clean => "clean",
        crate::pipeline::Verdict::Suspicious => "suspicious",
        crate::pipeline::Verdict::Malicious => "malicious",
        crate::pipeline::Verdict::Error => "error",
    }
}

/// Engine type string.
pub fn engine_str(finding: &Finding) -> &'static str {
    match finding.engine {
        crate::pipeline::Engine::Precheck => "precheck",
        crate::pipeline::Engine::Parser => "parser",
        crate::pipeline::Engine::Rule => "rule",
        crate::pipeline::Engine::Ai => "ai",
        crate::pipeline::Engine::Sandbox => "sandbox",
        crate::pipeline::Engine::Decoder => "decoder",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{Engine, Severity};

    fn make_report(verdict: crate::pipeline::Verdict) -> ScanReport {
        ScanReport {
            id: "test-1".to_string(),
            verdict,
            score: 0.5,
            findings: vec![Finding::new(
                Engine::Rule,
                "test.rule",
                Severity::Warn,
                "test finding",
            )],
            elapsed_ms: 10,
            cached: false,
            action: crate::pipeline::Action::Monitor,
            shadowed: false,
            explain: None,
            coverage: Vec::new(),
        }
    }

    #[test]
    fn from_report_extracts_metadata() {
        let report = make_report(crate::pipeline::Verdict::Suspicious);
        let record = from_report(&report, Source::Http, "xml", 1024, false);

        assert_eq!(record.id, "test-1");
        assert_eq!(record.source, "http");
        assert_eq!(record.format, "xml");
        assert_eq!(record.verdict, "suspicious");
        assert_eq!(record.finding_count, 1);
        assert_eq!(record.rule_ids, "test.rule");
        assert!(!record.cache_hit);
        assert_eq!(record.body_size, 1024);
    }

    /// Positive: max_severity reflects the highest finding severity and engines
    /// are recorded.
    #[test]
    fn from_report_computes_max_severity_and_engines() {
        let report = make_report(crate::pipeline::Verdict::Suspicious);
        let record = from_report(&report, Source::Http, "xml", 1024, false);
        // Single Warn-severity Rule finding.
        assert_eq!(record.max_severity, "warn");
        assert_eq!(record.engines, "rule");
    }

    /// Positive: the payload hash is carried through by the _with_hash variant.
    #[test]
    fn from_report_with_hash_carries_hash() {
        let report = make_report(crate::pipeline::Verdict::Clean);
        let record = from_report_with_hash(
            &report,
            Source::Http,
            "json",
            512,
            true,
            "abc123",
            "default",
        );
        assert_eq!(record.payload_hash, "abc123");
    }

    /// Negative: no findings → max_severity is "none" and engines is empty.
    #[test]
    fn from_report_no_findings_none_severity() {
        let report = ScanReport {
            id: "empty-1".to_string(),
            verdict: crate::pipeline::Verdict::Clean,
            score: 0.0,
            findings: vec![],
            elapsed_ms: 3,
            cached: false,
            action: crate::pipeline::Action::Allow,
            shadowed: false,
            explain: None,
            coverage: Vec::new(),
        };
        let record = from_report(&report, Source::Http, "json", 16, false);
        assert_eq!(record.max_severity, "none");
        assert!(record.engines.is_empty());
        assert!(record.rule_ids.is_empty());
        assert_eq!(record.finding_count, 0);
    }

    #[test]
    fn cache_hit_is_recorded() {
        let report = make_report(crate::pipeline::Verdict::Clean);
        let record = from_report(&report, Source::Http, "json", 512, true);
        assert!(record.cache_hit);
    }

    #[test]
    fn format_from_content_type_works() {
        assert_eq!(format_from_content_type(Some("application/xml")), "xml");
        assert_eq!(format_from_content_type(Some("application/hl7-v2")), "hl7");
        assert_eq!(format_from_content_type(Some("application/json")), "json");
        assert_eq!(
            format_from_content_type(Some("application/octet-stream")),
            "unknown"
        );
        assert_eq!(format_from_content_type(None), "unknown");
    }

    #[test]
    fn verdict_str_works() {
        assert_eq!(verdict_str(crate::pipeline::Verdict::Clean), "clean");
        assert_eq!(
            verdict_str(crate::pipeline::Verdict::Suspicious),
            "suspicious"
        );
        assert_eq!(
            verdict_str(crate::pipeline::Verdict::Malicious),
            "malicious"
        );
        assert_eq!(verdict_str(crate::pipeline::Verdict::Error), "error");
    }
}
