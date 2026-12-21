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

    ScanRecord {
        id: report.id.clone(),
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
    }
}

/// Extract a format string from a content type.
pub fn format_from_content_type(content_type: Option<&str>) -> String {
    match content_type {
        Some(ct) => {
            let ct_lower = ct.to_ascii_lowercase();
            if ct_lower.contains("xml") {
                "xml".to_string()
            } else if ct_lower.contains("hl7") {
                "hl7".to_string()
            } else if ct_lower.contains("json") {
                "json".to_string()
            } else {
                "unknown".to_string()
            }
        }
        None => "unknown".to_string(),
    }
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
