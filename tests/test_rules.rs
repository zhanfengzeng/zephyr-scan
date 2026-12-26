//! 规则引擎和判定融合的集成测试。

use bytes::Bytes;
use zephyr_scan::config::ScanConfig;
use zephyr_scan::pipeline::{self, rules, Engine, Finding, ScanRequest, Severity, Source, Verdict};

fn req(body: &str) -> ScanRequest {
    ScanRequest::new(
        Source::Http,
        Some("application/xml".into()),
        Bytes::from(body.to_owned()),
    )
}

#[test]
fn rule_corpus_is_loaded() {
    assert!(rules::rule_count() > 0, "no rules loaded");
}

#[test]
fn clean_payload_triggers_no_rules() {
    assert!(rules::match_all(b"<patient><name>Alice</name></patient>").is_empty());
}

#[test]
fn script_tag_is_detected() {
    let hits = rules::match_all(b"<doc><script>alert(1)</script></doc>");
    assert!(hits.iter().any(|f| f.rule_id == "active.script_tag"));
}

#[test]
fn detection_is_case_insensitive() {
    let hits = rules::match_all(b"<DOC><ScRiPt>x</ScRiPt></DOC>");
    assert!(hits.iter().any(|f| f.rule_id == "active.script_tag"));
}

#[test]
fn entity_declaration_is_detected() {
    let hits = rules::match_all(b"<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]>");
    assert!(hits.iter().any(|f| f.rule_id == "xml.xxe.external_entity"));
}

#[test]
fn javascript_uri_is_detected() {
    let hits = rules::match_all(b"<a href=\"javascript:alert(1)\">x</a>");
    assert!(hits.iter().any(|f| f.rule_id == "active.javascript_uri"));
}

#[test]
fn iframe_is_detected_as_warn() {
    let hits = rules::match_all(b"<iframe src=\"http://evil\"></iframe>");
    let hit = hits
        .iter()
        .find(|f| f.rule_id == "active.iframe_tag")
        .expect("iframe rule should fire");
    assert_eq!(hit.severity, Severity::Warn);
}

#[test]
fn critical_finding_forces_malicious() {
    let cfg = ScanConfig::default();
    let findings = vec![Finding::new(Engine::Rule, "t", Severity::Critical, "t")];
    let (verdict, score) = pipeline::verdict::fuse(&findings, &cfg);
    assert_eq!(verdict, Verdict::Malicious);
    assert_eq!(score, 1.0);
}

#[test]
fn no_findings_is_clean() {
    let cfg = ScanConfig::default();
    let (verdict, score) = pipeline::verdict::fuse(&[], &cfg);
    assert_eq!(verdict, Verdict::Clean);
    assert_eq!(score, 0.0);
}

#[test]
fn warn_only_is_suspicious() {
    let cfg = ScanConfig::default();
    let findings = vec![Finding::new(Engine::Rule, "t", Severity::Warn, "t")];
    let (verdict, _) = pipeline::verdict::fuse(&findings, &cfg);
    assert_eq!(verdict, Verdict::Suspicious);
}

#[test]
fn repeated_warns_escalate_to_malicious() {
    let cfg = ScanConfig::default();
    // Escalation needs DISTINCT rule ids (R6 view-dedup): the decode layer
    // legitimately produces the same rule once per decoded view, and one
    // piece of evidence must not compound by repetition. Mirrors the lib
    // tests repeated_warns_escalate_to_malicious / repeated_views_do_
    // not_compound, which this integration twin had drifted from.
    let findings: Vec<Finding> = (0..6)
        .map(|i| Finding::new(Engine::Rule, format!("rule.{i}"), Severity::Warn, "t"))
        .collect();
    let (verdict, score) = pipeline::verdict::fuse(&findings, &cfg);
    assert_eq!(verdict, Verdict::Malicious);
    assert!(score >= cfg.block_threshold);

    // And the same rule six times is ONE piece of evidence: Suspicious.
    let repeated: Vec<Finding> = (0..6)
        .map(|_| Finding::new(Engine::Rule, "t", Severity::Warn, "t"))
        .collect();
    let (verdict, _) = pipeline::verdict::fuse(&repeated, &cfg);
    assert_eq!(verdict, Verdict::Suspicious);
}

#[test]
fn thresholds_are_configurable() {
    // 使用非常低的拦截阈值时，单个 warn 应该拦截。
    let cfg = ScanConfig {
        block_threshold: 0.1,
        suspect_threshold: 0.05,
        ..Default::default()
    };
    let findings = vec![Finding::new(Engine::Rule, "t", Severity::Warn, "t")];
    let (verdict, _) = pipeline::verdict::fuse(&findings, &cfg);
    assert_eq!(verdict, Verdict::Malicious);
}

#[test]
fn end_to_end_clean_document() {
    let report = pipeline::run(
        &req("<clinicalDocument><patient><name>ok</name></patient></clinicalDocument>"),
        &ScanConfig::default(),
    );
    assert_eq!(report.verdict, Verdict::Clean);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn end_to_end_malicious_document() {
    let report = pipeline::run(
        &req("<doc><script>alert(1)</script></doc>"),
        &ScanConfig::default(),
    );
    assert_eq!(report.verdict, Verdict::Malicious);
    assert!(report.is_blocking());
    assert!(report.score > 0.0);
}

#[test]
fn eicar_is_detected() {
    let hits =
        rules::match_all(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
    assert!(
        hits.iter().any(|f| f.rule_id == "eicar.test_file"),
        "EICAR test file should be detected"
    );
}
