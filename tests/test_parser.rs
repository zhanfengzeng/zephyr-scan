//! Integration tests for the parser.
//!
//! These exercise the public pipeline entry point rather than the parser
//! internals, so they keep working when the parser implementation changes.

use bytes::Bytes;
use zephyr_scan::config::ScanConfig;
use zephyr_scan::pipeline::{self, parser, ScanRequest, Source, Verdict};

fn req(content_type: &str, body: &str) -> ScanRequest {
    ScanRequest::new(
        Source::Http,
        Some(content_type.to_owned()),
        Bytes::from(body.to_owned()),
    )
}

#[test]
fn clean_xml_parses_and_scans_clean() {
    let report = pipeline::run(
        &req("application/xml", "<patient><name>Alice</name></patient>"),
        &ScanConfig::default(),
    );
    assert_eq!(report.verdict, Verdict::Clean);
    assert!(!report.is_blocking());
}

#[test]
fn xxe_payload_is_blocked() {
    let doc = r#"<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<foo>&xxe;</foo>"#;
    let report = pipeline::run(&req("application/xml", doc), &ScanConfig::default());
    assert!(
        report.is_blocking(),
        "XXE payload must block, got {:?}",
        report.verdict
    );
}

#[test]
fn xslt_payload_is_blocked() {
    let doc = r#"<?xml version="1.0"?>
<?xml-stylesheet type="text/xsl" href="evil.xsl"?>
<doc><xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"/></doc>"#;
    let report = pipeline::run(&req("application/xml", doc), &ScanConfig::default());
    assert!(
        report.is_blocking(),
        "XSLT payload must block, got {:?}",
        report.verdict
    );
}

#[test]
fn script_injection_is_blocked() {
    let report = pipeline::run(
        &req("application/xml", "<doc><script>alert(1)</script></doc>"),
        &ScanConfig::default(),
    );
    assert!(report.is_blocking());
}

#[test]
fn clean_hl7_scans_clean() {
    let msg = "MSH|^~\\&|SEND|FAC|RECV|FAC|20240101||ADT^A01|1|P|2.4\rPID|1||12345||DOE^JOHN";
    let report = pipeline::run(&req("application/hl7-v2", msg), &ScanConfig::default());
    assert_eq!(
        report.verdict,
        Verdict::Clean,
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn hl7_with_script_is_blocked() {
    let msg = "MSH|^~\\&|SEND|FAC|RECV|FAC|20240101||ADT^A01|1|P|2.4\rPID|1||<script>x</script>";
    let report = pipeline::run(&req("application/hl7-v2", msg), &ScanConfig::default());
    assert!(report.is_blocking());
}

#[test]
fn clean_json_scans_clean() {
    let report = pipeline::run(
        &req("application/json", r#"{"id":1,"name":"ok"}"#),
        &ScanConfig::default(),
    );
    assert_eq!(report.verdict, Verdict::Clean);
}

#[test]
fn malformed_xml_does_not_panic() {
    let report = pipeline::run(
        &req("application/xml", "<a><b></a>"),
        &ScanConfig::default(),
    );
    // A parse failure is recorded, not fatal — the pipeline still completes.
    assert!(report.findings.iter().any(|f| f.rule_id == "parser.failed"));
}

#[test]
fn oversized_payload_is_rejected_before_parsing() {
    let cfg = ScanConfig {
        max_body_bytes: 16,
        ..Default::default()
    };
    let report = pipeline::run(
        &req(
            "application/xml",
            "<patient><name>much too long</name></patient>",
        ),
        &cfg,
    );
    assert_eq!(report.verdict, Verdict::Error);
    assert!(report.is_blocking());
}

#[test]
fn parser_extracts_field_names() {
    let parsed = parser::parse(&req("application/xml", "<root><a/><b/><c/></root>")).unwrap();
    assert_eq!(parsed.fields, vec!["root", "a", "b", "c"]);
}

#[test]
fn parser_enforces_depth_limit() {
    let mut doc = String::new();
    for _ in 0..300 {
        doc.push_str("<a>");
    }
    for _ in 0..300 {
        doc.push_str("</a>");
    }
    assert!(parser::parse(&req("application/xml", &doc)).is_err());
}
