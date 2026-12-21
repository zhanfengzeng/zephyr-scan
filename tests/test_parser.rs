//! 解析器的集成测试。
//!
//! 这些测试调用公开管线入口而非解析器内部实现，
//! 因此在解析器实现变更后仍能继续工作。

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
    // 解析失败会被记录，但不是致命的 —— 管线仍然完成。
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

// ─── 测试样本验证 ─────────────────────────────────────────────────────

#[test]
fn clean_xml_sample_scans_clean() {
    let body = include_str!("test_samples/clean/cda_summary.xml");
    let report = pipeline::run(&req("application/xml", body), &ScanConfig::default());
    assert_eq!(
        report.verdict,
        Verdict::Clean,
        "clean XML 样本应扫描为 clean，findings: {:?}",
        report.findings
    );
}

#[test]
fn clean_hl7_sample_scans_clean() {
    let body = include_str!("test_samples/clean/adt_a01.hl7");
    let report = pipeline::run(&req("application/hl7-v2", body), &ScanConfig::default());
    assert_eq!(
        report.verdict,
        Verdict::Clean,
        "clean HL7 样本应扫描为 clean，findings: {:?}",
        report.findings
    );
}

#[test]
fn clean_json_sample_scans_clean() {
    let body = include_str!("test_samples/clean/patient.json");
    let report = pipeline::run(&req("application/json", body), &ScanConfig::default());
    assert_eq!(
        report.verdict,
        Verdict::Clean,
        "clean JSON 样本应扫描为 clean，findings: {:?}",
        report.findings
    );
}

#[test]
fn malicious_xxe_sample_is_blocked() {
    let body = include_str!("test_samples/malicious/xxe_passwd.xml");
    let report = pipeline::run(&req("application/xml", body), &ScanConfig::default());
    assert!(report.is_blocking(), "XXE 样本应被拦截");
}

#[test]
fn malicious_xslt_sample_is_blocked() {
    let body = include_str!("test_samples/malicious/xslt_exfil.xml");
    let report = pipeline::run(&req("application/xml", body), &ScanConfig::default());
    assert!(report.is_blocking(), "XSLT 样本应被拦截");
}

#[test]
fn malicious_hl7_script_sample_is_blocked() {
    let body = include_str!("test_samples/malicious/hl7_script.hl7");
    let report = pipeline::run(&req("application/hl7-v2", body), &ScanConfig::default());
    assert!(report.is_blocking(), "HL7 脚本注入样本应被拦截");
}

#[test]
fn malicious_eicar_sample_is_blocked() {
    let body = include_str!("test_samples/malicious/eicar.txt");
    let report = pipeline::run(&req("application/octet-stream", body), &ScanConfig::default());
    assert!(report.is_blocking(), "EICAR 样本应被拦截");
}

#[test]
fn malicious_billion_laughs_sample_is_blocked() {
    let body = include_str!("test_samples/malicious/billion_laughs.xml");
    let report = pipeline::run(&req("application/xml", body), &ScanConfig::default());
    assert!(report.is_blocking(), "Billion Laughs 样本应被拦截");
}

#[test]
fn malicious_json_injection_sample_is_blocked() {
    let body = include_str!("test_samples/malicious/json_injection.json");
    let report = pipeline::run(&req("application/json", body), &ScanConfig::default());
    assert!(report.is_blocking(), "JSON 注入样本应被拦截");
}

// ─── 启发式分析 ───────────────────────────────────────────────────────

#[test]
fn heuristic_depth_exceeded_is_detected() {
    // 构造嵌套深度超过 20 的 XML
    let mut doc = String::from("<root>");
    for _ in 0..25 {
        doc.push_str("<a>");
    }
    for _ in 0..25 {
        doc.push_str("</a>");
    }
    doc.push_str("</root>");

    let report = pipeline::run(&req("application/xml", &doc), &ScanConfig::default());
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "heuristic.depth_exceeded"),
        "应检测到嵌套深度异常，findings: {:?}",
        report.findings
    );
}

#[test]
fn heuristic_control_chars_are_detected() {
    let doc = "<root><data>normal\x00hidden\x01data</data></root>";
    let report = pipeline::run(&req("application/xml", doc), &ScanConfig::default());
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "heuristic.control_chars"),
        "应检测到控制字符，findings: {:?}",
        report.findings
    );
}

#[test]
fn heuristic_disabled_produces_no_findings() {
    let cfg = ScanConfig {
        heuristic_enabled: false,
        ..Default::default()
    };
    let doc = "<root><data>normal\x00hidden</data></root>";
    let report = pipeline::run(&req("application/xml", doc), &cfg);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id.starts_with("heuristic.")),
        "启发式关闭时不应产生启发式发现，findings: {:?}",
        report.findings
    );
}

// ─── 预检增强 ─────────────────────────────────────────────────────────

#[test]
fn precheck_allowed_types_rejects_disallowed() {
    let cfg = ScanConfig {
        precheck_allowed_types: vec!["xml".into()],
        ..Default::default()
    };
    let report = pipeline::run(
        &req("application/hl7-v2", "MSH|^~\\&|SEND|FAC"),
        &cfg,
    );
    assert_eq!(
        report.verdict,
        Verdict::Error,
        "不允许的格式应被预检拒绝"
    );
}

#[test]
fn precheck_master_switch_skips_all_guards() {
    let cfg = ScanConfig {
        precheck_enabled: false,
        ..Default::default()
    };
    // 即使载荷包含 DTD 实体，总开关关闭时也不拦截
    let bomb = r#"<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><lolz>&lol;</lolz>"#;
    let report = pipeline::run(&req("application/xml", bomb), &cfg);
    assert!(
        report.verdict != Verdict::Error,
        "总开关关闭时预检不应拦截"
    );
}
