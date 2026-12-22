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
    let report = pipeline::run(
        &req("application/octet-stream", body),
        &ScanConfig::default(),
    );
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
    let report = pipeline::run(&req("application/hl7-v2", "MSH|^~\\&|SEND|FAC"), &cfg);
    assert_eq!(report.verdict, Verdict::Error, "不允许的格式应被预检拒绝");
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
    assert!(report.verdict != Verdict::Error, "总开关关闭时预检不应拦截");
}

// ─── 对抗绕过回归 (P0-8) ───────────────────────────────────────────────
//
// 这些用例锁定对抗性样本当前的行为，作为 P1-1（递归解码层）落地前的基线：
// - 正例：简单混淆后仍必须检出（规则/启发式已覆盖的绕过）。
// - 负例：形似恶意的良性载荷不得误报。
// - 已知缺口：当前引擎不做编码解码，编码后的载荷会绕过；此断言锁定该行为，
//   待 P1-1 引入解码层后需翻转该断言。

#[test]
fn xxe_with_case_and_whitespace_obfuscation_still_blocks() {
    // 大小写与空白混淆的 XXE —— 解析器/规则必须仍能识别。
    let doc = r#"<?xml version="1.0"?>
<!DocType foo [
  <!EnTiTy   xxe   SYSTEM   "file:///etc/passwd">
]>
<foo>&xxe;</foo>"#;
    let report = pipeline::run(&req("application/xml", doc), &ScanConfig::default());
    assert!(
        report.is_blocking(),
        "混淆大小写的 XXE 仍须阻断，got {:?}",
        report.verdict
    );
}

#[test]
fn benign_doctype_without_entity_is_not_flagged_as_xxe() {
    // 负例：合法的 DOCTYPE 声明（无外部实体）不应被当作 XXE 误报。
    let doc = r#"<?xml version="1.0"?>
<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1.dtd">
<html><body>hello</body></html>"#;
    let report = pipeline::run(&req("application/xml", doc), &ScanConfig::default());
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id.starts_with("xml.xxe")),
        "合法 DOCTYPE 不应产生 XXE 发现，findings: {:?}",
        report.findings
    );
}

#[test]
fn base64_encoded_payload_is_flagged_by_entropy_heuristic() {
    // base64(" <script>alert(1)</script> ") = PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==
    // 该 blob 熵值高于阈值，被 heuristic.high_entropy 拦截 —— 属于正向检出。
    let doc = r#"<?xml version="1.0"?>
<doc><data encoding="base64">PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==</data></doc>"#;
    let report = pipeline::run(&req("application/xml", doc), &ScanConfig::default());
    assert!(
        report.is_blocking(),
        "高熵 base64 载荷应被启发式拦截，got {:?}",
        report.verdict
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "heuristic.high_entropy"),
        "应命中 high_entropy，findings: {:?}",
        report.findings
    );
}

#[test]
fn encoded_inner_content_is_not_decoded_currently() {
    // 已知缺口（P1-1 基线）：当前引擎只检测"疑似编码"（熵/长度），
    // 并不真正解码后重扫。因此低熵的、伪装成正常文本的内嵌内容不会被解码检出。
    // 这里用一段短 hex（低于 200 字符阈值，熵不高）来锁定"不解码"的现状：
    // P1-1 引入递归解码层后，应改为解码后检出内嵌威胁。
    //
    // hex("<script>") = 3c7363726970743e  (短，不触发 encoded_content 200 阈值)
    let doc = r#"<?xml version="1.0"?>
<doc><data>3c7363726970743e</data></doc>"#;
    let report = pipeline::run(&req("application/xml", doc), &ScanConfig::default());
    // 当前行为：不解码 hex，因此无阻断发现（记录基线，非最终期望）。
    assert!(
        !report.is_blocking(),
        "基线断言：当前引擎未解码 hex 内容。若此处失败，说明 P1-1 解码层已上线，\
         请翻转本断言并更新计划。"
    );
}
