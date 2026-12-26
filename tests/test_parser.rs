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
// 这些用例锁定对抗性样本的行为基线：
// - 正例：简单混淆后仍必须检出（规则/启发式/解码层共同覆盖的绕过）。
// - 负例：形似恶意的良性载荷不得误报。
// 注：解码层（P1-1）已落地 —— 编码载荷在解码视图上重扫（见
// src/pipeline/decode.rs），下方涉及编码的断言即基于该行为。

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
    // 语义更新（P0 声明式编码豁免后）：attachment 命名的纯 base64 字段不再
    // 触发 heuristic.high_entropy（合法临床附件同理），隐藏载荷由 decode 层
    // 解码重扫后以 decoder.active.* **Critical** 精确检出 —— 比模糊的熵告警
    // 更强。本测试断言：仍然拦截 + 检出来自 decode 层 + 熵启发式保持沉默。
    let doc = r#"<?xml version="1.0"?>
<doc><data encoding="base64">PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==</data></doc>"#;
    let report = pipeline::run(&req("application/xml", doc), &ScanConfig::default());
    assert!(
        report.is_blocking(),
        "高熵 base64 载荷应被拦截，got {:?}",
        report.verdict
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.engine == pipeline::Engine::Decoder && f.rule_id.contains("script")),
        "decode 层应解码并检出隐藏脚本，findings: {:?}",
        report.findings
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "heuristic.high_entropy"),
        "声明式编码通道不应触发熵启发式，findings: {:?}",
        report.findings
    );
}

#[test]
fn hex_encoded_threat_is_caught_by_decode_layer() {
    // P1-1：解码层开启后，hex 编码的威胁应被解码并重扫检出。
    // hex("<script>alert(1)</script>")
    let hex = doc_hex("<script>alert(1)</script>");
    let doc = format!(r#"<?xml version="1.0"?><doc><data>{hex}</data></doc>"#);
    let cfg = ScanConfig {
        decode_enabled: true,
        ..Default::default()
    };
    let report = pipeline::run(&req("application/xml", &doc), &cfg);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.starts_with("decoder.")),
        "hex 编码威胁应产生 decoder.* 发现，findings: {:?}",
        report.findings
    );
}

#[test]
fn base64_encoded_threat_is_caught_by_decode_layer() {
    // P1-1：base64 编码的威胁经解码重扫后被 decoder.* 规则命中。
    // base64(" <script>alert(1)</script> ")
    let b64 = "PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==";
    let doc = format!(r#"<?xml version="1.0"?><doc><data>{b64}</data></doc>"#);
    let cfg = ScanConfig {
        decode_enabled: true,
        ..Default::default()
    };
    let report = pipeline::run(&req("application/xml", &doc), &cfg);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.starts_with("decoder.")),
        "base64 编码威胁应产生 decoder.* 发现，findings: {:?}",
        report.findings
    );
}

#[test]
fn decode_layer_off_does_not_rescan_encoded_content() {
    // 开关测试：解码层关闭时，不产生 decoder.* 发现（仅原始字节扫描）。
    let b64 = "PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==";
    let doc = format!(r#"<?xml version="1.0"?><doc><data>{b64}</data></doc>"#);
    let cfg = ScanConfig {
        decode_enabled: false,
        ..Default::default()
    };
    let report = pipeline::run(&req("application/xml", &doc), &cfg);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id.starts_with("decoder.")),
        "解码层关闭时不应产生 decoder.* 发现，findings: {:?}",
        report.findings
    );
}

/// 将字符串编码为十六进制（测试辅助）。
fn doc_hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02x}")).collect()
}

// ─── IOC 情报匹配 (P1-3) ────────────────────────────────────────────────

/// 正向：载荷摘要命中 IOC 黑名单时产生 ioc.hash_match 发现。
#[test]
fn ioc_blocklisted_payload_is_caught() {
    // 写入一个临时语料：记录已知载荷的 sha256。
    let dir = std::env::temp_dir().join(format!("zephyr-ioc-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let payload = "zephyr-scan-ioc-e2e-payload";
    // 计算 sha256（小写 hex），与 ioc 模块一致。
    use sha2::{Digest, Sha256};
    let sha256 = zephyr_scan::pipeline::ioc::hex_lower(&Sha256::digest(payload.as_bytes()));
    std::fs::write(dir.join("sha256.txt"), format!("{sha256}\n")).unwrap();

    // 加载到进程全局（本测试进程内唯一加载者）。
    zephyr_scan::pipeline::ioc::load_global(&dir);

    let cfg = ScanConfig {
        ioc_enabled: true,
        ..Default::default()
    };
    let report = pipeline::run(&req("application/octet-stream", payload), &cfg);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "ioc.hash_match"),
        "预期 ioc.hash_match 发现，findings: {:?}",
        report.findings
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// 负向：载荷摘要不在黑名单时不产生 ioc 发现。
#[test]
fn ioc_unlisted_payload_is_clean() {
    let cfg = ScanConfig {
        ioc_enabled: true,
        ..Default::default()
    };
    let report = pipeline::run(&req("application/octet-stream", "unlisted-payload"), &cfg);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "ioc.hash_match"),
        "未命中黑名单不应有 ioc 发现，findings: {:?}",
        report.findings
    );
}

/// 开关：ioc_enabled=false 时不产生 ioc 发现（即便全局已加载）。
#[test]
fn ioc_disabled_produces_no_findings() {
    let cfg = ScanConfig {
        ioc_enabled: false,
        ..Default::default()
    };
    let report = pipeline::run(&req("application/octet-stream", "any-payload"), &cfg);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "ioc.hash_match"),
        "开关关闭时不应有 ioc 发现，findings: {:?}",
        report.findings
    );
}
