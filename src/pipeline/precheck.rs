//! 阶段 1 —— 预检。
//!
//! 在解析之前执行的轻量、低开销防护。职责是拒绝那些分析起来危险或
//! 浪费资源的输入。
//!
//! # 防护列表
//!
//! | # | 防护 | 配置键 | 说明 |
//! |---|---|---|---|
//! | 1 | 大小限制 | `max_body_bytes` | 始终生效，防资源耗尽 |
//! | 2 | 类型白名单 | `precheck_allowed_types` | 拒绝不在白名单内的格式 |
//! | 3 | 类型嗅探 | `precheck_type_sniff` | 声明类型与实际类型矛盾时拒绝 |
//! | 4 | XML 炸弹防护 | `precheck_bomb_guard` | 字节级检测 DTD 实体声明 |
//! | 5 | 超时预算 | `precheck_timeout_ms` | 超时跳过剩余检查，不拦截 |
//!
//! # 失败策略
//!
//! 预检自身出错（非策略命中）时，由 `precheck_on_error` 决定：
//! - `skip`（默认）：放行给引擎裁决
//! - `reject`：直接拒绝

use std::time::Instant;

use crate::config::{PrecheckErrorPolicy, ScanConfig};
use crate::pipeline::ScanRequest;
use crate::Error;

/// 防护载荷免受大小和形态滥用。
///
/// 当载荷不应被扫描时返回 `Err(Error::Rejected(_))`。
///
/// 每道防护都可通过 [`ScanConfig`] 独立开关。大小限制始终生效 ——
/// 它是防资源耗尽的第一道防线，由 `max_body_bytes` 控制而非布尔值。
pub fn check(req: &ScanRequest, cfg: &ScanConfig) -> Result<(), Error> {
    // 0. 总开关 —— 关闭则跳过所有预检。
    if !cfg.precheck_enabled {
        // 大小限制是防资源耗尽的最后防线，即使预检关闭也必须执行。
        if req.len() > cfg.max_body_bytes {
            return Err(Error::Rejected(format!(
                "载荷 {} 字节，超过限制 {} 字节",
                req.len(),
                cfg.max_body_bytes
            )));
        }
        return Ok(());
    }

    let started = Instant::now();

    // 1. 大小限制 —— 始终生效。防资源耗尽的第一道防线；
    //    调大 max_body_bytes 可放宽。
    if req.len() > cfg.max_body_bytes {
        return Err(Error::Rejected(format!(
            "载荷 {} 字节，超过限制 {} 字节",
            req.len(),
            cfg.max_body_bytes
        )));
    }

    // 2. 空载荷天然干净；让调用方短路。
    if req.is_empty() {
        return Ok(());
    }

    // 3. 类型白名单 —— 拒绝不在白名单内的格式。
    if !cfg.precheck_allowed_types.is_empty() {
        let detected = detect_format(req);
        if let Some(format) = detected {
            if !cfg
                .precheck_allowed_types
                .iter()
                .any(|t| t.eq_ignore_ascii_case(format))
            {
                return Err(Error::Rejected(format!(
                    "载荷格式 {format} 不在允许列表 {:?} 内",
                    cfg.precheck_allowed_types
                )));
            }
        }
    }

    // 4. 声明类型 vs 实际类型。类型不匹配本身不致命，但声明为
    //    XML/HL7 却嗅探为压缩包的载荷是危险信号。
    if cfg.precheck_type_sniff {
        if let Some(declared) = &req.content_type {
            if let Some(actual) = infer::get(&req.body) {
                let declared_is_text = declared.starts_with("text/")
                    || declared.contains("xml")
                    || declared.contains("json")
                    || declared.contains("hl7");
                if declared_is_text && !actual.mime_type().starts_with("text/") {
                    return Err(Error::Rejected(format!(
                        "声明的 content-type 是 {declared}，但载荷嗅探为 {}",
                        actual.mime_type()
                    )));
                }
            }
        }
    }

    // 5. XML 炸弹防护：拒绝携带 DTD 实体声明的文档。这是字节级启发式，
    //    在解析器看到文档之前执行。
    if cfg.precheck_bomb_guard && looks_like_xml(&req.body) && has_dtd_entity(&req.body) {
        return Err(Error::Rejected(
            "XML 文档声明了 DTD 实体（可能是实体扩展攻击）".into(),
        ));
    }

    // 6. 超时检查 —— 如果预检已超出预算，跳过剩余检查并放行给引擎。
    //    超时不是拦截条件，只是放弃预检的剩余防护。
    if cfg.precheck_timeout_ms > 0 {
        let elapsed = started.elapsed();
        if elapsed.as_millis() as u64 > cfg.precheck_timeout_ms {
            tracing::warn!(
                elapsed_ms = elapsed.as_millis() as u64,
                budget_ms = cfg.precheck_timeout_ms,
                "预检超时，跳过剩余检查"
            );
        }
    }

    Ok(())
}

/// 处理预检自身出错时的策略。
///
/// `skip` 返回 `Ok(())` 放行给引擎；`reject` 返回 `Err`。
pub fn handle_error(err: Error, cfg: &ScanConfig) -> Result<(), Error> {
    match cfg.precheck_on_error {
        PrecheckErrorPolicy::Skip => {
            tracing::warn!(error = %err, "预检出错，按策略跳过放行");
            Ok(())
        }
        PrecheckErrorPolicy::Reject => {
            tracing::warn!(error = %err, "预检出错，按策略拒绝");
            Err(err)
        }
    }
}

/// 从载荷内容推断格式。返回 `"xml"`、`"hl7"`、`"json"` 或 `None`。
fn detect_format(req: &ScanRequest) -> Option<&'static str> {
    // 优先使用 content-type 头。
    if let Some(ct) = &req.content_type {
        let ct_lower = ct.to_ascii_lowercase();
        if ct_lower.contains("xml") {
            return Some("xml");
        }
        if ct_lower.contains("hl7") {
            return Some("hl7");
        }
        if ct_lower.contains("json") {
            return Some("json");
        }
    }

    // 回退到内容嗅探。
    let head = &req.body[..req.body.len().min(512)];

    // XML：以 `<?xml` 或 `<` 开头。
    if head.starts_with(b"<?xml") || head.starts_with(b"<") {
        return Some("xml");
    }

    // JSON：以 `{` 或 `[` 开头。
    if head.starts_with(b"{") || head.starts_with(b"[") {
        return Some("json");
    }

    // HL7：以 `MSH` 开头。
    if head.starts_with(b"MSH") {
        return Some("hl7");
    }

    None
}

fn looks_like_xml(body: &[u8]) -> bool {
    let head = &body[..body.len().min(512)];
    head.windows(5).any(|w| w == b"<?xml".as_slice()) || head.starts_with(b"<")
}

/// 检测 `<!DOCTYPE ...>` 块内的 `<!ENTITY`。
fn has_dtd_entity(body: &[u8]) -> bool {
    let lower: Vec<u8> = body
        .iter()
        .take(64 * 1024)
        .map(|b| b.to_ascii_lowercase())
        .collect();
    contains(&lower, b"<!doctype") && contains(&lower, b"<!entity")
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::Source;
    use bytes::Bytes;

    fn req(ct: Option<&str>, body: &str) -> ScanRequest {
        ScanRequest::new(
            Source::Http,
            ct.map(str::to_owned),
            Bytes::from(body.to_owned()),
        )
    }

    #[test]
    fn accepts_plain_xml() {
        let cfg = ScanConfig::default();
        assert!(check(&req(Some("application/xml"), "<a><b/></a>"), &cfg).is_ok());
    }

    #[test]
    fn rejects_oversized() {
        let cfg = ScanConfig {
            max_body_bytes: 4,
            ..Default::default()
        };
        assert!(check(&req(None, "0123456789"), &cfg).is_err());
    }

    #[test]
    fn rejects_billion_laughs_shape() {
        let cfg = ScanConfig::default();
        let bomb =
            r#"<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><lolz>&lol;</lolz>"#;
        let err = check(&req(Some("application/xml"), bomb), &cfg).unwrap_err();
        assert!(
            err.to_string().contains("entity"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn empty_payload_passes() {
        let cfg = ScanConfig::default();
        assert!(check(&req(None, ""), &cfg).is_ok());
    }

    // --- 可开关的防护 -------------------------------------------------

    #[test]
    fn bomb_guard_can_be_disabled() {
        let cfg = ScanConfig {
            precheck_bomb_guard: false,
            ..Default::default()
        };
        let bomb =
            r#"<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><lolz>&lol;</lolz>"#;
        assert!(check(&req(Some("application/xml"), bomb), &cfg).is_ok());
    }

    #[test]
    fn type_sniff_can_be_disabled() {
        let cfg = ScanConfig {
            precheck_type_sniff: false,
            ..Default::default()
        };
        // 声明为 XML 的 ZIP 头通常会被拒绝。
        let zip_like = "PK\x03\x04not really xml";
        assert!(check(&req(Some("application/xml"), zip_like), &cfg).is_ok());
    }

    #[test]
    fn size_limit_is_always_enforced() {
        // 大小限制没有布尔开关 —— 它由 max_body_bytes 控制，
        // 即使所有防护都关闭也保持生效。
        let cfg = ScanConfig {
            precheck_enabled: false,
            precheck_type_sniff: false,
            precheck_bomb_guard: false,
            max_body_bytes: 4,
            ..Default::default()
        };
        assert!(check(&req(None, "0123456789"), &cfg).is_err());
    }

    // --- 总开关 -------------------------------------------------------

    #[test]
    fn master_switch_skips_all_guards() {
        let cfg = ScanConfig {
            precheck_enabled: false,
            ..Default::default()
        };
        // 即使载荷包含 DTD 实体，总开关关闭时也不拦截。
        let bomb =
            r#"<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><lolz>&lol;</lolz>"#;
        assert!(check(&req(Some("application/xml"), bomb), &cfg).is_ok());
    }

    // --- 类型白名单 ---------------------------------------------------

    #[test]
    fn allowed_types_rejects_disallowed_format() {
        let cfg = ScanConfig {
            precheck_allowed_types: vec!["xml".into(), "json".into()],
            ..Default::default()
        };
        // HL7 不在白名单内。
        let hl7 = "MSH|^~\\&|SENDING|FACILITY";
        assert!(check(&req(Some("application/hl7-v2"), hl7), &cfg).is_err());
    }

    #[test]
    fn allowed_types_accepts_listed_format() {
        let cfg = ScanConfig {
            precheck_allowed_types: vec!["xml".into(), "json".into()],
            ..Default::default()
        };
        assert!(check(&req(Some("application/xml"), "<a/>"), &cfg).is_ok());
    }

    #[test]
    fn empty_allowed_types_accepts_anything() {
        let cfg = ScanConfig {
            precheck_allowed_types: vec![],
            ..Default::default()
        };
        assert!(check(&req(None, "MSH|^~\\&|"), &cfg).is_ok());
    }

    // --- 失败策略 -----------------------------------------------------

    #[test]
    fn error_policy_skip_returns_ok() {
        let cfg = ScanConfig {
            precheck_on_error: PrecheckErrorPolicy::Skip,
            ..Default::default()
        };
        let err = Error::Rejected("测试错误".into());
        assert!(handle_error(err, &cfg).is_ok());
    }

    #[test]
    fn error_policy_reject_returns_err() {
        let cfg = ScanConfig {
            precheck_on_error: PrecheckErrorPolicy::Reject,
            ..Default::default()
        };
        let err = Error::Rejected("测试错误".into());
        assert!(handle_error(err, &cfg).is_err());
    }

    // --- 格式检测 -----------------------------------------------------

    #[test]
    fn detects_xml_by_content_type() {
        let r = req(Some("application/xml"), "anything");
        assert_eq!(detect_format(&r), Some("xml"));
    }

    #[test]
    fn detects_xml_by_content() {
        let r = req(None, "<?xml version=\"1.0\"?><a/>");
        assert_eq!(detect_format(&r), Some("xml"));
    }

    #[test]
    fn detects_json_by_content_type() {
        let r = req(Some("application/json"), "anything");
        assert_eq!(detect_format(&r), Some("json"));
    }

    #[test]
    fn detects_json_by_content() {
        let r = req(None, "{\"key\": \"value\"}");
        assert_eq!(detect_format(&r), Some("json"));
    }

    #[test]
    fn detects_hl7_by_content() {
        let r = req(None, "MSH|^~\\&|SENDING");
        assert_eq!(detect_format(&r), Some("hl7"));
    }

    #[test]
    fn unknown_format_returns_none() {
        let r = req(None, "random binary garbage \x00\x01\x02");
        assert_eq!(detect_format(&r), None);
    }
}
