//! 阶段 1 —— 预检。
//!
//! 在解析之前执行的轻量、低开销防护。职责是拒绝那些分析起来危险或
//! 浪费资源的输入。

use crate::config::ScanConfig;
use crate::pipeline::ScanRequest;
use crate::Error;

/// 防护载荷免受大小和形态滥用。
///
/// 当载荷不应被扫描时返回 `Err(Error::Rejected(_))`。
///
/// 每道防护都可通过 [`ScanConfig`] 独立开关。大小限制始终生效 ——
/// 它是防资源耗尽的第一道防线，由 `max_body_bytes` 控制而非布尔值。
pub fn check(req: &ScanRequest, cfg: &ScanConfig) -> Result<(), Error> {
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

    // 3. 声明类型 vs 实际类型。类型不匹配本身不致命，但声明为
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

    // 4. XML 炸弹防护：拒绝携带 DTD 实体声明的文档。这是字节级启发式，
    //    在解析器看到文档之前执行。
    if cfg.precheck_bomb_guard && looks_like_xml(&req.body) && has_dtd_entity(&req.body) {
        return Err(Error::Rejected(
            "XML 文档声明了 DTD 实体（可能是实体扩展攻击）".into(),
        ));
    }

    Ok(())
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
}
