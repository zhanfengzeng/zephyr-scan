//! Stage 1 — pre-check.
//!
//! Cheap, allocation-light guards that run before any parsing. Their job is to
//! reject input that would be dangerous or wasteful to analyze at all.

use crate::config::ScanConfig;
use crate::pipeline::ScanRequest;
use crate::Error;

/// Guard the payload against size and shape abuse.
///
/// Returns `Err(Error::Rejected(_))` when the payload must not be scanned.
///
/// Each guard is individually switchable via [`ScanConfig`]. The size limit is
/// always enforced — it is the primary defence against resource exhaustion and
/// is controlled by `max_body_bytes` rather than a boolean.
pub fn check(req: &ScanRequest, cfg: &ScanConfig) -> Result<(), Error> {
    // 1. Size limit — always on. The primary defence against resource
    //    exhaustion; raise max_body_bytes to relax it.
    if req.len() > cfg.max_body_bytes {
        return Err(Error::Rejected(format!(
            "payload of {} bytes exceeds limit of {} bytes",
            req.len(),
            cfg.max_body_bytes
        )));
    }

    // 2. Empty payloads are trivially clean; let the caller short-circuit.
    if req.is_empty() {
        return Ok(());
    }

    // 3. Declared vs. actual type. A mismatch is not fatal on its own, but a
    //    declared XML/HL7 payload that sniffs as an archive is a red flag.
    if cfg.precheck_type_sniff {
        if let Some(declared) = &req.content_type {
            if let Some(actual) = infer::get(&req.body) {
                let declared_is_text = declared.starts_with("text/")
                    || declared.contains("xml")
                    || declared.contains("json")
                    || declared.contains("hl7");
                if declared_is_text && !actual.mime_type().starts_with("text/") {
                    return Err(Error::Rejected(format!(
                        "declared content-type {declared} but payload sniffs as {}",
                        actual.mime_type()
                    )));
                }
            }
        }
    }

    // 4. XML bomb guard: reject documents carrying a DTD with entity
    //    declarations. This is a byte-level heuristic that runs before the
    //    parser ever sees the document.
    if cfg.precheck_bomb_guard && looks_like_xml(&req.body) && has_dtd_entity(&req.body) {
        return Err(Error::Rejected(
            "XML document declares DTD entities (possible entity-expansion attack)".into(),
        ));
    }

    Ok(())
}

fn looks_like_xml(body: &[u8]) -> bool {
    let head = &body[..body.len().min(512)];
    head.windows(5).any(|w| w == b"<?xml".as_slice()) || head.starts_with(b"<")
}

/// Detect `<!ENTITY` inside a `<!DOCTYPE ...>` block.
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

    // --- switchable guards -------------------------------------------------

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
        // A ZIP header declared as XML would normally be rejected.
        let zip_like = "PK\x03\x04not really xml";
        assert!(check(&req(Some("application/xml"), zip_like), &cfg).is_ok());
    }

    #[test]
    fn size_limit_is_always_enforced() {
        // The size limit has no boolean switch — it is controlled by
        // max_body_bytes and stays active even with every guard off.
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
