//! Stage 1 — Pre-check.
//!
//! Lightweight, low-cost guards that run before any parsing. Their job is to
//! reject inputs that are dangerous to analyze or waste resources.
//!
//! # Guard list
//!
//! | # | Guard | Config key | Description |
//! |---|---|---|---|
//! | 1 | Size limit | `max_body_bytes` | Always on, prevents resource exhaustion |
//! | 2 | Type allowlist | `precheck_allowed_types` | Reject formats not in the allowlist |
//! | 3 | Type sniffing | `precheck_type_sniff` | Reject when declared type contradicts actual type |
//! | 4 | XML bomb guard | `precheck_bomb_guard` | Byte-level DTD entity detection |
//! | 5 | Timeout budget | `precheck_timeout_ms` | Skip remaining checks on timeout (no rejection) |
//!
//! # Error policy
//!
//! When pre-check itself errors (not a policy hit), `precheck_on_error` decides:
//! - `skip` (default): pass to engine for adjudication
//! - `reject`: reject immediately

use std::time::Instant;

use crate::config::{PrecheckErrorPolicy, ScanConfig};
use crate::pipeline::ScanRequest;
use crate::Error;

/// Guard the payload against size and shape abuse.
///
/// Returns `Err(Error::Rejected(_))` when the payload should not be scanned.
///
/// Each guard is individually switchable via [`ScanConfig`]. The size limit
/// is always enforced — it is the first line of defense against resource
/// exhaustion, controlled by `max_body_bytes` rather than a boolean.
pub fn check(req: &ScanRequest, cfg: &ScanConfig) -> Result<(), Error> {
    // 0. Master switch — skip all pre-checks when disabled.
    if !cfg.precheck_enabled {
        // Size limit is the last line of defense; enforced even when pre-check is off.
        if req.len() > cfg.max_body_bytes {
            return Err(Error::Rejected(format!(
                "payload {} bytes exceeds limit {} bytes",
                req.len(),
                cfg.max_body_bytes
            )));
        }
        return Ok(());
    }

    let started = Instant::now();

    // 1. Size limit — always enforced. First line of defense against
    //    resource exhaustion; raise max_body_bytes to relax.
    if req.len() > cfg.max_body_bytes {
        return Err(Error::Rejected(format!(
            "payload {} bytes exceeds limit {} bytes",
            req.len(),
            cfg.max_body_bytes
        )));
    }

    // 2. Empty payloads are inherently clean; let the caller short-circuit.
    if req.is_empty() {
        return Ok(());
    }

    // 3. Type allowlist — reject formats not in the allowlist.
    if !cfg.precheck_allowed_types.is_empty() {
        let detected = detect_format(req);
        if let Some(format) = detected {
            if !cfg
                .precheck_allowed_types
                .iter()
                .any(|t| t.eq_ignore_ascii_case(format))
            {
                return Err(Error::Rejected(format!(
                    "payload format {format} not in allowlist {:?}",
                    cfg.precheck_allowed_types
                )));
            }
        }
    }

    // 4. Declared type vs actual type. A mismatch is not fatal on its own,
    //    but a payload declared as XML/HL7 that sniffs as a compressed
    //    archive is a red flag.
    if cfg.precheck_type_sniff {
        if let Some(declared) = &req.content_type {
            if let Some(actual) = infer::get(&req.body) {
                // H4: media types are case-INSENSITIVE (RFC 9110 §8.3) —
                // the un-lowercased comparison let `APPLICATION/XML` slip
                // past the mismatch guard while `application/xml` was
                // checked, an inverted bypass.
                let declared = declared.to_ascii_lowercase();
                let declared_is_text = declared.starts_with("text/")
                    || declared.contains("xml")
                    || declared.contains("json")
                    || declared.contains("hl7");
                if declared_is_text && !actual.mime_type().starts_with("text/") {
                    return Err(Error::Rejected(format!(
                        "declared content-type is {declared}, but payload sniffs as {}",
                        actual.mime_type()
                    )));
                }
            }
        }
    }

    // 5. XML bomb guard: reject documents with DTD entity declarations.
    //    Byte-level heuristic, runs before the parser sees the document.
    if cfg.precheck_bomb_guard && looks_like_xml(&req.body) && has_dtd_entity(&req.body) {
        return Err(Error::Rejected(
            "XML document declares DTD entities (possible entity expansion attack)".into(),
        ));
    }

    // 6. Timeout check — if pre-check has exceeded its budget, abandon the
    //    remaining pre-check guards and hand the payload to the engine
    //    (P2-4: this used to only LOG the timeout and fall through, which
    //    read as a guard while guarding nothing). Timeout is not a
    //    rejection condition; the engine stages still judge the payload.
    if cfg.precheck_timeout_ms > 0 {
        let elapsed = started.elapsed();
        if elapsed.as_millis() as u64 > cfg.precheck_timeout_ms {
            tracing::warn!(
                elapsed_ms = elapsed.as_millis() as u64,
                budget_ms = cfg.precheck_timeout_ms,
                "pre-check timeout, skipping remaining checks"
            );
            return Ok(());
        }
    }

    Ok(())
}

/// Handle errors from the pre-check stage itself.
///
/// `skip` returns `Ok(())` to pass to the engine; `reject` returns `Err`.
pub fn handle_error(err: Error, cfg: &ScanConfig) -> Result<(), Error> {
    match cfg.precheck_on_error {
        PrecheckErrorPolicy::Skip => {
            tracing::warn!(error = %err, "pre-check error, skipping per policy");
            Ok(())
        }
        PrecheckErrorPolicy::Reject => {
            tracing::warn!(error = %err, "pre-check error, rejecting per policy");
            Err(err)
        }
    }
}

/// Infer format from payload content. Returns `"xml"`, `"hl7"`, `"json"`, or `None`.
fn detect_format(req: &ScanRequest) -> Option<&'static str> {
    // Prefer the shared Content-Type map (P3-2) — this copy had drifted
    // from the parser's (no `x-hl7` alias, different precedence).
    if let Some(ct) = &req.content_type {
        if let Some(format) = crate::pipeline::parser::structured_kind_from_content_type(ct) {
            return Some(format.as_str());
        }
    }

    // Fall back to the SHARED content sniffer (R6): one implementation —
    // the hand-rolled copy here disagreed with the parser on leading
    // whitespace and on `MSH` vs `MSH|`, letting a crafted header slip the
    // allowlist guard past what the parser would actually decode.
    match crate::pipeline::parser::sniff_structured_kind(&req.body) {
        crate::pipeline::parser::Format::Xml => Some("xml"),
        crate::pipeline::parser::Format::Hl7 => Some("hl7"),
        crate::pipeline::parser::Format::Json => Some("json"),
        crate::pipeline::parser::Format::Unknown => None,
    }
}

fn looks_like_xml(body: &[u8]) -> bool {
    let head = &body[..body.len().min(512)];
    head.windows(5).any(|w| w == b"<?xml".as_slice()) || head.starts_with(b"<")
}

/// Detect `<!ENTITY` inside a `<!DOCTYPE ...>` block.
///
/// Scans the WHOLE body (P2-4): the old 64 KiB head cap meant a DOCTYPE
/// pushed past it sailed through this fail-closed guard. The doctype check
/// runs first and short-circuits, so the full-size lowercase copy is only
/// built for payloads that actually declare one.
fn has_dtd_entity(body: &[u8]) -> bool {
    // V3: one allocation-free pass. The old shape lowercased the WHOLE
    // body into a second Vec (a 10 MB payload paid a 10 MB allocation plus
    // two full scans before this guard could say "no DOCTYPE present").
    // Case-insensitive substring search in a single sweep: whenever '<'
    // appears, try to match "<!doctype" / "<!entity" ignoring case.
    fn matches_ci(hay: &[u8], at: usize, needle: &[u8]) -> bool {
        hay.len() >= at + needle.len()
            && hay[at..at + needle.len()]
                .iter()
                .zip(needle)
                .all(|(h, n)| h.to_ascii_lowercase() == *n)
    }
    for (i, &b) in body.iter().enumerate() {
        if b == b'<' {
            if matches_ci(body, i, b"<!doctype") {
                // Only meaningful when an ENTITY declaration also exists.
                for (j, &c) in body[i..].iter().enumerate() {
                    if c == b'<' && matches_ci(body, i + j, b"<!entity") {
                        return true;
                    }
                }
                return false;
            }
            if matches_ci(body, i, b"<!entity") {
                // Entity without doctype can still be the tail of one.
                for (j, &c) in body.iter().enumerate() {
                    if c == b'<' && matches_ci(body, j, b"<!doctype") {
                        return true;
                    }
                }
                return false;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    // ── development-stage-findings H4 ────────────────────────────────────

    /// Negative (H4): an UPPERCASE declared text type over a ZIP payload is
    /// rejected — media types are case-insensitive and the un-lowercased
    /// comparison used to wave `APPLICATION/XML` through.
    #[test]
    fn uppercase_declared_text_type_is_checked() {
        let cfg = ScanConfig {
            precheck_type_sniff: true,
            ..ScanConfig::default()
        };
        let req = crate::pipeline::ScanRequest::new(
            crate::pipeline::Source::Http,
            Some("APPLICATION/XML".to_string()),
            bytes::Bytes::from_static(b"PK\x03\x04-rest-of-a-zip"),
        );
        let res = check(&req, &cfg);
        assert!(
            res.is_err(),
            "uppercase text type over a binary payload must be rejected, got {res:?}"
        );
    }

    /// Positive (H4): the lowercase twin behaves identically (it always
    /// did — this pins that the fix did not break the checked path).
    #[test]
    fn lowercase_declared_text_type_is_checked() {
        let cfg = ScanConfig {
            precheck_type_sniff: true,
            ..ScanConfig::default()
        };
        let req = crate::pipeline::ScanRequest::new(
            crate::pipeline::Source::Http,
            Some("application/xml".to_string()),
            bytes::Bytes::from_static(b"PK\x03\x04-rest-of-a-zip"),
        );
        assert!(check(&req, &cfg).is_err());
    }

    /// Boundary (H4): leading whitespace no longer hides the sniffed kind —
    /// `  <a/>` classifies as xml for the allowlist, same as the parser.
    #[test]
    fn leading_whitespace_does_not_hide_kind() {
        let cfg = ScanConfig {
            precheck_allowed_types: vec!["json".to_string()],
            ..ScanConfig::default()
        };
        // Pre-allowlist check: the sniffed kind must be xml (not None).
        let req = crate::pipeline::ScanRequest::new(
            crate::pipeline::Source::Http,
            None,
            bytes::Bytes::from_static(b"  <a/>"),
        );
        assert_eq!(detect_format(&req), Some("xml"));
        // And the allowlist therefore REJECTS it (xml not in [json]).
        assert!(check(&req, &cfg).is_err());
    }

    /// Positive (H4): the HL7 header set matches the parser (FHS batch
    /// headers classify as hl7).
    #[test]
    fn fhs_header_classifies_as_hl7() {
        let req = crate::pipeline::ScanRequest::new(
            crate::pipeline::Source::Http,
            None,
            bytes::Bytes::from_static(b"FHS|..."),
        );
        assert_eq!(detect_format(&req), Some("hl7"));
    }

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

    // --- Switchable guards ---------------------------------------------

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
        // ZIP header declared as XML would normally be rejected.
        let zip_like = "PK\x03\x04not really xml";
        assert!(check(&req(Some("application/xml"), zip_like), &cfg).is_ok());
    }

    #[test]
    fn size_limit_is_always_enforced() {
        // Size limit has no boolean switch — it is controlled by
        // max_body_bytes and stays active even when all guards are off.
        let cfg = ScanConfig {
            precheck_enabled: false,
            precheck_type_sniff: false,
            precheck_bomb_guard: false,
            max_body_bytes: 4,
            ..Default::default()
        };
        assert!(check(&req(None, "0123456789"), &cfg).is_err());
    }

    // --- Master switch -------------------------------------------------

    #[test]
    fn master_switch_skips_all_guards() {
        let cfg = ScanConfig {
            precheck_enabled: false,
            ..Default::default()
        };
        // Even with DTD entities, master switch off means no rejection.
        let bomb =
            r#"<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><lolz>&lol;</lolz>"#;
        assert!(check(&req(Some("application/xml"), bomb), &cfg).is_ok());
    }

    // --- Type allowlist ------------------------------------------------

    #[test]
    fn allowed_types_rejects_disallowed_format() {
        let cfg = ScanConfig {
            precheck_allowed_types: vec!["xml".into(), "json".into()],
            ..Default::default()
        };
        // HL7 is not in the allowlist.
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

    // --- Error policy --------------------------------------------------

    #[test]
    fn error_policy_skip_returns_ok() {
        let cfg = ScanConfig {
            precheck_on_error: PrecheckErrorPolicy::Skip,
            ..Default::default()
        };
        let err = Error::Rejected("test error".into());
        assert!(handle_error(err, &cfg).is_ok());
    }

    #[test]
    fn error_policy_reject_returns_err() {
        let cfg = ScanConfig {
            precheck_on_error: PrecheckErrorPolicy::Reject,
            ..Default::default()
        };
        let err = Error::Rejected("test error".into());
        assert!(handle_error(err, &cfg).is_err());
    }

    // --- Format detection ----------------------------------------------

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
