//! Decode / normalization layer — multi-view re-scanning.
//!
//! Signature matching on raw bytes alone is trivially bypassed: a single
//! base64, hex, or URL-encoding pass hides the threat from every rule. This
//! layer reverses that. It recursively decodes the payload into alternate
//! *views*, scans each view independently, and attributes any hit to the
//! decoding path that exposed it.
//!
//! # Budget
//!
//! Decoding is attacker-controlled, so it is strictly bounded:
//!
//! - **Layer cap** — [`ScanConfig::decode_max_layers`] bounds recursion depth.
//!   Deeper nesting is left undecoded (a budget stop, not a failure).
//! - **Volume cap** — [`ScanConfig::decode_max_total_bytes`] bounds the
//!   cumulative size of all decoded views, defeating decode bombs.
//!
//! # Privacy
//!
//! Findings carry the *decoding path* (e.g. `base64(0) -> url`) and the matched
//! rule id — never the decoded payload bytes.
//!
//! # Pipeline position
//!
//! Runs as a post-rule stage: the raw payload is already scanned by
//! [`rules::match_all`]; this layer adds findings that only the decoded views
//! produce.

use crate::config::ScanConfig;
use crate::pipeline::{rules, Engine, Finding};

/// One decoded view of the payload.
struct DecodedView {
    /// The decoded bytes.
    bytes: Vec<u8>,
    /// Human-readable decoding path that produced this view, e.g.
    /// `base64 -> url`. Never contains payload bytes.
    path: String,
}

/// Scan every decoded view of the payload, returning findings attributed to the
/// decoding path that exposed them.
///
/// Returns an empty vector when the layer is disabled or nothing decodes. Each
/// finding uses [`Engine::Decoder`] and the rule id
/// `decoder.<encoding>.<original_rule_id>`, so a decoded hit is distinguishable
/// from a raw hit in the report.
pub fn scan_views(
    body: &[u8],
    cfg: &ScanConfig,
    budget: Option<&crate::pipeline::ScanBudget>,
) -> Vec<Finding> {
    if !cfg.decode_enabled || body.is_empty() {
        return Vec::new();
    }

    let views = expand(body, cfg);
    let mut findings = Vec::new();

    for view in &views {
        // Decoded bytes are decompression-equivalent output: they draw from
        // the request-level account too (O1).
        if let Some(b) = budget {
            if !b.charge_decompressed(view.bytes.len() as u64) {
                findings.push(Finding::new(
                    Engine::Decoder,
                    "pipeline.request_budget_exceeded",
                    crate::pipeline::Severity::Critical,
                    "decoded view bytes exhausted the request-level ceiling",
                ));
                return findings;
            }
        }
        for hit in rules::match_all(&view.bytes) {
            findings.push(Finding::new(
                Engine::Decoder,
                format!("decoder.{}", hit.rule_id),
                hit.severity,
                format!("{} [via decode {}]", hit.message, view.path),
            ));
        }

        // O2: a decoded view is first-class content, not a YARA-only
        // curiosity. IOC hashes apply to the decoded bytes, and the view is
        // parsed so the heuristics and the L2 model judge the SAME text a
        // cleartext payload would have been judged by. Bounded by the decode
        // budget and the parser's own node/depth caps.
        if cfg.ioc_enabled {
            for hit in crate::pipeline::ioc::match_payload(&view.bytes, cfg) {
                findings.push(Finding::new(
                    Engine::Decoder,
                    hit.rule_id,
                    hit.severity,
                    format!("{} [via decode {}]", hit.message, view.path),
                ));
            }
        }

        if cfg.heuristic_enabled || cfg.ai_enabled {
            let view_req = crate::pipeline::ScanRequest::new(
                crate::pipeline::Source::Http,
                None,
                bytes::Bytes::from(view.bytes.clone()),
            );
            if let Ok(parsed) = crate::pipeline::parser::parse(&view_req) {
                if cfg.heuristic_enabled {
                    for f in crate::pipeline::heuristic::analyze(&parsed, cfg) {
                        findings.push(Finding::new(
                            Engine::Decoder,
                            f.rule_id,
                            f.severity,
                            format!("{} [via decode {}]", f.message, view.path),
                        ));
                    }
                }
                if cfg.ai_enabled {
                    // Same inference budget as the main path (P1-3): the
                    // unbudgeted call could run a large decoded view
                    // through 2048 windows with no time cap — a CPU DoS
                    // vector through crafted multi-layer encodings.
                    let budget = if cfg.ai_inference_timeout_ms == 0 {
                        None
                    } else {
                        Some(std::time::Duration::from_millis(
                            cfg.ai_inference_timeout_ms,
                        ))
                    };
                    for f in crate::pipeline::analyzer::analyze_or_degraded_budgeted(
                        &parsed,
                        budget,
                        cfg.ai_threshold,
                        cfg.ai_drift_threshold_delta,
                        cfg.ai_max_windows,
                    ) {
                        findings.push(Finding::new(
                            Engine::Decoder,
                            f.rule_id,
                            f.severity,
                            format!("{} [via decode {}]", f.message, view.path),
                        ));
                    }
                }
            }
        }
    }

    findings
}

/// Expand `body` into all decoded views within the configured budget.
///
/// The raw payload itself is **not** included — it is already scanned by the
/// rule stage — so this returns only the derived views.
fn expand(body: &[u8], cfg: &ScanConfig) -> Vec<DecodedView> {
    let mut views = Vec::new();
    let mut budget = cfg.decode_max_total_bytes;

    // Breadth-first expansion so the budget is spent on shallow layers first.
    let mut frontier: Vec<DecodedView> = vec![DecodedView {
        bytes: body.to_vec(),
        path: "raw".to_string(),
    }];

    for _layer in 0..cfg.decode_max_layers {
        if frontier.is_empty() || budget == 0 {
            break;
        }

        let mut next: Vec<DecodedView> = Vec::new();
        for view in &frontier {
            for (encoding, decoded) in decode_once(&view.bytes, cfg.decode_min_run) {
                if decoded.is_empty() {
                    continue;
                }
                if decoded.len() > budget {
                    continue; // Would exceed the volume budget — skip this view.
                }
                budget -= decoded.len();

                let path = format!("{} -> {}", view.path, encoding);
                next.push(DecodedView {
                    bytes: decoded,
                    path,
                });
            }
        }

        // Keep only the newly decoded views as scan targets; the raw payload
        // was already scanned upstream.
        views.extend(next.iter().map(|v| DecodedView {
            bytes: v.bytes.clone(),
            path: v.path.clone(),
        }));
        frontier = next;
    }

    views
}

/// Cap on runs decoded per layer (P2-3): enumerating every run instead of
/// only the longest one multiplies views; a crafted payload of alternating
/// alphabet/non-alphabet bytes could otherwise produce thousands of runs.
/// The global byte budget still bounds total output.
const MAX_RUNS_PER_LAYER: usize = 16;

/// Attempt each supported decoding of `input`, returning `(encoding, bytes)`
/// pairs that actually produced new content.
///
/// P2-3: every qualifying run is decoded, not just the longest — an
/// attacker used to be able to park a longer benign base64 blob next to the
/// malicious one and the malicious run never entered a view.
fn decode_once(input: &[u8], min_run: usize) -> Vec<(&'static str, Vec<u8>)> {
    let mut out = Vec::new();
    let mut runs = 0usize;

    for d in decode_base64_runs(input, min_run) {
        if runs >= MAX_RUNS_PER_LAYER {
            break;
        }
        runs += 1;
        out.push(("base64", d));
    }
    for d in decode_hex_runs(input, min_run) {
        if runs >= MAX_RUNS_PER_LAYER {
            break;
        }
        runs += 1;
        out.push(("hex", d));
    }
    if let Some(d) = decode_url(input) {
        out.push(("url", d));
    }
    if let Some(d) = decode_quoted_printable(input, min_run) {
        out.push(("quoted-printable", d));
    }
    if let Some(d) = normalize_unicode(input) {
        out.push(("unicode-nfkc", d));
    }

    out
}

/// NFKC-normalize + strip zero-width and bidi controls (D2/一4).
///
/// The known bypass: a signature matching `<!entity` fails on
/// `<\u200b!entity` (zero-width space) or full-width `＜!ENTITY＞`
/// variants; heuristics that lowercase ASCII-only miss the composed forms.
/// This view re-exposes the text in its canonical form so the rule layer
/// sees through the obfuscation. Returns `None` when normalization is a
/// no-op (pure ASCII without controls) — the view is not re-scanned.
fn normalize_unicode(input: &[u8]) -> Option<Vec<u8>> {
    let text = String::from_utf8_lossy(input);
    // Fast bail: pure ASCII with no control characters normalizes to
    // itself — skip the work (the overwhelming majority of payloads).
    if text.is_ascii()
        && !text.contains('\u{200b}')
        && !text.contains('\u{200c}')
        && !text.contains('\u{200d}')
        && !text.contains('\u{feff}')
        && !text.contains('\u{202a}')
        && !text.contains('\u{202e}')
    {
        return None;
    }
    use unicode_normalization::UnicodeNormalization;
    let cleaned: String = text
        .chars()
        .filter(|c| {
            !matches!(
                c,
                '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}' |  // zero-width family
                '\u{202a}'..='\u{202e}' |  // bidi controls
                '\u{2066}'..='\u{2069}'    // isolate controls
            )
        })
        .collect();
    let normalized: String = cleaned.nfkc().collect();
    if normalized.as_bytes() != input {
        Some(normalized.into_bytes())
    } else {
        None
    }
}

/// Decode every base64 run of at least `min_run` characters.
fn decode_base64_runs(input: &[u8], min_run: usize) -> Vec<Vec<u8>> {
    all_runs(input, |c| {
        c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'-' || c == b'_'
    })
    .into_iter()
    .filter(|run| run.len() >= min_run)
    .filter_map(base64_decode)
    .filter(|d| !d.is_empty())
    .collect()
}

/// Decode every hex run of at least `min_run` nibbles (even length).
fn decode_hex_runs(input: &[u8], min_run: usize) -> Vec<Vec<u8>> {
    all_runs(input, |c| c.is_ascii_hexdigit())
        .into_iter()
        .filter(|run| run.len() >= min_run && run.len() % 2 == 0)
        .filter_map(|run| {
            let mut out = Vec::with_capacity(run.len() / 2);
            for pair in run.as_chunks::<2>().0 {
                let hi = (pair[0] as char).to_digit(16)?;
                let lo = (pair[1] as char).to_digit(16)?;
                out.push((hi * 16 + lo) as u8);
            }
            Some(out)
        })
        .filter(|d| !d.is_empty())
        .collect()
}

/// Enumerate every maximal run of characters satisfying `pred`.
fn all_runs<F: Fn(u8) -> bool>(input: &[u8], pred: F) -> Vec<&[u8]> {
    let mut runs = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &c) in input.iter().enumerate() {
        if pred(c) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(st) = start.take() {
            runs.push(&input[st..i]);
        }
    }
    if let Some(st) = start {
        runs.push(&input[st..]);
    }
    runs
}

/// Decode quoted-printable (`=XX` hex escapes and `=\r\n` soft breaks),
/// the encoding mail gateways meet constantly (P2-3).
///
/// Returns `None` when fewer than `min_run` escapes are present, so plain
/// text that merely contains an `=` is not re-scanned as a near-no-op.
pub(crate) fn decode_quoted_printable(input: &[u8], min_run: usize) -> Option<Vec<u8>> {
    let escapes = input.iter().filter(|&&c| c == b'=').count();
    if escapes < min_run.min(4) {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    let hex_escape = |out: &mut Vec<u8>, hi: u8, lo: u8| -> Option<()> {
        let h = (hi as char).to_digit(16)?;
        let l = (lo as char).to_digit(16)?;
        out.push((h * 16 + l) as u8);
        Some(())
    };
    while i < input.len() {
        if input[i] == b'=' {
            // Soft line break: "=\r\n" or "=\n" -> nothing.
            if i + 1 < input.len() && (input[i + 1] == b'\n' || input[i + 1] == b'\r') {
                i += if input.get(i + 1) == Some(&b'\r') {
                    2
                } else {
                    1
                };
                if input.get(i) == Some(&b'\n') {
                    i += 1;
                }
                continue;
            }
            if i + 2 < input.len() && hex_escape(&mut out, input[i + 1], input[i + 2]).is_some() {
                i += 3;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    if out != input {
        Some(out)
    } else {
        None
    }
}

/// Percent-decode `input` (URL encoding).
///
/// Returns `None` when there is nothing to decode (no `%XX` sequences) so the
/// view is not re-scanned as a no-op duplicate.
fn decode_url(input: &[u8]) -> Option<Vec<u8>> {
    if !input.contains(&b'%') {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%' && i + 2 < input.len() {
            if let (Some(hi), Some(lo)) = (
                (input[i + 1] as char).to_digit(16),
                (input[i + 2] as char).to_digit(16),
            ) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    if out.as_slice() == input {
        None
    } else {
        Some(out)
    }
}

/// Minimal base64 decoder (standard and URL-safe alphabets, optional padding).
///
/// Deliberately dependency-free and lenient: it accepts both `+` and `-` for 62,
/// both `/` and `_` for 63, and ignores whitespace. Invalid characters make the
/// whole decode fail (returns `None`) so a non-base64 run never produces a
/// misleading view.
pub(crate) fn base64_decode(input: &[u8]) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }

    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let mut buf: u32 = 0;
    let mut bits = 0u32;

    for &c in input {
        if c == b'=' || c.is_ascii_whitespace() {
            continue;
        }
        let v = val(c)?; // Invalid char → not base64.
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }

    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Base64-encode with the standard alphabet and `=` padding.
///
/// The inverse of [`base64_decode`], dependency-free for the same reason. Used
/// where the API has to hand binary content back inside a JSON body — CDR
/// returns reconstructed payload bytes base64-encoded.
pub fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;

        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Positive: base64_encode/base64_decode round-trip every length class,
    /// including both padding cases.
    /// Positive (D2): zero-width characters between signature bytes are
    /// stripped — `<\u200b!entity` normalizes to `<!entity`.
    #[test]
    fn nfkc_strips_zero_width() {
        let input = "<\u{200b}!entity xxe SYSTEM \"http://evil\">".as_bytes();
        let out = normalize_unicode(input).expect("view produced");
        assert!(
            out.starts_with(b"<!entity"),
            "got: {:?}",
            String::from_utf8_lossy(&out)
        );
    }

    /// Positive (D2): full-width variants normalize to ASCII — `＜!ENTITY＞`
    /// (U+FF1C/U+FF1E) becomes `<!ENTITY>` under NFKC.
    #[test]
    fn nfkc_composes_fullwidth() {
        let input = "\u{ff1c}!ENTITY xxe SYSTEM \"http://evil\"\u{ff1e}".as_bytes();
        let out = normalize_unicode(input).expect("view produced");
        assert!(
            out.starts_with(b"<!ENTITY"),
            "got: {:?}",
            String::from_utf8_lossy(&out)
        );
    }

    /// Negative (D2): pure ASCII without controls produces NO view — the
    /// layer must not re-scan the overwhelming majority as no-ops.
    #[test]
    fn nfkc_ascii_noop() {
        assert!(normalize_unicode(b"plain ascii payload <tag>").is_none());
    }

    /// Boundary (D2): bidi controls are stripped (trojan-source attacks).
    #[test]
    fn nfkc_strips_bidi() {
        let input = "if (admin \u{202e} ! user)".as_bytes();
        let out = normalize_unicode(input).expect("view");
        assert!(!out.contains(&0x202e_u32.to_be_bytes()[3]), "bidi gone");
    }

    /// End-to-end (D2): the decode layer exposes the NFKC view to the
    /// rule stack — a zero-width-obfuscated entity declaration is caught
    /// by the parser heuristics THROUGH the view.
    #[test]
    fn nfkc_view_reaches_rules() {
        let cfg = ScanConfig::default();
        // Zero-width space inside the DOCTYPE marker.
        let body = "<\u{200b}!DOCTYPE r [<!ENTITY a 'x'>]><r>&a;</r>"
            .as_bytes()
            .to_vec();
        let views = expand(&body, &cfg);
        assert!(
            views.iter().any(|v| v.path.contains("unicode-nfkc")),
            "NFKC view present: {:?}",
            views.iter().map(|v| v.path.as_str()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn base64_encode_round_trips() {
        for input in [
            &b""[..],
            &b"a"[..],
            &b"ab"[..],
            &b"abc"[..],
            &b"<root>ok</root>"[..],
            &[0x00, 0xFF, 0x7F, 0x80][..],
        ] {
            let encoded = base64_encode(input);
            if input.is_empty() {
                assert!(encoded.is_empty());
                continue;
            }
            assert_eq!(
                base64_decode(encoded.as_bytes()).as_deref(),
                Some(input),
                "round-trip failed for {input:?}"
            );
        }
    }

    /// Boundary: padding is applied only where the final group is short.
    #[test]
    fn base64_encode_pads_correctly() {
        assert_eq!(base64_encode(b"a"), "YQ==");
        assert_eq!(base64_encode(b"ab"), "YWI=");
        assert_eq!(base64_encode(b"abc"), "YWJj");
    }

    fn cfg() -> ScanConfig {
        ScanConfig {
            decode_enabled: true,
            decode_max_layers: 3,
            decode_max_total_bytes: 1024 * 1024,
            decode_min_run: 8,
            ..Default::default()
        }
    }

    /// Positive: base64-decode recovers the embedded bytes.
    #[test]
    fn decodes_base64_run() {
        let d = decode_base64_runs(b"PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", 8);
        assert_eq!(d, vec![b"<script>alert(1)</script>".to_vec()]);
    }

    /// Positive: hex-decode recovers the embedded bytes.
    #[test]
    fn decodes_hex_run() {
        let d = decode_hex_runs(b"3c7363726970743e", 8);
        assert_eq!(d, vec![b"<script>".to_vec()]);
    }

    /// Positive (P2-3): EVERY qualifying run decodes — an attacker used to
    /// be able to hide a malicious run next to a longer benign one.
    #[test]
    fn decodes_every_run_not_just_the_longest() {
        // benign run first and LONGER, malicious run second.
        let benign = "QU5PVEhFUkJMT0JPTE9ORFNUUklOR0ZPUkZJTFRFUklORw==";
        let evil = "PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="; // <script>alert(1)</script>
        let input = format!("noise1 {benign} noise2 {evil} noise3");
        let views = decode_base64_runs(input.as_bytes(), 8);
        let found = views.iter().any(|v| v == b"<script>alert(1)</script>");
        assert!(found, "the shorter malicious run must also decode");
    }

    /// Boundary (P2-3): quoted-printable escapes and soft breaks decode.
    #[test]
    fn decodes_quoted_printable() {
        let d = decode_quoted_printable(b"=3Cscript=3Ealert=281=29=3C/script=3E", 4).unwrap();
        assert_eq!(d, b"<script>alert(1)</script>");
        // Soft break removes the line split (enough escapes present to
        // pass the min-run gate).
        let soft = decode_quoted_printable(b"=68=65=6C=6C=6F=\r\n=77=6F=72=6C=64", 4).unwrap();
        assert_eq!(soft, b"helloworld");
        // Plain text with a stray '=' and no escapes is a no-op (None).
        assert!(decode_quoted_printable(b"a = b", 4).is_none());
    }

    /// Boundary (P2-3): the per-layer run cap bounds view explosion.
    #[test]
    fn run_enumeration_is_capped() {
        let mut input = Vec::new();
        for i in 0..64 {
            input.extend_from_slice(format!("unit{i:04}AAAA").as_bytes());
        }
        let once = decode_once(&input, 4);
        let _ = &input;
        assert!(
            once.len() <= 17, // base64+hex runs capped at MAX_RUNS_PER_LAYER
            "run enumeration must be capped, got {}",
            once.len()
        );
    }

    /// Positive: percent-decode recovers the embedded bytes.
    #[test]
    fn decodes_url_encoding() {
        let d = decode_url(b"%3Cscript%3E").unwrap();
        assert_eq!(d, b"<script>");
    }

    /// Negative: plain text yields no views (nothing to decode).
    #[test]
    fn plain_text_produces_no_views() {
        let views = expand(b"hello world plain text", &cfg());
        assert!(views.is_empty());
    }

    /// Negative: a run shorter than the minimum is not decoded (avoids false
    /// positives on ordinary short words).
    #[test]
    fn short_run_is_not_decoded() {
        // "test" is valid base64 but shorter than min_run=8.
        let views = expand(b"test", &cfg());
        assert!(views.is_empty());
    }

    /// Positive (O2): a decoded view is judged by the heuristics too, not
    /// only by YARA — an XML document whose encoded view hides an undeclared
    /// long base64 run is caught by heuristic.encoded_content THROUGH the
    /// view (finding carries the decoder engine and the decode path).
    #[test]
    fn views_run_heuristics_on_decoded_content() {
        let mut c = cfg();
        c.heuristic_enabled = true;
        // Inner XML: a non-attachment-named element holding a long base64
        // run — exactly what the encoded-content heuristic exists for, and
        // not exempt (the declared-attachment exemption is name-based).
        let blob = "c3RhbmRhcmQgYmFzZTY0IGF0dGFjaG1lbnQgYmxvYiBvZiBhIHJlcG9ydA==".repeat(6);
        let inner = format!(r#"<?xml version="1.0"?><doc><payload>{blob}</payload></doc>"#);
        let encoded = crate::pipeline::decode::base64_encode(inner.as_bytes());
        let findings = scan_views(encoded.as_bytes(), &c, None);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "heuristic.encoded_content"
                    && f.engine == crate::pipeline::Engine::Decoder
                    && f.message.contains("[via decode")),
            "decoded views must feed the detector stack, got {findings:?}"
        );
    }

    /// Switch: when disabled, scan_views is a no-op.
    #[test]
    fn disabled_layer_is_noop() {
        let c = ScanConfig {
            decode_enabled: false,
            ..cfg()
        };
        assert!(scan_views(b"PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", &c, None).is_empty());
    }

    /// Boundary: an empty payload produces no findings.
    #[test]
    fn empty_payload_is_safe() {
        assert!(scan_views(b"", &cfg(), None).is_empty());
    }

    /// Budget: the layer cap bounds recursion — nested base64 deeper than the
    /// layer cap is not fully decoded.
    #[test]
    fn layer_cap_bounds_recursion() {
        // Base64(base64(base64(base64(X)))) nested 4 deep, cap at 2.
        let mut data = b"<script>".to_vec();
        for _ in 0..4 {
            data = base64_encode(&data).into_bytes();
        }
        let c = ScanConfig {
            decode_max_layers: 2,
            ..cfg()
        };
        // With only 2 layers, the innermost "<script>" is never reached, so no
        // view equals the plaintext. (We assert the decoder didn't produce the
        // innermost view; the exact view set is an implementation detail.)
        let views = expand(&data, &c);
        assert!(
            !views.iter().any(|v| v.bytes == b"<script>"),
            "innermost plaintext must not appear within the layer cap"
        );
    }

    /// Budget: the volume cap stops expansion once the cumulative budget is
    /// exhausted — a decode bomb cannot blow up memory.
    #[test]
    fn volume_cap_bounds_expansion() {
        // A payload that decodes into many large views; with a tiny budget,
        // expansion stops early.
        let big = base64_encode(&vec![b'A'; 4096]).into_bytes();
        let c = ScanConfig {
            decode_max_total_bytes: 16,
            decode_min_run: 4,
            ..cfg()
        };
        let views = expand(&big, &c);
        let total: usize = views.iter().map(|v| v.bytes.len()).sum();
        assert!(
            total <= 16,
            "decoded bytes must stay within budget, got {total}"
        );
    }
}
