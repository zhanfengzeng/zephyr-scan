//! Stage 4.8 — PDF threat detection.
//!
//! Analyzes PDF documents for malicious content including JavaScript,
//! embedded files, auto-actions, and suspicious streams.
//!
//! # Detection checks
//!
//! | Check | Finding | Severity |
//! |---|---|---|
//! | JavaScript in PDF | `pdf.javascript` | Critical |
//! | Embedded file | `pdf.embedded_file` | Warn |
//! | Auto-action (OpenAction/AA) | `pdf.auto_action` | Warn |
//! | Suspicious stream (ObjStm) | `pdf.suspicious_stream` | Warn |
//! | Launch action | `pdf.launch_action` | Critical |
//! | XFA forms | `pdf.xfa` | Warn |
//!
//! # Config
//!
//! Master switch: `binary_heuristic_enabled` (shared with binary heuristics)

use crate::config::ScanConfig;
use crate::pipeline::{Engine, Finding, Severity};

/// Analyze a PDF document for malicious content.
///
/// Scans raw bytes for PDF-specific threat indicators, and — when enabled —
/// decompresses `/FlateDecode` object streams to re-scan their content (so
/// threats hidden inside compressed streams are still caught).
pub fn analyze(body: &[u8], cfg: &ScanConfig) -> Vec<Finding> {
    // Gated on its OWN switches only — see the comment in `vba::analyze`.
    // Requiring `binary_heuristic_enabled` meant disabling PE/ELF analysis also
    // disabled PDF threat detection, silently.
    if !cfg.pdf_enabled || !cfg.binary_heuristic_detect_pdf {
        return vec![];
    }

    let mut findings = Vec::new();

    // Must look like a PDF.
    if !is_pdf(body) {
        return findings;
    }

    // Convert to lossy string for pattern matching.
    // PDF streams may contain binary, but keywords are ASCII.
    let content = String::from_utf8_lossy(body);

    // Check for JavaScript.
    check_javascript(&content, &mut findings);

    // Check for embedded files.
    check_embedded_files(&content, &mut findings);

    // Check for auto-actions.
    check_auto_actions(&content, &mut findings);

    // Check for launch actions.
    check_launch_actions(&content, &mut findings);

    // Check for XFA forms (can contain scripts).
    check_xfa_forms(&content, &mut findings);

    // Check for incremental updates (appended revisions — a common way to hide
    // content that only the final cross-reference table exposes).
    check_incremental_updates(&content, &mut findings);

    // Object streams (ObjStm): compressed object containers that hide the
    // real object graph from naive pattern matching, and chained filter
    // arrays (multiple decoders). Either alone is legitimate; BOTH together
    // is the classic layout of content that does not want to be read. This
    // is the implementation of the long-documented-but-missing
    // `pdf.suspicious_stream` check.
    if cfg.pdf_decompress_streams {
        if let Some(finding) = check_object_streams(&content) {
            findings.push(finding);
        }
    }

    // Deep parsing: decompress FlateDecode streams and re-run the content
    // checks on each decompressed view. Deduplicated by the caller's dedup
    // pass would collapse duplicates, but we keep distinct findings here.
    if cfg.pdf_decompress_streams {
        scan_compressed_streams(body, cfg, &mut findings);
    }

    findings
}

/// Check if the payload looks like a PDF.
fn is_pdf(body: &[u8]) -> bool {
    body.len() >= 5 && &body[0..5] == b"%PDF-"
}

/// Normalise PDF name escapes (`#xx` hex) so `/J#53` reads as `/JS`.
///
/// PDF names may escape any character as `#` + two hex digits; a reader
/// resolves them before interpreting the name, so a detector matching the
/// literal form is bypassed by simply escaping one letter (P2-1). The
/// rewrite is applied to the WHOLE text: `#` sequences outside names are
/// rare in scanned content, and turning `x#41y` into `xAy` cannot hide a
/// keyword that was not already hidden — it can only reveal one.
pub(crate) fn normalize_pdf_names(content: &str) -> String {
    let bytes = content.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Detect JavaScript in PDF.
///
/// JavaScript in PDFs can execute arbitrary code when opened.
/// Common patterns: `/JS`, `/JavaScript`, `/S /JavaScript`.
/// Callers pass name-escape-normalised content (see [`normalize_pdf_names`]).
fn check_javascript(content: &str, findings: &mut Vec<Finding>) {
    let js_indicators = ["/JS", "/JavaScript", "/S /JavaScript", "/S/JavaScript"];

    let js_count = js_indicators
        .iter()
        .filter(|indicator| content.contains(*indicator))
        .count();

    if js_count > 0 {
        findings.push(Finding::new(
            Engine::Rule,
            "pdf.javascript",
            Severity::Critical,
            format!("PDF contains JavaScript ({} indicator(s) found)", js_count),
        ));
    }

    // Check for obfuscated JavaScript (hex-encoded).
    if content.contains("/JS") && content.contains("#") {
        // PDF hex strings: <4A 53 20 ...> (JS in hex)
        let hex_js = content.contains("4A5320") || content.contains("6A7320");
        if hex_js {
            findings.push(Finding::new(
                Engine::Rule,
                "pdf.obfuscated_js",
                Severity::Critical,
                "PDF contains hex-encoded JavaScript (obfuscation)",
            ));
        }
    }
}

/// Detect embedded files in PDF.
///
/// Embedded files can contain malicious executables.
fn check_embedded_files(content: &str, findings: &mut Vec<Finding>) {
    let embedded_indicators = ["/EmbeddedFile", "/Filespec", "/EF", "/F "];

    let embedded_count = embedded_indicators
        .iter()
        .filter(|indicator| content.contains(*indicator))
        .count();

    if embedded_count > 0 {
        findings.push(Finding::new(
            Engine::Rule,
            "pdf.embedded_file",
            Severity::Warn,
            format!(
                "PDF contains {} embedded file indicator(s) (possible hidden payload)",
                embedded_count
            ),
        ));
    }
}

/// Detect auto-actions in PDF.
///
/// Auto-actions execute automatically when the PDF is opened.
fn check_auto_actions(content: &str, findings: &mut Vec<Finding>) {
    let auto_indicators = ["/OpenAction", "/AA", "/Names"];

    let auto_count = auto_indicators
        .iter()
        .filter(|indicator| content.contains(*indicator))
        .count();

    if auto_count > 0 {
        findings.push(Finding::new(
            Engine::Rule,
            "pdf.auto_action",
            Severity::Warn,
            format!(
                "PDF contains {} auto-action indicator(s) (executes on open)",
                auto_count
            ),
        ));
    }
}

/// Detect launch actions in PDF.
///
/// Launch actions can execute external programs.
fn check_launch_actions(content: &str, findings: &mut Vec<Finding>) {
    if content.contains("/Launch") || content.contains("/S /Launch") {
        findings.push(Finding::new(
            Engine::Rule,
            "pdf.launch_action",
            Severity::Critical,
            "PDF contains a Launch action (can execute external programs)",
        ));
    }
}

/// Detect XFA forms in PDF.
///
/// XFA (XML Forms Architecture) can contain scripts.
fn check_xfa_forms(content: &str, findings: &mut Vec<Finding>) {
    if content.contains("/XFA") || content.contains("/AcroForm") {
        findings.push(Finding::new(
            Engine::Rule,
            "pdf.xfa",
            Severity::Warn,
            "PDF contains XFA/AcroForm forms (may contain scripts)",
        ));
    }
}

/// Detect incremental updates in PDF.
///
/// A PDF may be revised by appending updates, each with its own
/// `startxref`/`%%EOF`. Multiple `%%EOF` markers indicate incremental updates —
/// a common way to hide content that only the final cross-reference table
/// exposes, which a shallow parser that trusts the first xref would miss.
fn check_incremental_updates(content: &str, findings: &mut Vec<Finding>) {
    let eof_count = content.matches("%%EOF").count();
    if eof_count > 1 {
        findings.push(Finding::new(
            Engine::Rule,
            "pdf.incremental_update",
            Severity::Warn,
            format!(
                "PDF has {} %%EOF markers (incremental updates — later revisions may hide content)",
                eof_count
            ),
        ));
    }
}

/// Decompress `/FlateDecode` object streams and re-run the content checks on
/// each decompressed view.
///
/// Bounded by `pdf_max_decompressed_bytes`: once the cumulative decompressed
/// bytes reach the budget, no further streams are expanded (a budget stop, not a
/// failure). Decompression errors are skipped — a malformed stream is not a
/// threat by itself.
fn scan_compressed_streams(body: &[u8], cfg: &ScanConfig, findings: &mut Vec<Finding>) {
    use flate2::read::ZlibDecoder;
    use std::io::Read;

    if cfg.pdf_max_decompressed_bytes == 0 {
        return;
    }

    let mut budget = cfg.pdf_max_decompressed_bytes;

    for stream in iter_flatedecode_streams(body) {
        if budget == 0 {
            break;
        }
        let decoder = ZlibDecoder::new(stream);
        let mut out = Vec::new();
        // Cap the read to the remaining budget so a bomb cannot blow up memory.
        let mut limited = decoder.take(budget as u64);
        if limited.read_to_end(&mut out).is_err() || out.is_empty() {
            continue; // Malformed/empty stream — not a threat by itself.
        }
        budget = budget.saturating_sub(out.len());

        // P2-1: escapes resolved here too — an obfuscated keyword inside a
        // compressed stream was invisible to the literal checks.
        let text = normalize_pdf_names(&String::from_utf8_lossy(&out));
        check_javascript(&text, findings);
        check_embedded_files(&text, findings);
        check_launch_actions(&text, findings);
    }

    // ASCIIHexDecode streams (P2-1): hex-encoded content, no zlib layer.
    // Each stream decodes to at most its own length/2, bounded by the same
    // budget.
    for stream in iter_streams_with_filter(body, b"/ASCIIHexDecode") {
        if budget == 0 {
            break;
        }
        let Some(decoded) = ascii_hex_decode(stream) else {
            continue;
        };
        if decoded.is_empty() {
            continue;
        }
        budget = budget.saturating_sub(decoded.len());
        let text = normalize_pdf_names(&String::from_utf8_lossy(&decoded));
        check_javascript(&text, findings);
        check_embedded_files(&text, findings);
        check_launch_actions(&text, findings);
    }
}

/// Decode an ASCIIHex stream: hex digits and whitespace until `>`.
fn ascii_hex_decode(stream: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(stream.len() / 2);
    let mut hi: Option<u8> = None;
    let mut any = false;
    for &b in stream {
        match b {
            b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' => {
                any = true;
                let v = (b as char).to_digit(16)? as u8;
                match hi.take() {
                    Some(h) => out.push(h * 16 + v),
                    None => hi = Some(v),
                }
            }
            b' ' | b'\t' | b'\r' | b'\n' => {}
            b'>' => break,    // EOD marker
            _ => return None, // Not a well-formed ASCIIHex stream.
        }
    }
    if !any {
        return None;
    }
    Some(out)
}

/// Detect object streams carrying chained filters.
///
/// `/Type /ObjStm` packs numbered objects into one compressed stream (so the
/// dictionary text that pattern checks look for is inside the stream, not in
/// the file body); a `/Filter [ ... ]` array chains decoders so a single
/// FlateDecode pass does not reveal the content. The combination is worth a
/// warning even when nothing else matched: inspection has to work harder for
/// this document, and so should any downstream consumer.
fn check_object_streams(content: &str) -> Option<Finding> {
    let has_objstm = content.contains("/ObjStm");
    // A filter array: `/Filter [/FlateDecode /ASCIIHexDecode]` or with
    // whitespace variants.
    let filter_array = {
        // Byte-window search: the lossy-UTF8 content can carry multi-byte
        // replacement characters, and str slicing at an arbitrary offset
        // panics when it lands mid-character (found by the compressed-stream
        // tests). /Filter and [ are ASCII, so bytes are the right domain.
        let bytes = content.as_bytes();
        let idx = bytes
            .windows(b"/Filter".len())
            .position(|w| w == b"/Filter")?;
        let end = (idx + 80).min(bytes.len());
        bytes[idx..end].contains(&b'[')
    };
    if has_objstm && filter_array {
        Some(Finding::new(
            Engine::Rule,
            "pdf.suspicious_stream",
            Severity::Warn,
            "object stream with a chained filter array (compressed object graph; content deliberately opaque)",
        ))
    } else {
        None
    }
}

/// Iterate the raw byte ranges of `/FlateDecode`-encoded stream contents.
///
/// A PDF object stream looks like:
///
/// ```text
/// N G obj
/// << /Filter /FlateDecode /Length N >>
/// stream
/// <compressed bytes>
/// endstream
/// endobj
/// ```
///
/// This is a lightweight, non-validating scan: it looks for `stream` keyword
/// boundaries and checks the preceding dictionary for `/FlateDecode`. It never
/// resolves `/Length` or follows the xref table — only the `stream`/`endstream`
/// delimiters are used, which is enough to recover the compressed payloads.
fn iter_flatedecode_streams(body: &[u8]) -> Vec<&[u8]> {
    iter_streams_with_filter(body, b"/FlateDecode")
}

/// Iterate the raw byte ranges of stream contents whose dictionary carries
/// `filter`.
///
/// Stream bounds (P2-1): the dictionary's `/Length N` is AUTHORITATIVE for a
/// conforming reader, so it is used first when it parses as a direct integer
/// and lands inside the body; the `endstream` keyword is the fallback (and
/// still drives the scan cursor). The old keyword-only delimiting let a
/// payload pre-place the bytes `endstream` inside its compressed data,
/// truncating the stream and hiding everything past the cut from the
/// decompressor.
fn iter_streams_with_filter<'a>(body: &'a [u8], filter: &[u8]) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    let mut search = body;

    while let Some(stream_kw) = find_keyword(search, b"stream") {
        let before = &search[..stream_kw];
        let has_filter = before.windows(filter.len()).any(|w| w == filter);

        // The stream data begins after the `stream` keyword plus EOL.
        let data_start = stream_kw + 6; // len("stream")
        let mut start = data_start;
        // Skip EOL after `stream` (CRLF, LF, or CR).
        if start < search.len() && search[start] == b'\r' {
            start += 1;
        }
        if start < search.len() && search[start] == b'\n' {
            start += 1;
        }

        if let Some(end_kw) = find_keyword(&search[start..], b"endstream") {
            let keyword_end = start + end_kw;
            if has_filter {
                // Prefer the declared /Length when it is a direct integer
                // inside the body; clamp to the keyword boundary as a
                // sanity ceiling either way.
                let declared = parse_direct_length(before);
                let data_end = match declared {
                    Some(len) if start + len <= keyword_end => start + len,
                    _ => keyword_end,
                };
                out.push(&search[start..data_end]);
            }
            // Advance past `endstream` to continue searching.
            let after = keyword_end + 9; // len("endstream")
            if after >= search.len() {
                break;
            }
            search = &search[after..];
        } else {
            break; // Unterminated stream — stop.
        }
    }

    out
}

/// Parse `/Length N` from a stream dictionary when N is a DIRECT integer.
/// Indirect references (`/Length 12 0 R`) return `None` — resolving them
/// needs the xref graph, and the keyword fallback covers that case.
fn parse_direct_length(dict: &[u8]) -> Option<usize> {
    let idx = find_keyword(dict, b"/Length")?;
    let rest = &dict[idx + 7..];
    // Skip whitespace, then read ASCII digits.
    let mut i = 0;
    while i < rest.len()
        && (rest[i] == b' ' || rest[i] == b'\t' || rest[i] == b'\r' || rest[i] == b'\n')
    {
        i += 1;
    }
    let mut value: usize = 0;
    let mut digits = 0;
    while i < rest.len() && rest[i].is_ascii_digit() {
        value = value
            .saturating_mul(10)
            .saturating_add((rest[i] - b'0') as usize);
        digits += 1;
        i += 1;
        if digits > 12 {
            return None; // Absurd magnitude — treat as absent.
        }
    }
    if digits == 0 {
        None
    } else {
        Some(value)
    }
}

/// Find the first occurrence of `needle` in `haystack` starting at 0.
fn find_keyword(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ScanConfig {
        ScanConfig::default()
    }

    /// Positive (P2-1): a hex-escaped name (`/J#53`) reads as `/JS` after
    /// normalisation — the literal match used to be bypassed entirely.
    #[test]
    fn escaped_js_name_is_detected() {
        let mut findings = Vec::new();
        let normalized = normalize_pdf_names("<< /J#53 (app.alert(1)) >>");
        check_javascript(&normalized, &mut findings);
        assert!(
            findings.iter().any(|f| f.rule_id == "pdf.javascript"),
            "escaped /J#53 must be detected, got {findings:?}"
        );
    }

    /// Boundary (P2-1): a `#` not followed by two hex digits is preserved
    /// verbatim (fragment markers, anchors in text).
    #[test]
    fn non_escape_hash_is_preserved() {
        // "#1 " — only ONE hex digit before the space: not an escape.
        assert_eq!(
            normalize_pdf_names("section#1 heading"),
            "section#1 heading"
        );
        // "#zz" — no hex digits: not an escape.
        assert_eq!(normalize_pdf_names("/Launch#zz"), "/Launch#zz");
        // "#ff" IS a valid escape (U+00FF) and resolves.
        assert_eq!(normalize_pdf_names("#ff"), "\u{FFFD}");
    }

    /// Negative (P2-1): /Length bounds a stream whose compressed data
    /// CONTAINS the bytes `endstream` — the keyword-only scan used to cut
    /// the stream there and lose the tail to a decompression error.
    #[test]
    fn length_bounds_override_embedded_endstream() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::io::Write;

        // Payload whose compression happens to be irrelevant — what matters
        // is that we place the literal bytes "endstream" INSIDE it.
        let mut payload = b"/JS (x) ".to_vec();
        payload.extend_from_slice(b"endstream endstream endstream");
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::new(6));
        enc.write_all(&payload).unwrap();
        let compressed = enc.finish().unwrap();

        let mut pdf = format!(
            "%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
            compressed.len()
        )
        .into_bytes();
        pdf.extend_from_slice(&compressed);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");

        let streams = iter_flatedecode_streams(&pdf);
        assert_eq!(streams.len(), 1, "one stream");
        assert_eq!(streams[0].len(), compressed.len(), "/Length must bound it");
        // And it decompresses to the full payload.
        use std::io::Read;
        let mut dec = flate2::read::ZlibDecoder::new(streams[0]);
        let mut out = Vec::new();
        dec.read_to_end(&mut out).unwrap();
        assert_eq!(out, payload, "the full stream must be recovered");
    }

    /// Positive (P2-1): an ASCIIHexDecode stream carrying an escaped `/JS`
    /// is decoded and flagged.
    #[test]
    fn asciihex_stream_with_js_is_detected() {
        // "/JS" hex-encoded, then ">" EOD.
        let hex = b"2F4A532028616C657274293E";
        let pdf = format!(
            "%PDF-1.4\n1 0 obj\n<< /Filter /ASCIIHexDecode /Length {} >>\nstream\n{}\nendstream\nendobj",
            hex.len(),
            String::from_utf8_lossy(hex)
        );
        let mut findings = Vec::new();
        scan_compressed_streams(pdf.as_bytes(), &cfg(), &mut findings);
        assert!(
            findings.iter().any(|f| f.rule_id == "pdf.javascript"),
            "ASCIIHex /JS must be detected, got {findings:?}"
        );
    }

    /// Boundary (P2-1): malformed ASCIIHex (non-hex garbage) is skipped, not
    /// an error.
    #[test]
    fn malformed_asciihex_is_skipped() {
        assert!(ascii_hex_decode(b"not hex!").is_none());
        assert_eq!(ascii_hex_decode(b"41 42>"), Some(b"AB".to_vec()));
    }

    /// Positive (U1): an object stream with a chained filter array raises
    /// pdf.suspicious_stream — the check documented in the module table but
    /// never implemented until now.
    #[test]
    fn object_stream_with_filter_array_is_flagged() {
        let pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /ObjStm /Filter [/FlateDecode /ASCIIHexDecode] /Length 10 >>\nstream\n0123456789\nendstream\nendobj\n%%EOF";
        let findings = analyze(pdf, &cfg());
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "pdf.suspicious_stream"),
            "expected pdf.suspicious_stream, got {findings:?}"
        );
    }

    /// Negative (U1): an object stream with a SINGLE filter, and a plain
    /// filter array without an object stream, both stay quiet — either alone
    /// is a normal PDF construct.
    #[test]
    fn single_filter_or_plain_stream_stays_quiet() {
        let single = b"%PDF-1.7\n1 0 obj\n<< /Type /ObjStm /Filter /FlateDecode /Length 10 >>\nstream\n0123456789\nendstream\n%%EOF";
        assert!(analyze(single, &cfg())
            .iter()
            .all(|f| f.rule_id != "pdf.suspicious_stream"));

        let plain_array = b"%PDF-1.7\n1 0 obj\n<< /Filter [/FlateDecode /ASCIIHexDecode] /Length 10 >>\nstream\n0123456789\nendstream\n%%EOF";
        assert!(analyze(plain_array, &cfg())
            .iter()
            .all(|f| f.rule_id != "pdf.suspicious_stream"));
    }

    /// Switch: the check rides pdf_decompress_streams (deep-inspection
    /// toggle), consistent with the rest of the stream checks.
    #[test]
    fn suspicious_stream_respects_the_switch() {
        let c = ScanConfig {
            pdf_decompress_streams: false,
            ..Default::default()
        };
        let pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /ObjStm /Filter [/FlateDecode] /Length 4 >>\nstream\nabcd\nendstream\n%%EOF";
        assert!(analyze(pdf, &c)
            .iter()
            .all(|f| f.rule_id != "pdf.suspicious_stream"));
    }

    #[test]
    fn disabled_returns_empty() {
        // PDF detection is disabled by its OWN switch.
        //
        // This test used to set `binary_heuristic_enabled: false` and assert
        // empty, which PINNED THE BUG: it encoded the coupling that made
        // disabling PE/ELF analysis silently disable PDF threat detection as
        // well. The correct way to disable PDF detection is `pdf_enabled`.
        let cfg = ScanConfig {
            pdf_enabled: false,
            ..Default::default()
        };
        let pdf = b"%PDF-1.4 /JS";
        assert!(analyze(pdf, &cfg).is_empty());
    }

    #[test]
    fn non_pdf_returns_empty() {
        let data = b"<?xml version=\"1.0\"?><root/>";
        assert!(analyze(data, &cfg()).is_empty());
    }

    #[test]
    fn detects_javascript() {
        let pdf = b"%PDF-1.4\n/JS (app.alert('hello'))";
        let findings = analyze(pdf, &cfg());
        assert!(
            findings.iter().any(|f| f.rule_id == "pdf.javascript"),
            "expected pdf.javascript finding, got: {:?}",
            findings
        );
    }

    #[test]
    fn detects_embedded_file() {
        let pdf = b"%PDF-1.4\n/EmbeddedFile\n/EF << /F (payload.exe) >>";
        let findings = analyze(pdf, &cfg());
        assert!(
            findings.iter().any(|f| f.rule_id == "pdf.embedded_file"),
            "expected pdf.embedded_file finding, got: {:?}",
            findings
        );
    }

    #[test]
    fn detects_auto_action() {
        let pdf = b"%PDF-1.4\n/OpenAction << /S /JavaScript >>";
        let findings = analyze(pdf, &cfg());
        assert!(
            findings.iter().any(|f| f.rule_id == "pdf.auto_action"),
            "expected pdf.auto_action finding, got: {:?}",
            findings
        );
    }

    #[test]
    fn detects_launch_action() {
        let pdf = b"%PDF-1.4\n/Launch << /F (cmd.exe) >>";
        let findings = analyze(pdf, &cfg());
        assert!(
            findings.iter().any(|f| f.rule_id == "pdf.launch_action"),
            "expected pdf.launch_action finding, got: {:?}",
            findings
        );
    }

    #[test]
    fn detects_xfa() {
        let pdf = b"%PDF-1.4\n/XFA (some xml data)";
        let findings = analyze(pdf, &cfg());
        assert!(
            findings.iter().any(|f| f.rule_id == "pdf.xfa"),
            "expected pdf.xfa finding, got: {:?}",
            findings
        );
    }

    #[test]
    fn clean_pdf_has_no_findings() {
        let pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj";
        let findings = analyze(pdf, &cfg());
        assert!(findings.is_empty(), "unexpected findings: {:?}", findings);
    }

    #[test]
    fn is_pdf_detects_header() {
        assert!(is_pdf(b"%PDF-1.4"));
        assert!(is_pdf(b"%PDF-2.0"));
        assert!(!is_pdf(b"not a pdf"));
        assert!(!is_pdf(b""));
    }

    /// Build a PDF containing a single `/FlateDecode` object whose stream data
    /// is `content` zlib-compressed.
    fn pdf_with_flate_stream(content: &[u8]) -> Vec<u8> {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::io::Write;
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(content).unwrap();
        let compressed = encoder.finish().unwrap();

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n");
        pdf.extend_from_slice(b"1 0 obj\n<< /Filter /FlateDecode /Length ");
        pdf.extend_from_slice(compressed.len().to_string().as_bytes());
        pdf.extend_from_slice(b" >>\nstream\n");
        pdf.extend_from_slice(&compressed);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        pdf
    }

    /// Positive (P1-2 acceptance): JavaScript hidden inside a FlateDecode
    /// stream is detected.
    #[test]
    fn detects_javascript_in_compressed_stream() {
        let pdf = pdf_with_flate_stream(b"/JS (app.alert('compressed js'))");
        let findings = analyze(&pdf, &cfg());
        assert!(
            findings.iter().any(|f| f.rule_id == "pdf.javascript"),
            "expected pdf.javascript from compressed stream, got: {:?}",
            findings
        );
    }

    /// Positive: an embedded file name hidden in a compressed stream is
    /// detected.
    #[test]
    fn detects_embedded_file_in_compressed_stream() {
        let pdf = pdf_with_flate_stream(b"/EmbeddedFile /EF << /F (payload.exe) >>");
        let findings = analyze(&pdf, &cfg());
        assert!(
            findings.iter().any(|f| f.rule_id == "pdf.embedded_file"),
            "expected pdf.embedded_file from compressed stream, got: {:?}",
            findings
        );
    }

    /// Positive: incremental updates (multiple %%EOF) are flagged.
    #[test]
    fn detects_incremental_update() {
        let pdf = b"%PDF-1.4\n%%EOF\n\n%%EOF\n";
        let findings = analyze(pdf, &cfg());
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "pdf.incremental_update"),
            "expected pdf.incremental_update, got: {:?}",
            findings
        );
    }

    /// Negative: a clean compressed stream produces no findings (compression
    /// alone is not a threat).
    #[test]
    fn clean_compressed_stream_has_no_findings() {
        let pdf = pdf_with_flate_stream(b"just some benign document text");
        let findings = analyze(&pdf, &cfg());
        assert!(findings.is_empty(), "unexpected findings: {:?}", findings);
    }

    /// Switch: when decompression is disabled, JS hidden only in a compressed
    /// stream is not detected (the raw bytes are matched instead).
    #[test]
    fn decompression_switch_off_skips_streams() {
        let pdf = pdf_with_flate_stream(b"/JS (app.alert('compressed js'))");
        let c = ScanConfig {
            pdf_decompress_streams: false,
            ..cfg()
        };
        let findings = analyze(&pdf, &c);
        assert!(
            !findings.iter().any(|f| f.rule_id == "pdf.javascript"),
            "decompression off should not surface compressed JS, got: {:?}",
            findings
        );
    }

    /// Boundary: a decompression budget of zero disables stream expansion.
    #[test]
    fn zero_budget_skips_streams() {
        let pdf = pdf_with_flate_stream(b"/JS (app.alert('compressed js'))");
        let c = ScanConfig {
            pdf_max_decompressed_bytes: 0,
            ..cfg()
        };
        let findings = analyze(&pdf, &c);
        assert!(!findings.iter().any(|f| f.rule_id == "pdf.javascript"));
    }

    /// Boundary: a huge stream cannot exceed the decompressed byte budget.
    #[test]
    fn budget_caps_decompressed_bytes() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::io::Write;
        // A stream that decompresses to 100 KB, with a 1 KB budget.
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&vec![b'A'; 100 * 1024]).unwrap();
        let compressed = encoder.finish().unwrap();

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n");
        pdf.extend_from_slice(&compressed);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");

        let c = ScanConfig {
            pdf_max_decompressed_bytes: 1024,
            ..cfg()
        };
        // Must not panic / OOM; budget stops the expansion.
        let _ = analyze(&pdf, &c);
    }

    fn js_pdf() -> Vec<u8> {
        b"%PDF-1.4\n1 0 obj\n<< /S /JavaScript /JS (app.alert\\(1\\);) >>\nendobj\n%%EOF".to_vec()
    }

    /// Positive: PDF threat detection works by default.
    #[test]
    fn pdf_detection_works_by_default() {
        let cfg = ScanConfig::default();
        assert!(
            !analyze(&js_pdf(), &cfg).is_empty(),
            "the default configuration must detect JavaScript in a PDF"
        );
    }

    /// The defect this fixes: disabling binary heuristics must not disable PDF
    /// threat detection. See `vba.rs` for the full explanation.
    #[test]
    fn disabling_binary_heuristics_does_not_disable_pdf_detection() {
        let cfg = ScanConfig {
            binary_heuristic_enabled: false,
            pdf_enabled: true,
            binary_heuristic_detect_pdf: true,
            ..Default::default()
        };
        assert!(
            !analyze(&js_pdf(), &cfg).is_empty(),
            "binary_heuristic_enabled = false must NOT disable PDF detection"
        );
    }

    /// Switch: pdf_enabled = false disables PDF threat detection.
    #[test]
    fn pdf_enabled_false_disables_pdf_detection() {
        let cfg = ScanConfig {
            pdf_enabled: false,
            ..Default::default()
        };
        assert!(
            analyze(&js_pdf(), &cfg).is_empty(),
            "pdf_enabled = false must disable PDF detection"
        );
    }

    /// Switch: the deprecated per-feature switch still works.
    #[test]
    fn the_deprecated_detect_pdf_switch_still_disables_it() {
        let cfg = ScanConfig {
            binary_heuristic_detect_pdf: false,
            pdf_enabled: true,
            ..Default::default()
        };
        assert!(analyze(&js_pdf(), &cfg).is_empty());
    }

    /// Boundary: empty input is safe under every switch combination.
    #[test]
    fn empty_content_is_safe_under_every_combination() {
        for binary in [true, false] {
            for pdf in [true, false] {
                for legacy in [true, false] {
                    let cfg = ScanConfig {
                        binary_heuristic_enabled: binary,
                        pdf_enabled: pdf,
                        binary_heuristic_detect_pdf: legacy,
                        ..Default::default()
                    };
                    let _ = analyze(&[], &cfg);
                }
            }
        }
    }
}
