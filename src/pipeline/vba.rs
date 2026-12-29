//! Stage 4.7 — VBA macro detection (Office documents).
//!
//! Detects suspicious VBA macros in legacy Office documents (.doc/.xls/.ppt)
//! and OOXML documents (.docx/.xlsx/.xlsm). VBA macros are a common malware
//! delivery mechanism.
//!
//! # Detection strategy
//!
//! | Format | Method |
//! |---|---|
//! | OOXML (.docx/.xlsm) | Extract `word/vbaProject.bin` from ZIP |
//! | Legacy OLE (.doc/.xls) | Scan for VBA stream signatures |
//!
//! Suspicious indicators:
//! - `AutoOpen` / `Document_Open` — auto-execution
//! - `Shell` / `CreateObject` — shell execution
//! - `WScript.Shell` — script host access
//! - `PowerShell` / `cmd.exe` — command execution
//! - `URLDownloadToFile` / `XMLHTTP` — network download
//! - `Kill` / `RmDir` — file deletion
//!
//! # Config
//!
//! Master switch: `binary_heuristic_detect_vba`

use crate::config::ScanConfig;
use crate::pipeline::{Engine, Finding, Severity};

/// Suspicious VBA auto-execution triggers.
const AUTO_EXEC_TRIGGERS: &[&str] = &[
    "autoopen",
    "document_open",
    "workbook_open",
    "document_close",
    "auto_close",
    "auto_open",
];

/// Suspicious VBA execution APIs.
const SUSPICIOUS_EXEC: &[&str] = &[
    "shell",
    "createobject",
    "wscript.shell",
    "powershell",
    "cmd.exe",
    "wscript",
    "shell.application",
    "environ",
    "execute",
];

/// Suspicious VBA network APIs.
const SUSPICIOUS_NET: &[&str] = &[
    "urldownloadtofile",
    "xmlhttp",
    "winhttp",
    "internetopen",
    "inetctls.inet",
    "adodb.stream",
];

/// Suspicious VBA file APIs.
const SUSPICIOUS_FILE: &[&str] = &["kill", "rmdir", "filecopy", "open ", "write", "get "];

/// Analyze a document for suspicious VBA macros.
///
/// Works on both OOXML (ZIP-based) and legacy OLE documents.
/// Returns findings for suspicious macro indicators.
pub fn analyze(body: &[u8], cfg: &ScanConfig) -> Vec<Finding> {
    // Gated on its OWN switches only. This used to also require
    // `cfg.binary_heuristic_enabled`, so turning off PE/ELF structural analysis
    // silently disabled Office macro detection as well — two unrelated
    // capabilities sharing a master switch that named only one of them.
    // `vba_enabled` is now the master switch; `binary_heuristic_detect_vba` is
    // honoured as a deprecated alias so existing configurations keep working.
    if !cfg.vba_enabled || !cfg.binary_heuristic_detect_vba {
        return vec![];
    }

    let mut findings = Vec::new();

    // Check if this looks like an OOXML document (ZIP with specific structure).
    if let Some(vba_content) = extract_vba_from_ooxml(body) {
        analyze_vba_content(&vba_content, &mut findings);
        if cfg.vba_decompress {
            analyze_compressed_vba(&vba_content, &mut findings);
        }
        return findings;
    }

    // Check if this looks like a legacy OLE document with VBA.
    if let Some(vba_content) = extract_vba_from_ole(body) {
        analyze_vba_content(&vba_content, &mut findings);
        if cfg.vba_decompress {
            analyze_compressed_vba(&vba_content, &mut findings);
        }
        return findings;
    }

    findings
}

/// Scan MS-OVBA compressed containers embedded in a `vbaProject.bin`.
///
/// The VBA compressor is a proprietary RLE scheme (not zlib): macro code in a
/// `vbaProject.bin` is stored as `CompressedContainer`s, so plain string
/// matching over the raw bytes misses it. This scans for the container
/// signature, decompresses each, and re-runs the VBA content checks on the
/// recovered plaintext.
fn analyze_compressed_vba(data: &[u8], findings: &mut Vec<Finding>) {
    // Output budget: total decompressed bytes across every container.
    const MAX_DECOMPRESSED: usize = 16 * 1024 * 1024;
    // Wall-clock budget (P1-3): the scanner tries a decompression at every
    // 0x01 byte and steps in 4096-byte increments, so a crafted file can
    // make it re-decompress overlapping regions many times over. The time
    // cap turns that from a CPU DoS into a visible finding.
    const MAX_WALL_CLOCK: std::time::Duration = std::time::Duration::from_millis(2000);

    let started = std::time::Instant::now();
    let mut budget = MAX_DECOMPRESSED;
    let mut timed_out = false;
    let mut i = 0;

    while i < data.len() && budget > 0 {
        if started.elapsed() >= MAX_WALL_CLOCK {
            timed_out = true;
            break;
        }
        // A CompressedContainer begins with the signature byte 0x01.
        if data[i] != 0x01 {
            i += 1;
            continue;
        }
        match ms_ovba_decompress(&data[i..], budget) {
            Some(decompressed) if !decompressed.is_empty() => {
                budget = budget.saturating_sub(decompressed.len());
                analyze_vba_content(&decompressed, findings);
                // Advance past this container: the decompressed output length
                // in the container is not directly known, so step past the
                // consumed input length.
                i += consumed_len(data, i);
            }
            _ => i += 1,
        }
    }

    if timed_out {
        findings.push(Finding::new(
            Engine::Parser,
            "vba.decompress_timeout",
            Severity::Warn,
            "VBA compressed-container scan exceeded its time budget; remaining offsets were not decompressed",
        ));
    }
}

/// Estimate how many input bytes the MS-OVBA decompressor consumed, so the
/// container scanner can skip past it. Returns at least 1 to guarantee progress.
fn consumed_len(data: &[u8], start: usize) -> usize {
    // Re-run the decompressor in counting mode by walking the chunk headers.
    // For simplicity and guaranteed progress, step by the largest single chunk
    // (4096 bytes) or the remaining length, whichever is smaller.
    let remaining = data.len() - start;
    remaining.clamp(1, 4096)
}

/// Decompress a single MS-OVBA `CompressedContainer` (RLE + copy tokens).
///
/// Format (MS-OVBA 2.4.1.3):
/// - 1 byte signature `0x01`.
/// - Repeated chunks, each:
///   - 2-byte header: bits 0..12 = (chunk size - 3), bits 12..15 = signature
///     (must be 0b011), bit 15 = compressed flag.
///   - Payload: raw if the compressed flag is clear, else a sequence of
///     flag-byte/token units.
///
/// Bounded by `max_out` to defeat decompression bombs. Returns `None` on a
/// malformed container (caller skips it).
fn ms_ovba_decompress(input: &[u8], max_out: usize) -> Option<Vec<u8>> {
    if input.is_empty() || input[0] != 0x01 {
        return None;
    }

    let mut out: Vec<u8> = Vec::new();
    let mut pos = 1;

    loop {
        if pos + 2 > input.len() {
            break;
        }
        let header = u16::from_le_bytes([input[pos], input[pos + 1]]);
        pos += 2;

        let chunk_len = (header & 0x0FFF) as usize + 3;
        let compressed = (header & 0x8000) != 0;

        if pos + chunk_len - 2 > input.len() {
            break; // Truncated chunk.
        }
        let chunk_end = pos + chunk_len - 2;

        if !compressed {
            // Raw chunk: copy payload directly.
            let take = (chunk_end - pos).min(max_out.saturating_sub(out.len()));
            out.extend_from_slice(&input[pos..pos + take]);
        } else {
            // Compressed chunk: RLE token stream.
            decompress_vba_chunk(&input[pos..chunk_end], &mut out, max_out);
        }

        pos = chunk_end;
        if out.len() >= max_out {
            break;
        }
    }

    Some(out)
}

/// Decompress one MS-OVBA compressed chunk into `out`.
fn decompress_vba_chunk(chunk: &[u8], out: &mut Vec<u8>, max_out: usize) {
    let mut i = 0;
    while i < chunk.len() && out.len() < max_out {
        let flags = chunk[i];
        i += 1;
        for bit in 0..8 {
            if out.len() >= max_out {
                return;
            }
            if i >= chunk.len() {
                return;
            }
            if (flags & (1 << bit)) == 0 {
                // Literal byte.
                out.push(chunk[i]);
                i += 1;
            } else {
                // Copy token: 2 bytes encoding offset and length.
                if i + 1 >= chunk.len() {
                    return;
                }
                let token = u16::from_le_bytes([chunk[i], chunk[i + 1]]);
                i += 2;
                let (offset, len) = copy_token_params(token, out.len());
                // Copy `len` bytes from `offset` bytes back in the output.
                for _ in 0..len {
                    if out.len() >= max_out {
                        return;
                    }
                    let idx = out.len().saturating_sub(offset);
                    if idx >= out.len() {
                        return;
                    }
                    let b = out[idx];
                    out.push(b);
                }
            }
        }
    }
}

/// Decode a copy token into (offset, length).
///
/// MS-OVBA uses a sliding window whose size depends on how much has been
/// decoded so far: the higher the current position, the more bits the offset
/// takes. We derive the window size from the current output length.
fn copy_token_params(token: u16, out_len: usize) -> (usize, usize) {
    // Window size grows with output: 2, 4, 8, ... up to 4096.
    // Position-based window (MS-OVBA 2.4.1.3.19).
    let mut window: usize = 2;
    let mut pos = out_len;
    while window < 4096 && pos > window {
        window <<= 1;
        pos >>= 1;
    }
    let offset_bits = window.trailing_zeros().max(4) as u16;
    let len_bits = 16 - offset_bits;
    let offset = ((token >> len_bits) as usize) + 1;
    let len = ((token & ((1 << len_bits) - 1)) as usize) + 3;
    (offset, len)
}

/// Extract VBA macro content from an OOXML document (ZIP-based).
///
/// OOXML documents are ZIP archives containing `word/vbaProject.bin` or
/// similar VBA storage files.
fn extract_vba_from_ooxml(body: &[u8]) -> Option<Vec<u8>> {
    // Must be a ZIP.
    if body.len() < 4 || &body[0..4] != b"PK\x03\x04" {
        return None;
    }

    let reader = std::io::Cursor::new(body);
    let mut archive = zip::ZipArchive::new(reader).ok()?;

    // Look for VBA project files in common OOXML paths.
    const VBA_PATHS: &[&str] = &[
        "word/vbaProject.bin",
        "xl/vbaProject.bin",
        "ppt/vbaProject.bin",
        "word/vbaData.xml",
        "xl/vbaData.xml",
    ];

    for path in VBA_PATHS {
        if let Ok(mut file) = archive.by_name(path) {
            let mut content = Vec::new();
            if std::io::Read::read_to_end(&mut file, &mut content).is_ok() && !content.is_empty() {
                return Some(content);
            }
        }
    }

    // Check for VBA content in XML parts (for macro-enabled documents).
    for i in 0..archive.len() {
        let Ok(mut file) = archive.by_index(i) else {
            continue;
        };
        // zip 9: name() returns Result (entry names may be invalid UTF-8).
        let name = file
            .name()
            .map(|n| n.to_string())
            .unwrap_or_else(|_| format!("<entry-{i}>"));
        if name.ends_with(".xml") || name.ends_with(".rels") {
            let mut content = Vec::new();
            if std::io::Read::read_to_end(&mut file, &mut content).is_ok()
                && contains_vba_reference(&content)
            {
                return Some(content);
            }
        }
    }

    None
}

/// Extract VBA macro content from a legacy OLE compound document.
///
/// OLE documents store VBA in specific streams. We scan for the VBA
/// signature patterns directly.
fn extract_vba_from_ole(body: &[u8]) -> Option<Vec<u8>> {
    // Must be OLE (magic: D0 CF 11 E0 A1 B1 1A E1).
    if body.len() < 8
        || body[0] != 0xD0
        || body[1] != 0xCF
        || body[2] != 0x11
        || body[3] != 0xE0
        || body[4] != 0xA1
        || body[5] != 0xB1
        || body[6] != 0x1A
        || body[7] != 0xE1
    {
        return None;
    }

    // Scan for VBA signatures in the raw bytes.
    // OLE VBA streams contain "VBA" markers and module names.
    let has_vba_marker = contains_bytes(body, b"VBA") || contains_bytes(body, b"_VBA_PROJECT");

    if has_vba_marker {
        return Some(body.to_vec());
    }

    None
}

/// Check if XML content contains VBA references.
fn contains_vba_reference(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data).to_lowercase();
    text.contains("vbaproject") || text.contains("vbadat")
}

/// Analyze VBA content for suspicious indicators.
fn analyze_vba_content(data: &[u8], findings: &mut Vec<Finding>) {
    let text = String::from_utf8_lossy(data).to_lowercase();

    // Check for auto-execution triggers.
    let auto_exec_count = AUTO_EXEC_TRIGGERS
        .iter()
        .filter(|trigger| text.contains(*trigger))
        .count();

    if auto_exec_count > 0 {
        findings.push(Finding::new(
            Engine::Rule,
            "vba.auto_exec",
            Severity::Critical,
            format!(
                "VBA macro contains auto-execution trigger ({} found)",
                auto_exec_count
            ),
        ));
    }

    // Check for suspicious execution APIs.
    let exec_count = SUSPICIOUS_EXEC
        .iter()
        .filter(|api| text.contains(*api))
        .count();

    if exec_count >= 2 {
        findings.push(Finding::new(
            Engine::Rule,
            "vba.suspicious_exec",
            Severity::Critical,
            format!(
                "VBA macro contains {} suspicious execution APIs (Shell/CreateObject/etc.)",
                exec_count
            ),
        ));
    }

    // Check for network APIs.
    let net_count = SUSPICIOUS_NET
        .iter()
        .filter(|api| text.contains(*api))
        .count();

    if net_count >= 1 {
        findings.push(Finding::new(
            Engine::Rule,
            "vba.network_api",
            Severity::Warn,
            format!(
                "VBA macro contains {} network APIs (possible download)",
                net_count
            ),
        ));
    }

    // Check for file-system APIs.
    //
    // These were declared but never consulted, so a macro that drops a file to
    // disk and deletes the evidence — `Kill`, `RmDir`, `FileCopy`, `Open … For
    // Binary`, `Put`/`Write` — was reported only if it also happened to use an
    // execution or network API. Dropping a payload to disk is the commonest
    // reason a macro touches the file system at all, so it gets its own signal.
    //
    // Threshold is 2 rather than 1: `Open` and `Get` alone are ordinary VBA, and
    // a single hit would flag benign documents. Two or more file APIs in a macro
    // is a deliberate choice, so this stays a Warn rather than a Critical.
    let file_count = SUSPICIOUS_FILE
        .iter()
        .filter(|api| text.contains(*api))
        .count();

    if file_count >= 2 {
        findings.push(Finding::new(
            Engine::Rule,
            "vba.file_api",
            Severity::Warn,
            format!(
                "VBA macro contains {} file-system APIs (possible dropper behaviour)",
                file_count
            ),
        ));
    }

    // Check for obfuscation indicators.
    if has_obfuscation(&text) {
        findings.push(Finding::new(
            Engine::Rule,
            "vba.obfuscation",
            Severity::Warn,
            "VBA macro shows obfuscation patterns (string concatenation/chr codes)",
        ));
    }
}

/// Detect VBA obfuscation patterns.
fn has_obfuscation(text: &str) -> bool {
    // Excessive string concatenation with Chr() codes.
    let chr_count = text.matches("chr(").count() + text.matches("chrw(").count();
    if chr_count > 10 {
        return true;
    }

    // Many consecutive string concatenations.
    let concat_count = text.matches("\" & ").count() + text.matches("& \"").count();
    if concat_count > 20 {
        return true;
    }

    // Variable name randomization (e.g., "a1b2c3d4e5").
    let random_names = text
        .split_whitespace()
        .filter(|word| {
            word.len() >= 8
                && word.chars().all(|c| c.is_ascii_alphanumeric())
                && word.chars().filter(|c| c.is_ascii_digit()).count() >= 3
        })
        .count();

    random_names > 10
}

/// Check if a byte slice contains a pattern.
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ScanConfig {
        ScanConfig::default()
    }

    #[test]
    fn disabled_returns_empty() {
        let cfg = ScanConfig {
            binary_heuristic_enabled: false,
            ..Default::default()
        };
        let data = b"PK\x03\x04";
        assert!(analyze(data, &cfg).is_empty());
    }

    #[test]
    fn non_document_returns_empty() {
        let data = b"<?xml version=\"1.0\"?><root/>";
        assert!(analyze(data, &cfg()).is_empty());
    }

    #[test]
    fn detects_ooxml_with_vba() {
        // Create a minimal OOXML-like ZIP with a VBA reference.
        let mut buf = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let options = zip::write::SimpleFileOptions::default();
            writer.start_file("word/vbaProject.bin", options).unwrap();
            std::io::Write::write_all(&mut writer, b"AutoOpen Shell CreateObject").unwrap();
            writer.finish().unwrap();
        }

        let findings = analyze(&buf, &cfg());
        assert!(
            findings.iter().any(|f| f.rule_id == "vba.auto_exec"),
            "expected vba.auto_exec finding, got: {:?}",
            findings
        );
    }

    #[test]
    fn detects_vba_obfuscation() {
        let mut buf = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let options = zip::write::SimpleFileOptions::default();
            writer.start_file("word/vbaProject.bin", options).unwrap();
            let mut content = String::new();
            for i in 0..15 {
                content.push_str(&format!("Chr({})", i + 65));
            }
            std::io::Write::write_all(&mut writer, content.as_bytes()).unwrap();
            writer.finish().unwrap();
        }

        let findings = analyze(&buf, &cfg());
        assert!(
            findings.iter().any(|f| f.rule_id == "vba.obfuscation"),
            "expected vba.obfuscation finding, got: {:?}",
            findings
        );
    }

    #[test]
    fn clean_ooxml_has_no_findings() {
        let mut buf = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let options = zip::write::SimpleFileOptions::default();
            writer.start_file("word/document.xml", options).unwrap();
            std::io::Write::write_all(&mut writer, b"<w:document>clean</w:document>").unwrap();
            writer.finish().unwrap();
        }

        let findings = analyze(&buf, &cfg());
        assert!(findings.is_empty(), "unexpected findings: {:?}", findings);
    }

    #[test]
    fn contains_bytes_works() {
        assert!(contains_bytes(b"hello world", b"world"));
        assert!(!contains_bytes(b"hello", b"world"));
        assert!(contains_bytes(b"test", b"test"));
        assert!(!contains_bytes(b"", b"test"));
    }

    #[test]
    fn obfuscation_detects_chr_sequences() {
        let text =
            "chr(65)chr(66)chr(67)chr(68)chr(69)chr(70)chr(71)chr(72)chr(73)chr(74)chr(75)chr(76)";
        assert!(has_obfuscation(text));
    }

    #[test]
    fn obfuscation_detects_concat_chains() {
        let text = "\"a\" & \"b\" & \"c\" & \"d\" & \"e\" & \"f\" & \"g\" & \"h\" & \"i\" & \"j\" & \"k\" & \"l\" & \"m\" & \"n\" & \"o\" & \"p\" & \"q\" & \"r\" & \"s\" & \"t\" & \"u\"";
        assert!(has_obfuscation(text));
    }

    /// Build a minimal valid MS-OVBA `CompressedContainer` wrapping `plaintext`
    /// as a single uncompressed chunk (signature 0x01, then a raw chunk whose
    /// header has the compressed flag clear).
    fn ms_ovba_raw_container(plaintext: &[u8]) -> Vec<u8> {
        let mut out = vec![0x01u8]; // CompressedContainer signature
                                    // Chunk header: bits 0..12 = size-3, bits 12..15 = 0b011 signature,
                                    // bit 15 = 0 (uncompressed). Chunk size = 2 (header) + payload.
        let chunk_len = plaintext.len() + 2;
        let header: u16 = (((chunk_len - 3) as u16) & 0x0FFF) | (0b011 << 12);
        out.extend_from_slice(&header.to_le_bytes());
        out.extend_from_slice(plaintext);
        out
    }

    /// Positive: MS-OVBA decompression recovers the plaintext macro.
    #[test]
    fn ms_ovba_decompress_recovers_plaintext() {
        let plaintext = b"Sub AutoOpen() Shell \"cmd.exe\" End Sub";
        let container = ms_ovba_raw_container(plaintext);
        let out = ms_ovba_decompress(&container, 1024).unwrap();
        assert_eq!(out, plaintext);
    }

    /// Positive (P1-2 acceptance): a macro hidden inside a compressed VBA
    /// container is detected end-to-end.
    #[test]
    fn detects_macro_in_compressed_vba_container() {
        // A compressed VBA container whose plaintext has auto-exec + Shell API.
        let plaintext = b"Sub Document_Open() Shell \"powershell\" End Sub";
        // Build a legacy-OLE-looking blob containing the compressed container.
        let mut doc = vec![0xD0u8, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        doc.extend_from_slice(b"VBA");
        doc.extend_from_slice(&ms_ovba_raw_container(plaintext));

        let findings = analyze(&doc, &cfg());
        assert!(
            findings.iter().any(|f| f.rule_id == "vba.auto_exec"),
            "expected vba.auto_exec from compressed container, got: {:?}",
            findings
        );
        assert!(
            findings.iter().any(|f| f.rule_id == "vba.suspicious_exec"),
            "expected vba.suspicious_exec from compressed container, got: {:?}",
            findings
        );
    }

    /// Positive: the RLE copy-token path of the decompressor works — a chunk
    /// that uses a copy token (offset/length) is expanded correctly.
    #[test]
    fn decompress_vba_chunk_handles_copy_tokens() {
        // Chunk: flag 0x08 → 3 literals 'A','A','A' then a copy token 0x0000.
        // After 3 literals, window=4, offset_bits=2, len_bits=14;
        // token 0x0000 → offset=1, len=3 → append out[2] three times.
        let chunk = [0x08u8, b'A', b'A', b'A', 0x00, 0x00];
        let mut out = Vec::new();
        decompress_vba_chunk(&chunk, &mut out, 1024);
        assert_eq!(out, b"AAAAAA", "copy-token expansion failed: {:?}", out);
    }

    /// Positive: a compressed (flagged) chunk inside a container is
    /// decompressed and its macro is detected end-to-end.
    #[test]
    fn detects_macro_in_flagged_compressed_chunk() {
        // A compressed chunk whose decoded bytes contain the macro.
        // Build a chunk of literals spelling the macro, marked compressed.
        let plaintext = b"Sub AutoOpen() End Sub".to_vec();
        let mut chunk = Vec::new();
        // One flag byte covering all 21 literals (all literal = 0x00 per group
        // of 8): 3 groups.
        for group in plaintext.chunks(8) {
            chunk.push(0x00); // all-literal flag byte
            chunk.extend_from_slice(group);
        }
        let chunk_len = chunk.len() + 2;
        let header: u16 = (((chunk_len - 3) as u16) & 0x0FFF) | (0b011 << 12) | 0x8000;
        let mut container = vec![0x01u8];
        container.extend_from_slice(&header.to_le_bytes());
        container.extend_from_slice(&chunk);

        let mut doc = vec![0xD0u8, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        doc.extend_from_slice(b"VBA");
        doc.extend_from_slice(&container);

        let findings = analyze(&doc, &cfg());
        assert!(
            findings.iter().any(|f| f.rule_id == "vba.auto_exec"),
            "expected vba.auto_exec from compressed chunk, got: {:?}",
            findings
        );
    }

    /// Switch: turning `vba_decompress` off still detects macros present in the
    /// raw bytes (the raw-string match is switch-independent). The switch only
    /// gates the decompression pass over compressed containers.
    #[test]
    fn vba_decompress_off_still_matches_raw_macro() {
        let plaintext = b"Sub AutoOpen() Shell \"cmd.exe\" End Sub";
        let mut doc = vec![0xD0u8, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        doc.extend_from_slice(b"VBA");
        doc.extend_from_slice(&ms_ovba_raw_container(plaintext));

        let c = ScanConfig {
            vba_decompress: false,
            ..cfg()
        };
        let findings = analyze(&doc, &c);
        assert!(
            findings.iter().any(|f| f.rule_id == "vba.auto_exec"),
            "raw macro match should not depend on vba_decompress, got: {:?}",
            findings
        );
    }
    #[test]
    fn clean_compressed_container_has_no_findings() {
        let plaintext = b"Sub Hello() MsgBox \"hi\" End Sub";
        let mut doc = vec![0xD0u8, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        doc.extend_from_slice(b"VBA");
        doc.extend_from_slice(&ms_ovba_raw_container(plaintext));

        let findings = analyze(&doc, &cfg());
        assert!(
            !findings.iter().any(|f| f.rule_id == "vba.auto_exec"
                || f.rule_id == "vba.suspicious_exec"
                || f.rule_id == "vba.network_api"),
            "unexpected findings: {:?}",
            findings
        );
    }

    /// Boundary: a zero budget produces no decompressed content.
    #[test]
    fn ms_ovba_zero_budget_is_safe() {
        let plaintext = b"Sub AutoOpen() End Sub";
        let container = ms_ovba_raw_container(plaintext);
        // max_out = 0 → nothing decompressed.
        let out = ms_ovba_decompress(&container, 0).unwrap();
        assert!(out.is_empty());
    }

    /// Boundary: an empty/malformed container returns None.
    #[test]
    fn ms_ovba_malformed_is_rejected() {
        assert!(ms_ovba_decompress(&[], 1024).is_none());
        assert!(ms_ovba_decompress(&[0x02, 0x00, 0x00], 1024).is_none());
    }

    // ─── File-system API detection ──────────────────────────────────────
    //
    // SUSPICIOUS_FILE was declared but never consulted, so these tests exist
    // because the capability did not previously work at all.

    fn findings_for(text: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        analyze_vba_content(text.as_bytes(), &mut findings);
        findings
    }

    /// Positive: a macro that drops a file and deletes the evidence is
    /// reported. This is the commonest reason a macro touches the file system.
    #[test]
    fn file_dropper_apis_are_detected() {
        let text = r#"Sub AutoOpen()
  Open "C:\x.exe" For Binary As #1
  Put #1, , buf
  Kill "C:\x.exe"
End Sub"#;
        let findings = findings_for(text);
        assert!(
            findings.iter().any(|f| f.rule_id == "vba.file_api"),
            "expected vba.file_api, got: {:?}",
            findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
        );
        let f = findings
            .iter()
            .find(|f| f.rule_id == "vba.file_api")
            .unwrap();
        assert_eq!(f.severity, Severity::Warn, "file APIs alone are a Warn");
    }

    /// Negative: a single file API is ordinary VBA and must not be reported.
    /// `Open` and `Get` appear in benign documents constantly, so the threshold
    /// is 2 rather than 1 — a lower one would flag legitimate spreadsheets.
    #[test]
    fn single_file_api_is_not_reported() {
        let text = r#"Sub FormatSheet()
  Open "readme.txt" For Input As #1
End Sub"#;
        let findings = findings_for(text);
        assert!(
            !findings.iter().any(|f| f.rule_id == "vba.file_api"),
            "one file API must not be reported: {:?}",
            findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
        );
    }

    /// Negative: a macro with no file APIs at all produces no file finding, even
    /// when it is malicious by other means — the signals stay independent.
    #[test]
    fn exec_only_macro_has_no_file_api_finding() {
        let text = r#"Sub AutoOpen()
  Shell "cmd.exe /c whoami"
  CreateObject("WScript.Shell")
End Sub"#;
        let findings = findings_for(text);
        assert!(
            findings.iter().any(|f| f.rule_id == "vba.suspicious_exec"),
            "sanity: exec detection still works"
        );
        assert!(
            !findings.iter().any(|f| f.rule_id == "vba.file_api"),
            "must not report file APIs that are not present"
        );
    }

    /// Switch: with VBA detection off, no file-API finding is produced, because
    /// `analyze` returns before reaching the content analysis.
    #[test]
    fn file_api_detection_respects_the_switch() {
        let cfg = ScanConfig {
            binary_heuristic_enabled: true,
            binary_heuristic_detect_vba: false,
            ..Default::default()
        };
        let text = br#"Sub AutoOpen()
  Kill "a"
  RmDir "b"
End Sub"#;
        assert!(analyze(text, &cfg).is_empty(), "VBA detection is off");
    }

    /// Boundary: exactly two file APIs is the threshold and must be reported,
    /// so the comparison is `>= 2` and not `> 2`.
    #[test]
    fn exactly_two_file_apis_is_reported() {
        // "kill" and "rmdir" — two distinct entries from SUSPICIOUS_FILE.
        let text = r#"Sub Cleanup()
  Kill tmp
  RmDir old
End Sub"#;
        let findings = findings_for(text);
        assert!(
            findings.iter().any(|f| f.rule_id == "vba.file_api"),
            "the threshold must be inclusive: {:?}",
            findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
        );
    }

    /// Boundary: empty content yields no findings rather than panicking.
    #[test]
    fn empty_vba_content_is_safe() {
        assert!(findings_for("").is_empty());
    }

    fn macro_payload() -> Vec<u8> {
        // A minimal OOXML document carrying a VBA project, matching the shape the
        // analyzer actually extracts from. A bare text blob is not enough: `analyze`
        // only inspects content it has extracted from an OOXML or OLE container.
        let mut buf = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let options = zip::write::SimpleFileOptions::default();
            writer.start_file("word/vbaProject.bin", options).unwrap();
            std::io::Write::write_all(&mut writer, b"AutoOpen Shell CreateObject").unwrap();
            writer.finish().unwrap();
        }
        buf
    }

    /// Positive: macro detection works with the default configuration.
    #[test]
    fn macro_detection_works_by_default() {
        let cfg = ScanConfig::default();
        let findings = analyze(&macro_payload(), &cfg);
        assert!(
            !findings.is_empty(),
            "the default configuration must detect a macro; got none"
        );
    }

    /// The defect this fixes: turning OFF binary heuristic analysis must NOT
    /// disable macro detection.
    ///
    /// `analyze` used to begin `if !cfg.binary_heuristic_enabled || ...`, so an
    /// operator who disabled PE/ELF structural analysis — a narrow, reasonable
    /// decision — silently lost Office macro detection as well. Nothing in the
    /// log or the config said the two were connected.
    #[test]
    fn disabling_binary_heuristics_does_not_disable_macro_detection() {
        let cfg = ScanConfig {
            binary_heuristic_enabled: false,
            vba_enabled: true,
            binary_heuristic_detect_vba: true,
            ..Default::default()
        };
        let findings = analyze(&macro_payload(), &cfg);
        assert!(
            !findings.is_empty(),
            "binary_heuristic_enabled = false must NOT disable macro detection; \
                 it is a separate capability"
        );
    }

    /// Switch: the new master switch actually turns macro detection off.
    #[test]
    fn vba_enabled_false_disables_macro_detection() {
        let cfg = ScanConfig {
            vba_enabled: false,
            ..Default::default()
        };
        assert!(
            analyze(&macro_payload(), &cfg).is_empty(),
            "vba_enabled = false must disable macro detection"
        );
    }

    /// Switch: the deprecated per-feature switch still works, so existing
    /// configurations keep their behaviour.
    #[test]
    fn the_deprecated_detect_vba_switch_still_disables_it() {
        let cfg = ScanConfig {
            binary_heuristic_detect_vba: false,
            vba_enabled: true,
            ..Default::default()
        };
        assert!(
            analyze(&macro_payload(), &cfg).is_empty(),
            "binary_heuristic_detect_vba = false must keep working as an alias"
        );
    }

    /// Boundary: empty content is safe under every switch combination.
    #[test]
    fn empty_content_is_safe_under_every_combination() {
        for binary in [true, false] {
            for vba in [true, false] {
                for legacy in [true, false] {
                    let cfg = ScanConfig {
                        binary_heuristic_enabled: binary,
                        vba_enabled: vba,
                        binary_heuristic_detect_vba: legacy,
                        ..Default::default()
                    };
                    let _ = analyze(&[], &cfg);
                }
            }
        }
    }
}
