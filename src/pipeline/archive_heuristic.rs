//! Stage 4.9 — Archive structural heuristics (7z/RAR).
//!
//! Analyzes 7z and RAR archives for structural anomalies without full
//! decompression. Detects encryption, header anomalies, and suspicious
//! entry names.
//!
//! # Checks
//!
//! | Check | Description |
//! |---|---|
//! | Encrypted entries | Archive uses encryption (suspicious for business documents) |
//! | Header corruption | File header is malformed or truncated |
//! | Suspicious entry names | Executable extensions in archive names |
//!
//! Compression ratio is NOT checked here: it needs decompressed totals,
//! which the unpack layer owns. The uniform ratio guard for every archive
//! format lives in the pipeline (`binary.compression_ratio_exceeded`,
//! total output vs archive size); this layer only reads headers.

use crate::config::ScanConfig;
use crate::pipeline::{Engine, Finding, Severity};

/// Analyze a 7z or RAR archive for structural anomalies.
///
/// Does not decompress — only inspects headers and metadata. Runs BEFORE the
/// unsupported-format rejection so a RAR payload's structure is still
/// analysed (the payload itself remains rejected, fail-closed).
pub fn analyze(body: &[u8], cfg: &ScanConfig) -> Vec<Finding> {
    if !cfg.binary_heuristic_enabled {
        return vec![];
    }

    let mut findings = Vec::new();

    if is_7z(body) {
        analyze_7z(body, &mut findings);
    } else if is_rar(body) {
        analyze_rar(body, &mut findings);
    }

    findings
}

/// Check if the payload is a 7z archive.
fn is_7z(body: &[u8]) -> bool {
    body.len() >= 6
        && body[0] == 0x37
        && body[1] == 0x7A
        && body[2] == 0xBC
        && body[3] == 0xAF
        && body[4] == 0x27
        && body[5] == 0x1C
}

/// Check if the payload is a RAR archive.
fn is_rar(body: &[u8]) -> bool {
    body.len() >= 7
        && body[0] == 0x52
        && body[1] == 0x61
        && body[2] == 0x72
        && body[3] == 0x21
        && body[4] == 0x1A
        && body[5] == 0x07
}

/// Analyze 7z archive structure.
fn analyze_7z(body: &[u8], findings: &mut Vec<Finding>) {
    // Check header size (7z header starts after 32-byte signature header).
    if body.len() < 32 {
        findings.push(Finding::new(
            Engine::Rule,
            "archive.header_truncated",
            Severity::Warn,
            "7z archive header is truncated or malformed",
        ));
        return;
    }

    // Check for encryption flag in header.
    // 7z header contains pack info with possible encryption method ID.
    let has_encryption = contains_bytes(body, b"\x06\xF1\x07"); // AES-256 encryption marker
    if has_encryption {
        findings.push(Finding::new(
            Engine::Rule,
            "archive.encrypted",
            Severity::Warn,
            "7z archive appears to contain encrypted entries (suspicious for business documents)",
        ));
    }

    // Check for suspicious entry names in the archive.
    check_suspicious_names(body, findings);
}

/// Analyze RAR archive structure.
fn analyze_rar(body: &[u8], findings: &mut Vec<Finding>) {
    // RAR header is at least 7 bytes.
    if body.len() < 14 {
        findings.push(Finding::new(
            Engine::Rule,
            "archive.header_truncated",
            Severity::Warn,
            "RAR archive header is truncated or malformed",
        ));
        return;
    }

    // Check for encryption flag.
    // RAR5: encryption is indicated in the archive header.
    // RAR4: encryption is indicated in file headers.
    let has_encryption = check_rar_encryption(body);
    if has_encryption {
        findings.push(Finding::new(
            Engine::Rule,
            "archive.encrypted",
            Severity::Warn,
            "RAR archive appears to contain encrypted entries (suspicious for business documents)",
        ));
    }

    // Check for suspicious entry names.
    check_suspicious_names(body, findings);
}

/// Check if a RAR archive declares encrypted content, by parsing the
/// actual header chain (P2-4).
///
/// The old check searched the WHOLE file for the two bytes `\x04\x03` —
/// high false-positive rate (any compressed stream can contain them) and
/// trivially evaded. The real signals are structural:
///
/// * RAR4 (`Rar!\x1a\x07\x00`): file headers (type `0x74`) whose flags
///   word carries `0x0004` (LHD_PASSWORD).
/// * RAR5 (`Rar!\x1a\x07\x01\x00`): a header of type `0x04`
///   (HEAD_CRYPT — encryption parameters for everything that follows).
fn check_rar_encryption(body: &[u8]) -> bool {
    if body.starts_with(RAR5_SIG) {
        rar5_has_crypt_header(body)
    } else if body.starts_with(RAR4_SIG) {
        rar4_has_encrypted_file(body)
    } else {
        false
    }
}

/// RAR5: walk the header chain looking for a HEAD_CRYPT (type 4) header.
/// Headers are `crc32(4) | header_size(vint) | header_type(vint) | ...`;
/// `header_size` counts from the size field itself, so the walk is a simple
/// forward scan. Bounded to the first 64 KiB of headers — a HEAD_CRYPT for
/// stored content sits in that region.
fn rar5_has_crypt_header(body: &[u8]) -> bool {
    let mut pos = RAR5_SIG.len();
    let end = body.len().min(pos + 64 * 1024);
    while pos + 6 <= end {
        // read_vint returns (value, bytes_consumed) — the type field starts
        // at the ABSOLUTE offset after the size vint.
        let Some((header_size, size_len)) = read_vint(body, pos + 4) else {
            return false;
        };
        let Some((header_type, _)) = read_vint(body, pos + 4 + size_len) else {
            return false;
        };
        if header_type == 4 {
            return true; // HEAD_CRYPT
        }
        if header_size < 2 {
            return false; // malformed; stop rather than loop
        }
        // header_size counts from the header_size field itself.
        pos = pos + 4 + header_size as usize;
    }
    false
}

/// Decode a RAR5 vint (little-endian base-128, continuation in bit 7).
/// Returns `(value, bytes_consumed)`.
fn read_vint(body: &[u8], pos: usize) -> Option<(u64, usize)> {
    let mut value: u64 = 0;
    let mut shift = 0;
    let mut i = pos;
    loop {
        let b = *body.get(i)?;
        value |= u64::from(b & 0x7f) << shift;
        i += 1;
        if b & 0x80 == 0 {
            return Some((value, i - pos));
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

/// RAR4: walk fixed-layout headers looking for a file header (type 0x74)
/// with the LHD_PASSWORD flag (0x0004).
fn rar4_has_encrypted_file(body: &[u8]) -> bool {
    // Main header first: crc(2) type(1) flags(2) size(2) + 6 bytes body.
    let mut pos = RAR4_SIG_LEN + 13; // signature + main header
    let end = body.len().min(pos + 256 * 1024);
    while pos + 7 <= end {
        let head_crc = u16::from_le_bytes([body[pos], body[pos + 1]]);
        let head_type = body[pos + 2];
        let flags = u16::from_le_bytes([body[pos + 3], body[pos + 4]]);
        let size = u16::from_le_bytes([body[pos + 5], body[pos + 6]]);
        let _ = head_crc;
        if head_type == 0x74 && flags & 0x0004 != 0 {
            return true; // file header with LHD_PASSWORD
        }
        if size < 7 {
            return false; // malformed; stop
        }
        pos += size as usize;
    }
    false
}

/// RAR4 signature (`Rar!\x1a\x07\x00`).
const RAR4_SIG: &[u8] = b"Rar!\x1a\x07\x00";
/// RAR5 signature (`Rar!\x1a\x07\x01\x00`).
const RAR5_SIG: &[u8] = b"Rar!\x1a\x07\x01\x00";
/// Length of the RAR4 signature (used by the header walk).
const RAR4_SIG_LEN: usize = RAR4_SIG.len();

/// Check for suspicious entry names in archive data.
fn check_suspicious_names(body: &[u8], findings: &mut Vec<Finding>) {
    let content = String::from_utf8_lossy(body).to_lowercase();

    // Suspicious executable extensions in archive names.
    const SUSPICIOUS_EXTENSIONS: &[&str] = &[
        ".exe",
        ".dll",
        ".scr",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".js",
        ".jar",
        ".msi",
        ".com",
        ".pif",
        ".application",
    ];

    let suspicious_count = SUSPICIOUS_EXTENSIONS
        .iter()
        .filter(|ext| content.contains(*ext))
        .count();

    if suspicious_count > 0 {
        findings.push(Finding::new(
            Engine::Rule,
            "archive.suspicious_names",
            Severity::Warn,
            format!(
                "archive contains {} suspicious executable extension(s) in entry names",
                suspicious_count
            ),
        ));
    }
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

    /// Positive (P2-4): a RAR4 file header carrying LHD_PASSWORD is
    /// detected structurally — signature, main header, then the file
    /// header with flag 0x0004 set.
    #[test]
    fn rar4_encrypted_file_header_detected() {
        let mut body = Vec::new();
        body.extend_from_slice(RAR4_SIG);
        // Main header: crc(2) type=0x73 flags(2) size=13, then 6 body bytes.
        body.extend_from_slice(&[0x00, 0x00, 0x73, 0x00, 0x00, 13, 0, 0, 0, 0, 0, 0, 0]);
        // File header: crc(2) type=0x74 flags=0x0004 (LHD_PASSWORD) size=32.
        let mut fh = vec![0x00, 0x00, 0x74];
        fh.extend_from_slice(&0x0004u16.to_le_bytes());
        fh.extend_from_slice(&32u16.to_le_bytes());
        fh.resize(32, 0);
        body.extend_from_slice(&fh);
        assert!(check_rar_encryption(&body), "LHD_PASSWORD must be detected");
    }

    /// Negative (P2-4): a RAR4 file header WITHOUT the password flag is
    /// not reported — and compressed bytes that merely contain \x04\x03
    /// anywhere no longer trip the old two-byte scan.
    #[test]
    fn rar4_plain_and_coincidental_bytes_not_flagged() {
        let mut body = Vec::new();
        body.extend_from_slice(RAR4_SIG);
        body.extend_from_slice(&[0x00, 0x00, 0x73, 0x00, 0x00, 13, 0, 0, 0, 0, 0, 0, 0]);
        let mut fh = vec![0x00, 0x00, 0x74];
        fh.extend_from_slice(&0x0000u16.to_le_bytes());
        fh.extend_from_slice(&32u16.to_le_bytes());
        fh.resize(32, 0);
        body.extend_from_slice(&fh);
        // Coincidental marker bytes in the payload region (old false positive).
        body.extend_from_slice(b"payload\x04\x03payload");
        assert!(!check_rar_encryption(&body));
    }

    /// Positive (P2-4): a RAR5 HEAD_CRYPT header (type 4) in the chain is
    /// detected via vint decoding.
    #[test]
    fn rar5_crypt_header_detected() {
        let mut body = Vec::new();
        body.extend_from_slice(RAR5_SIG);
        // Main header (type 1): crc(4) then header_size=3 (vint 0x03),
        // type=1 (vint 0x01) → total from size field = 3 bytes.
        body.extend_from_slice(&[0, 0, 0, 0, 0x03, 0x01, 0x00]);
        // Crypt header (type 4): crc(4) header_size=2, type=4.
        body.extend_from_slice(&[0, 0, 0, 0, 0x02, 0x04]);
        assert!(check_rar_encryption(&body), "HEAD_CRYPT must be detected");
    }

    /// Boundary (P2-4): non-RAR data (no signature) reports nothing.
    #[test]
    fn non_rar_reports_nothing() {
        assert!(!check_rar_encryption(
            b"\x04\x03\x04\x03 definitely not rar"
        ));
    }

    #[test]
    fn disabled_returns_empty() {
        let cfg = ScanConfig {
            binary_heuristic_enabled: false,
            ..Default::default()
        };
        let data = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
        assert!(analyze(&data, &cfg).is_empty());
    }

    #[test]
    fn non_archive_returns_empty() {
        let data = b"<?xml version=\"1.0\"?><root/>";
        assert!(analyze(data, &cfg()).is_empty());
    }

    #[test]
    fn detects_truncated_7z_header() {
        let data = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
        let findings = analyze(&data, &cfg());
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "archive.header_truncated"),
            "expected archive.header_truncated, got: {:?}",
            findings
        );
    }

    #[test]
    fn detects_suspicious_names_in_7z() {
        let mut data = vec![0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
        // Pad to minimum header size.
        data.resize(64, 0);
        // Add a suspicious filename.
        data.extend_from_slice(b"payload.exe");
        let findings = analyze(&data, &cfg());
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "archive.suspicious_names"),
            "expected archive.suspicious_names, got: {:?}",
            findings
        );
    }

    #[test]
    fn detects_rar_truncated_header() {
        let data = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];
        let findings = analyze(&data, &cfg());
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "archive.header_truncated"),
            "expected archive.header_truncated, got: {:?}",
            findings
        );
    }

    #[test]
    fn contains_bytes_works() {
        assert!(contains_bytes(b"hello world", b"world"));
        assert!(!contains_bytes(b"hello", b"world"));
        assert!(contains_bytes(b"test", b"test"));
        assert!(!contains_bytes(b"", b"test"));
    }

    #[test]
    fn is_7z_works() {
        assert!(is_7z(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]));
        assert!(!is_7z(b"not 7z"));
    }

    #[test]
    fn is_rar_works() {
        assert!(is_rar(&[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00]));
        assert!(!is_rar(b"not rar"));
    }
}
