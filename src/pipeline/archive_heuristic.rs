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

/// Check if a RAR archive contains encrypted entries.
fn check_rar_encryption(body: &[u8]) -> bool {
    // RAR5: Check for encryption header type (0x04).
    // RAR4: Check for file header encryption flag (0x04).
    // Simple heuristic: look for encryption-related markers.
    if body.len() > 20 {
        // RAR5 encryption header marker.
        if contains_bytes(body, b"\x04\x03") {
            return true;
        }
        // RAR4 encrypted file flag.
        if contains_bytes(body, b"\x04\x04") {
            return true;
        }
    }
    false
}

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
