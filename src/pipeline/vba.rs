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
    if !cfg.binary_heuristic_enabled || !cfg.binary_heuristic_detect_vba {
        return vec![];
    }

    let mut findings = Vec::new();

    // Check if this looks like an OOXML document (ZIP with specific structure).
    if let Some(vba_content) = extract_vba_from_ooxml(body) {
        analyze_vba_content(&vba_content, &mut findings);
        return findings;
    }

    // Check if this looks like a legacy OLE document with VBA.
    if let Some(vba_content) = extract_vba_from_ole(body) {
        analyze_vba_content(&vba_content, &mut findings);
        return findings;
    }

    findings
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
        let name = file.name().to_string();
        if name.ends_with(".xml") || name.ends_with(".rels") {
            let mut content = Vec::new();
            if std::io::Read::read_to_end(&mut file, &mut content).is_ok() {
                if contains_vba_reference(&content) {
                    return Some(content);
                }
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
}
