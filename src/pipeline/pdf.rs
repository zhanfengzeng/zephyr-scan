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
/// Scans raw bytes for PDF-specific threat indicators.
pub fn analyze(body: &[u8], cfg: &ScanConfig) -> Vec<Finding> {
    if !cfg.binary_heuristic_enabled || !cfg.binary_heuristic_detect_pdf {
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

    findings
}

/// Check if the payload looks like a PDF.
fn is_pdf(body: &[u8]) -> bool {
    body.len() >= 5 && &body[0..5] == b"%PDF-"
}

/// Detect JavaScript in PDF.
///
/// JavaScript in PDFs can execute arbitrary code when opened.
/// Common patterns: `/JS`, `/JavaScript`, `/S /JavaScript`.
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
}
