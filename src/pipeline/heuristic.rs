//! Stage 4.5 — Heuristic analysis (L1.5).
//!
//! Runs after rule matching, before verdict fusion. Does not rely on known
//! signatures; detects unknown threats through **structural anomalies** and
//! **content anomalies**.
//!
//! # Checks
//!
//! ## Structural heuristics
//!
//! | Check | Config key | Description |
//! |---|---|---|
//! | Nesting depth anomaly | `heuristic_max_depth` | Document nesting exceeds threshold |
//! | Node count anomaly | `heuristic_max_nodes` | Document node count exceeds threshold |
//!
//! ## Content heuristics
//!
//! | Check | Config key | Description |
//! |---|---|---|
//! | High entropy | `heuristic_entropy_threshold` | Field value entropy too high (possibly encoded/obfuscated) |
//! | Oversized field | `heuristic_max_field_len` | Single field value exceeds threshold |
//! | Control characters | — | Invisible control chars (`\x00`-`\x08`, etc.) |
//! | Encoded content | — | Large base64/hex encoded blocks |
//!
//! # Switch
//!
//! Master switch `heuristic_enabled` controls execution. Individual check
//! thresholds are independently tunable. Zero overhead when disabled.

use crate::config::ScanConfig;
use crate::pipeline::{Engine, Finding, Parsed, Severity};

/// Run heuristic analysis on the parsed document.
///
/// Returns detected anomalies. Empty when disabled.
pub fn analyze(parsed: &Parsed, cfg: &ScanConfig) -> Vec<Finding> {
    if !cfg.heuristic_enabled {
        return vec![];
    }

    let mut findings = Vec::new();

    // ─── Structural heuristics ──────────────────────────────────────────
    check_depth(parsed, cfg, &mut findings);
    check_node_count(parsed, cfg, &mut findings);

    // ─── Content heuristics ─────────────────────────────────────────────
    check_field_entropy(parsed, cfg, &mut findings);
    check_field_length(parsed, cfg, &mut findings);
    check_control_chars(parsed, &mut findings);
    check_encoded_content(parsed, &mut findings);

    findings
}

/// Detect nesting depth anomaly.
fn check_depth(parsed: &Parsed, cfg: &ScanConfig, findings: &mut Vec<Finding>) {
    if parsed.max_depth > cfg.heuristic_max_depth {
        findings.push(Finding::new(
            Engine::Rule,
            "heuristic.depth_exceeded",
            Severity::Warn,
            format!(
                "document nesting depth {} exceeds threshold {}",
                parsed.max_depth, cfg.heuristic_max_depth
            ),
        ));
    }
}

/// Detect node count anomaly.
fn check_node_count(parsed: &Parsed, cfg: &ScanConfig, findings: &mut Vec<Finding>) {
    if parsed.node_count > cfg.heuristic_max_nodes {
        findings.push(Finding::new(
            Engine::Rule,
            "heuristic.node_count_exceeded",
            Severity::Warn,
            format!(
                "document node count {} exceeds threshold {}",
                parsed.node_count, cfg.heuristic_max_nodes
            ),
        ));
    }
}

/// Detect field value entropy anomaly.
///
/// High-entropy content typically indicates encoded, encrypted, or
/// obfuscated payloads.
fn check_field_entropy(parsed: &Parsed, cfg: &ScanConfig, findings: &mut Vec<Finding>) {
    for field in &parsed.values {
        if field.value.len() < 32 {
            continue; // Skip short fields
        }
        let entropy = shannon_entropy(field.value.as_bytes());
        if entropy > cfg.heuristic_entropy_threshold {
            findings.push(Finding::new(
                Engine::Rule,
                "heuristic.high_entropy",
                Severity::Warn,
                format!(
                    "field {} entropy {:.2} exceeds threshold {:.2} (possibly encoded/obfuscated)",
                    field.path, entropy, cfg.heuristic_entropy_threshold
                ),
            ));
            break; // One finding is enough, avoid duplicate alerts
        }
    }
}

/// Detect oversized field values.
fn check_field_length(parsed: &Parsed, cfg: &ScanConfig, findings: &mut Vec<Finding>) {
    for field in &parsed.values {
        if field.value.len() > cfg.heuristic_max_field_len {
            findings.push(Finding::new(
                Engine::Rule,
                "heuristic.field_too_long",
                Severity::Warn,
                format!(
                    "field {} length {} bytes exceeds threshold {} bytes",
                    field.path,
                    field.value.len(),
                    cfg.heuristic_max_field_len
                ),
            ));
            break;
        }
    }
}

/// Detect invisible control characters.
///
/// Control characters (`\x00`-`\x08`, `\x0b`, `\x0c`, `\x0e`-`\x1f`) should
/// not appear in normal document text fields.
fn check_control_chars(parsed: &Parsed, findings: &mut Vec<Finding>) {
    for field in &parsed.values {
        let has_control = field
            .value
            .bytes()
            .any(|b| b < 0x09 || (b > 0x0d && b < 0x20));
        if has_control {
            findings.push(Finding::new(
                Engine::Rule,
                "heuristic.control_chars",
                Severity::Warn,
                format!("field {} contains invisible control characters", field.path),
            ));
            break;
        }
    }
}

/// Detect large base64/hex encoded content.
///
/// Encoded content is commonly used to hide malicious payloads. Detection:
/// - Consecutive base64 characters (A-Z, a-z, 0-9, +, /, =) over 200 chars
/// - Consecutive hex characters (0-9, a-f, A-F) over 200 chars
fn check_encoded_content(parsed: &Parsed, findings: &mut Vec<Finding>) {
    const ENCODED_THRESHOLD: usize = 200;

    for field in &parsed.values {
        if field.value.len() < ENCODED_THRESHOLD {
            continue;
        }

        // Detect consecutive base64 runs
        let base64_run = max_consecutive(&field.value, |c| {
            c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='
        });
        if base64_run >= ENCODED_THRESHOLD {
            findings.push(Finding::new(
                Engine::Rule,
                "heuristic.encoded_content",
                Severity::Warn,
                format!(
                    "field {} contains {} chars of consecutive base64 content (possibly hidden payload)",
                    field.path, base64_run
                ),
            ));
            return;
        }

        // Detect consecutive hex runs
        let hex_run = max_consecutive(&field.value, |c| c.is_ascii_hexdigit());
        if hex_run >= ENCODED_THRESHOLD {
            findings.push(Finding::new(
                Engine::Rule,
                "heuristic.encoded_content",
                Severity::Warn,
                format!(
                    "field {} contains {} chars of consecutive hex content (possibly hidden payload)",
                    field.path, hex_run
                ),
            ));
            return;
        }
    }
}

/// Compute Shannon entropy of a byte sequence (bits per byte).
fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    let mut freq = [0u64; 256];
    for &b in data {
        freq[b as usize] += 1;
    }

    let len = data.len() as f64;
    let mut entropy = 0.0f64;

    for &count in &freq {
        if count == 0 {
            continue;
        }
        let p = count as f64 / len;
        entropy -= p * p.log2();
    }

    entropy
}

/// Compute the longest run of consecutive characters matching a predicate.
fn max_consecutive(s: &str, pred: impl Fn(char) -> bool) -> usize {
    let mut max_run = 0;
    let mut current_run = 0;

    for c in s.chars() {
        if pred(c) {
            current_run += 1;
            max_run = max_run.max(current_run);
        } else {
            current_run = 0;
        }
    }

    max_run
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{Format, Parsed};

    fn make_parsed(values: Vec<(&str, &str)>) -> Parsed {
        Parsed {
            format: Format::Xml,
            fields: vec![],
            node_count: 10,
            max_depth: 3,
            findings: vec![],
            text: String::new(),
            values: values
                .into_iter()
                .map(|(path, value)| crate::pipeline::FieldValue {
                    path: path.to_string(),
                    name: path.to_string(),
                    value: value.to_string(),
                })
                .collect(),
        }
    }

    fn default_cfg() -> ScanConfig {
        ScanConfig::default()
    }

    // ─── Switch ─────────────────────────────────────────────────────────

    #[test]
    fn disabled_returns_empty() {
        let cfg = ScanConfig {
            heuristic_enabled: false,
            ..Default::default()
        };
        let parsed = make_parsed(vec![("test", "value")]);
        assert!(analyze(&parsed, &cfg).is_empty());
    }

    // ─── Structural heuristics ───────────────────────────────────────────

    #[test]
    fn depth_exceeded_is_detected() {
        let cfg = ScanConfig {
            heuristic_max_depth: 5,
            ..Default::default()
        };
        let mut parsed = make_parsed(vec![("test", "value")]);
        parsed.max_depth = 10;
        let findings = analyze(&parsed, &cfg);
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "heuristic.depth_exceeded"));
    }

    #[test]
    fn node_count_exceeded_is_detected() {
        let cfg = ScanConfig {
            heuristic_max_nodes: 5,
            ..Default::default()
        };
        let mut parsed = make_parsed(vec![("test", "value")]);
        parsed.node_count = 100;
        let findings = analyze(&parsed, &cfg);
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "heuristic.node_count_exceeded"));
    }

    #[test]
    fn normal_depth_is_clean() {
        let cfg = ScanConfig::default();
        let parsed = make_parsed(vec![("test", "value")]);
        let findings = analyze(&parsed, &cfg);
        assert!(!findings
            .iter()
            .any(|f| f.rule_id == "heuristic.depth_exceeded"));
    }

    // ─── Content heuristics ─────────────────────────────────────────────

    #[test]
    fn high_entropy_is_detected() {
        let cfg = ScanConfig::default();
        // Random bytes have high entropy
        let random: String = (0..256).map(|i| char::from((i % 256) as u8)).collect();
        let parsed = make_parsed(vec![("data", &random)]);
        let findings = analyze(&parsed, &cfg);
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "heuristic.high_entropy"));
    }

    #[test]
    fn normal_text_has_low_entropy() {
        let cfg = ScanConfig::default();
        let text = "This is a normal structured document with regular English text.";
        let parsed = make_parsed(vec![("note", text)]);
        let findings = analyze(&parsed, &cfg);
        assert!(!findings
            .iter()
            .any(|f| f.rule_id == "heuristic.high_entropy"));
    }

    #[test]
    fn field_too_long_is_detected() {
        let cfg = ScanConfig {
            heuristic_max_field_len: 100,
            ..Default::default()
        };
        let long_value = "x".repeat(200);
        let parsed = make_parsed(vec![("data", &long_value)]);
        let findings = analyze(&parsed, &cfg);
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "heuristic.field_too_long"));
    }

    #[test]
    fn control_chars_are_detected() {
        let cfg = ScanConfig::default();
        let with_control = "normal\x00hidden\x01data";
        let parsed = make_parsed(vec![("data", with_control)]);
        let findings = analyze(&parsed, &cfg);
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "heuristic.control_chars"));
    }

    #[test]
    fn base64_encoded_is_detected() {
        let cfg = ScanConfig::default();
        let b64 = "SGVsbG8gV29ybGQ=".repeat(50); // ~850 chars of base64
        let parsed = make_parsed(vec![("data", &b64)]);
        let findings = analyze(&parsed, &cfg);
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "heuristic.encoded_content"));
    }

    #[test]
    fn hex_encoded_is_detected() {
        let cfg = ScanConfig::default();
        let hex = "4142434445464748".repeat(30); // ~480 chars of hex
        let parsed = make_parsed(vec![("data", &hex)]);
        let findings = analyze(&parsed, &cfg);
        assert!(findings
            .iter()
            .any(|f| f.rule_id == "heuristic.encoded_content"));
    }

    // ─── Utility functions ──────────────────────────────────────────────

    #[test]
    fn entropy_of_uniform_data_is_high() {
        let data: Vec<u8> = (0..=255).collect();
        assert!(shannon_entropy(&data) > 7.0);
    }

    #[test]
    fn entropy_of_constant_data_is_zero() {
        let data = vec![42u8; 100];
        assert!(shannon_entropy(&data) < 0.01);
    }

    #[test]
    fn max_consecutive_works() {
        assert_eq!(max_consecutive("aaabbb", |c| c == 'a'), 3);
        assert_eq!(max_consecutive("aaabbb", |c| c == 'b'), 3);
        assert_eq!(max_consecutive("aaabbb", |c| c == 'c'), 0);
    }
}
