//! 阶段 4.5 —— 启发式分析（L1.5）。
//!
//! 在规则匹配之后、判定融合之前执行。不依赖已知特征码，而是通过分析
//! **结构异常**和**内容异常**来识别未知威胁。
//!
//! # 检测项
//!
//! ## 结构启发式
//!
//! | 检测项 | 配置键 | 说明 |
//! |---|---|---|
//! | 嵌套深度异常 | `heuristic_max_depth` | 文档嵌套层数超过阈值 |
//! | 节点数异常 | `heuristic_max_nodes` | 文档节点数超过阈值 |
//!
//! ## 内容启发式
//!
//! | 检测项 | 配置键 | 说明 |
//! |---|---|---|
//! | 高熵内容 | `heuristic_entropy_threshold` | 字段值熵值过高（可能编码/混淆） |
//! | 超长字段 | `heuristic_max_field_len` | 单个字段值长度超过阈值 |
//! | 控制字符 | — | 不可见控制字符（`\x00`-`\x08` 等） |
//! | 编码内容 | — | 检测 base64/hex 编码的大段内容 |
//!
//! # 开关
//!
//! 总开关 `heuristic_enabled` 控制是否运行。各项检测可独立调整阈值。
//! 关闭后零开销 —— 不执行任何分析。

use crate::config::ScanConfig;
use crate::pipeline::{Engine, Finding, Parsed, Severity};

/// 对解析后的文档运行启发式分析。
///
/// 返回检测到的异常列表。未启用时返回空列表。
pub fn analyze(parsed: &Parsed, cfg: &ScanConfig) -> Vec<Finding> {
    if !cfg.heuristic_enabled {
        return vec![];
    }

    let mut findings = Vec::new();

    // ─── 结构启发式 ─────────────────────────────────────────────────────
    check_depth(parsed, cfg, &mut findings);
    check_node_count(parsed, cfg, &mut findings);

    // ─── 内容启发式 ─────────────────────────────────────────────────────
    check_field_entropy(parsed, cfg, &mut findings);
    check_field_length(parsed, cfg, &mut findings);
    check_control_chars(parsed, &mut findings);
    check_encoded_content(parsed, &mut findings);

    findings
}

/// 检测嵌套深度异常。
fn check_depth(parsed: &Parsed, cfg: &ScanConfig, findings: &mut Vec<Finding>) {
    if parsed.max_depth > cfg.heuristic_max_depth {
        findings.push(Finding::new(
            Engine::Rule,
            "heuristic.depth_exceeded",
            Severity::Warn,
            format!(
                "文档嵌套深度 {} 超过阈值 {}",
                parsed.max_depth, cfg.heuristic_max_depth
            ),
        ));
    }
}

/// 检测节点数异常。
fn check_node_count(parsed: &Parsed, cfg: &ScanConfig, findings: &mut Vec<Finding>) {
    if parsed.node_count > cfg.heuristic_max_nodes {
        findings.push(Finding::new(
            Engine::Rule,
            "heuristic.node_count_exceeded",
            Severity::Warn,
            format!(
                "文档节点数 {} 超过阈值 {}",
                parsed.node_count, cfg.heuristic_max_nodes
            ),
        ));
    }
}

/// 检测字段值熵值异常。
///
/// 高熵内容通常表示编码、加密或混淆的载荷。
fn check_field_entropy(parsed: &Parsed, cfg: &ScanConfig, findings: &mut Vec<Finding>) {
    for field in &parsed.values {
        if field.value.len() < 32 {
            continue; // 短字段不计算熵
        }
        let entropy = shannon_entropy(field.value.as_bytes());
        if entropy > cfg.heuristic_entropy_threshold {
            findings.push(Finding::new(
                Engine::Rule,
                "heuristic.high_entropy",
                Severity::Warn,
                format!(
                    "字段 {} 熵值 {:.2} 超过阈值 {:.2}（可能包含编码/混淆内容）",
                    field.path, entropy, cfg.heuristic_entropy_threshold
                ),
            ));
            break; // 一个发现足够，避免重复告警
        }
    }
}

/// 检测超长字段值。
fn check_field_length(parsed: &Parsed, cfg: &ScanConfig, findings: &mut Vec<Finding>) {
    for field in &parsed.values {
        if field.value.len() > cfg.heuristic_max_field_len {
            findings.push(Finding::new(
                Engine::Rule,
                "heuristic.field_too_long",
                Severity::Warn,
                format!(
                    "字段 {} 长度 {} 字节超过阈值 {} 字节",
                    field.path,
                    field.value.len(),
                    cfg.heuristic_max_field_len
                ),
            ));
            break;
        }
    }
}

/// 检测不可见控制字符。
///
/// 控制字符（`\x00`-`\x08`、`\x0b`、`\x0c`、`\x0e`-`\x1f`）不应出现在
/// 正常文档的文本字段中。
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
                format!("字段 {} 包含不可见控制字符", field.path),
            ));
            break;
        }
    }
}

/// 检测 base64/hex 编码的大段内容。
///
/// 编码内容常用于隐藏恶意载荷。检测规则：
/// - 连续 base64 字符（A-Z, a-z, 0-9, +, /, =）超过 200 字符
/// - 连续 hex 字符（0-9, a-f, A-F）超过 200 字符
fn check_encoded_content(parsed: &Parsed, findings: &mut Vec<Finding>) {
    const ENCODED_THRESHOLD: usize = 200;

    for field in &parsed.values {
        if field.value.len() < ENCODED_THRESHOLD {
            continue;
        }

        // 检测连续 base64 段
        let base64_run = max_consecutive(&field.value, |c| {
            c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='
        });
        if base64_run >= ENCODED_THRESHOLD {
            findings.push(Finding::new(
                Engine::Rule,
                "heuristic.encoded_content",
                Severity::Warn,
                format!(
                    "字段 {} 包含 {} 字符的连续 base64 编码内容（可能隐藏载荷）",
                    field.path, base64_run
                ),
            ));
            return;
        }

        // 检测连续 hex 段
        let hex_run = max_consecutive(&field.value, |c| c.is_ascii_hexdigit());
        if hex_run >= ENCODED_THRESHOLD {
            findings.push(Finding::new(
                Engine::Rule,
                "heuristic.encoded_content",
                Severity::Warn,
                format!(
                    "字段 {} 包含 {} 字符的连续 hex 编码内容（可能隐藏载荷）",
                    field.path, hex_run
                ),
            ));
            return;
        }
    }
}

/// 计算字节序列的香农熵（每字节比特数）。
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

/// 计算字符串中满足条件的最大连续字符数。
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

    // ─── 开关 ─────────────────────────────────────────────────────────

    #[test]
    fn disabled_returns_empty() {
        let cfg = ScanConfig {
            heuristic_enabled: false,
            ..Default::default()
        };
        let parsed = make_parsed(vec![("test", "value")]);
        assert!(analyze(&parsed, &cfg).is_empty());
    }

    // ─── 结构启发式 ───────────────────────────────────────────────────

    #[test]
    fn depth_exceeded_is_detected() {
        let cfg = ScanConfig {
            heuristic_max_depth: 5,
            ..Default::default()
        };
        let mut parsed = make_parsed(vec![("test", "value")]);
        parsed.max_depth = 10;
        let findings = analyze(&parsed, &cfg);
        assert!(findings.iter().any(|f| f.rule_id == "heuristic.depth_exceeded"));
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
        assert!(!findings.iter().any(|f| f.rule_id == "heuristic.depth_exceeded"));
    }

    // ─── 内容启发式 ───────────────────────────────────────────────────

    #[test]
    fn high_entropy_is_detected() {
        let cfg = ScanConfig::default();
        // 随机字节有高熵
        let random: String = (0..256).map(|i| char::from((i % 256) as u8)).collect();
        let parsed = make_parsed(vec![("data", &random)]);
        let findings = analyze(&parsed, &cfg);
        assert!(findings.iter().any(|f| f.rule_id == "heuristic.high_entropy"));
    }

    #[test]
    fn normal_text_has_low_entropy() {
        let cfg = ScanConfig::default();
        let text = "This is a normal clinical document with regular English text.";
        let parsed = make_parsed(vec![("note", text)]);
        let findings = analyze(&parsed, &cfg);
        assert!(!findings.iter().any(|f| f.rule_id == "heuristic.high_entropy"));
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

    // ─── 工具函数 ─────────────────────────────────────────────────────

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
