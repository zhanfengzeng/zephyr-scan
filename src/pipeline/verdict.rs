//! 阶段 5 —— 判定融合。
//!
//! 将所有引擎的发现融合为一个决策。策略刻意保守：**故障关闭**。
//! 任何非明确 clean 的结果都拦截。

use serde::{Deserialize, Serialize};

use crate::config::ScanConfig;
use crate::pipeline::Finding;

/// 单条 [`Finding`] 的严重程度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warn,
    Critical,
}

/// 载荷的最终决策。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// 没有引擎上报任何可操作的发现。
    Clean,
    /// 有些可疑但未达到拦截阈值。
    Suspicious,
    /// 确认恶意 —— 拦截。
    Malicious,
    /// 管线自身出错 —— 拦截（故障关闭）。
    Error,
}

/// 将发现融合为判定加置信度分数。
///
/// 评分：每条发现按严重程度贡献权重，总和限制在 `0.0..=1.0`。
/// 结果阶梯可预测：
///
/// | 发现 | 分数 | 判定（默认阈值） |
/// |---|---|---|
/// | 1 × info | 0.1 | clean |
/// | 3 × info | 0.3 | suspicious |
/// | 1 × warn | 0.4 | suspicious |
/// | 2 × warn | 0.8 | malicious |
/// | 1 × critical | 1.0 | malicious（短路） |
pub fn fuse(findings: &[Finding], cfg: &ScanConfig) -> (Verdict, f32) {
    if findings.is_empty() {
        return (Verdict::Clean, 0.0);
    }

    // 单条 critical 发现具有决定性，无论分数如何。
    if findings.iter().any(|f| f.severity == Severity::Critical) {
        return (Verdict::Malicious, 1.0);
    }

    let raw: f32 = findings
        .iter()
        .map(|f| match f.severity {
            Severity::Info => 0.1,
            Severity::Warn => 0.4,
            Severity::Critical => 1.0,
        })
        .sum();

    let score = raw.min(1.0);

    let verdict = if score >= cfg.block_threshold {
        Verdict::Malicious
    } else if score >= cfg.suspect_threshold {
        Verdict::Suspicious
    } else {
        Verdict::Clean
    };

    (verdict, score)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::Engine;

    fn finding(severity: Severity) -> Finding {
        Finding::new(Engine::Rule, "test.rule", severity, "test")
    }

    #[test]
    fn no_findings_is_clean() {
        let cfg = ScanConfig::default();
        assert_eq!(fuse(&[], &cfg), (Verdict::Clean, 0.0));
    }

    #[test]
    fn critical_is_always_malicious() {
        let cfg = ScanConfig::default();
        let (verdict, score) = fuse(&[finding(Severity::Critical)], &cfg);
        assert_eq!(verdict, Verdict::Malicious);
        assert_eq!(score, 1.0);
    }

    #[test]
    fn single_warn_is_suspicious_not_blocking() {
        let cfg = ScanConfig::default();
        let (verdict, _) = fuse(&[finding(Severity::Warn)], &cfg);
        assert_eq!(verdict, Verdict::Suspicious);
    }

    #[test]
    fn repeated_warns_escalate_to_malicious() {
        let cfg = ScanConfig::default();
        let findings = vec![finding(Severity::Warn); 6];
        let (verdict, score) = fuse(&findings, &cfg);
        assert_eq!(verdict, Verdict::Malicious);
        assert!(score >= cfg.block_threshold);
    }

    #[test]
    fn info_only_stays_clean() {
        let cfg = ScanConfig::default();
        let (verdict, _) = fuse(&[finding(Severity::Info)], &cfg);
        assert_eq!(verdict, Verdict::Clean);
    }
}
