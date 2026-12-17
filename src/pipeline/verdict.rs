//! Stage 5 — verdict fusion.
//!
//! Combines findings from every engine into one decision. The policy is
//! deliberately conservative: **fail closed**. Anything that is not explicitly
//! clean blocks.

use serde::{Deserialize, Serialize};

use crate::config::ScanConfig;
use crate::pipeline::Finding;

/// How serious a single [`Finding`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warn,
    Critical,
}

/// The final decision for a payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// No engine raised anything actionable.
    Clean,
    /// Something looked off but did not clear the block threshold.
    Suspicious,
    /// Confirmed malicious — block.
    Malicious,
    /// The pipeline itself failed — block (fail-closed).
    Error,
}

/// Fuse findings into a verdict plus a confidence score.
///
/// Scoring: each finding contributes a weight by severity, and the total is
/// clamped to `0.0..=1.0`. The resulting ladder is predictable:
///
/// | Findings | Score | Verdict (default thresholds) |
/// |---|---|---|
/// | 1 × info | 0.1 | clean |
/// | 3 × info | 0.3 | suspicious |
/// | 1 × warn | 0.4 | suspicious |
/// | 2 × warn | 0.8 | malicious |
/// | 1 × critical | 1.0 | malicious (short-circuit) |
pub fn fuse(findings: &[Finding], cfg: &ScanConfig) -> (Verdict, f32) {
    if findings.is_empty() {
        return (Verdict::Clean, 0.0);
    }

    // A single critical finding is decisive regardless of score.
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
