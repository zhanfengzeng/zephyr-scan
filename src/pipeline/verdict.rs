//! Stage 5 — Verdict fusion.
//!
//! Fuses findings from all engines into a single decision. The policy is
//! deliberately conservative: **fail-closed**. Anything not explicitly clean
//! blocks.

use serde::{Deserialize, Serialize};

use crate::config::ScanConfig;
use crate::pipeline::{Engine, Finding};

/// Severity of a single [`Finding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warn,
    Critical,
}

/// Final decision for a payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// No engine raised anything actionable.
    Clean,
    /// Something looked off, below the block threshold.
    Suspicious,
    /// Confirmed malicious — block.
    Malicious,
    /// The pipeline itself failed — block (fail-closed).
    Error,
}

/// Tiered disposition for a payload, derived from the verdict and policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Forward the payload (clean).
    Allow,
    /// Forward but record for review (suspicious, or shadowed threat).
    Monitor,
    /// Route to a quarantine sink (malicious, when configured to quarantine).
    Quarantine,
    /// Reject the payload (malicious, fail-closed).
    Block,
}

/// The full policy decision: verdict, confidence score, tiered action, and
/// whether shadow mode downgraded the action to record-only.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub verdict: Verdict,
    pub score: f32,
    pub action: Action,
    /// True when shadow mode suppressed enforcement (action recorded only).
    pub shadowed: bool,
    /// V5: when the score is near-block but under — a watch window.
    pub monitor_window_secs: Option<u64>,
}

/// Whether a finding came from an observe-tier rule (E5): the rule layer
/// marks such findings with `[imported/observe]` or `[unknown/observe]`
/// in the message. The fusion layer reads this to enforce the explicit
/// contract: observe evidence records, trusted evidence blocks.
fn is_observe_finding(f: &Finding) -> bool {
    f.message.contains("[imported/observe]") || f.message.contains("[unknown/observe]")
}

/// Apply the rule-id exception list: findings whose `rule_id` starts with any
/// configured prefix are downgraded to `Info` so a known false positive cannot
/// escalate the verdict. Returns the number of suppressed findings.
fn apply_exceptions(findings: &mut [Finding], cfg: &ScanConfig) -> usize {
    if cfg.exception_rule_prefixes.is_empty() {
        return 0;
    }
    let mut suppressed = 0;
    for f in findings.iter_mut() {
        let matched = cfg
            .exception_rule_prefixes
            .iter()
            .any(|prefix| f.rule_id.starts_with(prefix.as_str()));
        if matched && f.severity != Severity::Info {
            f.severity = Severity::Info;
            suppressed += 1;
        }
    }
    suppressed
}

/// Fuse findings into a verdict plus a confidence score using probabilistic OR
/// (independent-evidence fusion).
///
/// Each finding contributes a weight by severity; the combined score is
/// `1 - Π(1 - w_i)`, which saturates smoothly toward 1.0 as evidence
/// accumulates — unlike a linear sum, many weak findings cannot overshoot and
/// a single strong finding dominates. Critical findings short-circuit to
/// `malicious`.
pub fn fuse(findings: &[Finding], cfg: &ScanConfig) -> (Verdict, f32) {
    if findings.is_empty() {
        return (Verdict::Clean, 0.0);
    }

    // A single critical finding is decisive regardless of score — UNLESS
    // it carries the observe marker (E5): observe-tier evidence (imported
    // or unknown provenance rules) was already capped to Warn at the rule
    // layer, so a Critical here is from a TRUSTED tier.
    if findings
        .iter()
        .any(|f| f.severity == Severity::Critical && !is_observe_finding(f))
    {
        return (Verdict::Malicious, 1.0);
    }

    // Probabilistic OR over DEDUPLICATED evidence: one weight per distinct
    // (engine, rule_id). The decode layer legitimately produces the same
    // finding once per decoded view (raw -> base64 -> hex -> ...), and the
    // OR formula assumes independent evidence — without dedup, four views of
    // one Warn(0.4) compound to 0.87 and cross block_threshold, and sixteen
    // Info findings reach Malicious on their own. The rule count, not the
    // evidence, is what the score should measure.
    let mut seen: std::collections::HashSet<(Engine, String)> = std::collections::HashSet::new();
    let mut complement = 1.0f32;
    for f in findings {
        if !seen.insert((f.engine, f.rule_id.clone())) {
            continue;
        }
        let w = match f.severity {
            Severity::Info => 0.1,
            Severity::Warn => 0.4,
            Severity::Critical => 1.0,
        };
        complement *= 1.0 - w;
    }
    let score = 1.0 - complement;

    // E5 (explicit fusion contract): observe-tier evidence (imported /
    // unknown rules) can push the score but CANNOT cross the block
    // threshold on its own. If the score is above block_threshold but
    // ALL the evidence above suspect is observe-tier, the verdict is
    // Suspicious — the payload is recorded, not blocked. Only trusted
    // evidence reaching the threshold blocks.
    let has_trusted_evidence = findings.iter().any(|f| !is_observe_finding(f));
    let verdict = if score >= cfg.block_threshold && has_trusted_evidence {
        Verdict::Malicious
    } else if score >= cfg.block_threshold && !has_trusted_evidence {
        // Observe-only evidence above threshold: monitor, do not block.
        Verdict::Suspicious
    } else if score >= cfg.suspect_threshold {
        Verdict::Suspicious
    } else {
        Verdict::Clean
    };

    (verdict, score)
}

/// Full policy decision: apply exceptions, fuse, map to a tiered action, and
/// honor shadow mode (record-only, never block).
///
/// Exception suppression mutates the severities in `findings` (downgraded to
/// `Info`) so downstream consumers see the suppressed finding, not a phantom
/// hit.
pub fn decide(findings: &mut [Finding], cfg: &ScanConfig) -> Decision {
    apply_exceptions(findings, cfg);
    let (verdict, score) = fuse(findings, cfg);

    let action = match verdict {
        Verdict::Clean => Action::Allow,
        Verdict::Suspicious => Action::Monitor,
        Verdict::Malicious => match cfg.action_malicious {
            crate::config::ActionOnMalicious::Block => Action::Block,
            crate::config::ActionOnMalicious::Quarantine => Action::Quarantine,
        },
        Verdict::Error => Action::Block,
    };

    // Shadow mode: never enforce. A blocking/quarantine action is downgraded
    // to Monitor (record-only); Allow stays Allow.
    let (action, shadowed) = if cfg.shadow_mode {
        match action {
            Action::Allow => (Action::Allow, false),
            _ => (Action::Monitor, true),
        }
    } else {
        (action, false)
    };

    // V5: monitor window — score in the upper suspicious band triggers
    // an observation hint (allow now, escalate on repetition).
    let monitor_window = if score >= cfg.block_threshold * 0.75 && score < cfg.block_threshold {
        Some(7 * 24 * 3600)
    } else {
        None
    };

    Decision {
        verdict,
        score,
        action,
        shadowed,
        monitor_window_secs: monitor_window,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn warn(engine: Engine, rule: &str) -> Finding {
        Finding::new(engine, rule, Severity::Warn, "dup")
    }

    /// Negative (R6): the same rule seen once per decoded view must count
    /// ONCE. Four views of one Warn(0.4) used to compound to 0.87 and cross
    /// block_threshold; a genuinely blocked verdict needs distinct rules.
    #[test]
    fn repeated_views_do_not_compound() {
        let cfg = ScanConfig::default(); // block_threshold 0.8
        let findings = vec![
            warn(Engine::Decoder, "xml.xxe.doctype"),
            warn(Engine::Decoder, "xml.xxe.doctype"),
            warn(Engine::Decoder, "xml.xxe.doctype"),
            warn(Engine::Decoder, "xml.xxe.doctype"),
        ];
        let (verdict, score) = fuse(&findings, &cfg);
        assert_eq!(verdict, Verdict::Suspicious);
        assert!((score - 0.4).abs() < 1e-6, "one rule, one weight: {score}");
    }

    /// Positive (R6): distinct rules still compound — dedup must not flatten
    /// genuinely independent evidence.
    #[test]
    fn distinct_rules_still_compound() {
        let cfg = ScanConfig::default();
        let findings = vec![
            warn(Engine::Decoder, "rule.a"),
            warn(Engine::Decoder, "rule.b"),
            warn(Engine::Rule, "rule.c"),
        ];
        let (verdict, _) = fuse(&findings, &cfg);
        // 1 - 0.6^3 = 0.784 -> suspicious (under 0.8), but clearly above a
        // single warn; the assertion pins the non-flattening.
        assert_eq!(verdict, Verdict::Suspicious);
        let (_, one) = fuse(&[warn(Engine::Rule, "only")], &cfg);
        let (_, three) = fuse(&findings, &cfg);
        assert!(three > one + 0.3, "compound must grow with distinct rules");
    }

    /// Boundary (R6): the same rule id from DIFFERENT engines is distinct
    /// evidence (they are different detectors agreeing on the id).
    #[test]
    fn same_rule_different_engine_counts_twice() {
        let cfg = ScanConfig::default();
        let findings = vec![
            warn(Engine::Rule, "shared.id"),
            warn(Engine::Decoder, "shared.id"),
        ];
        let (_, score) = fuse(&findings, &cfg);
        assert!((score - 0.64).abs() < 1e-6, "two engines: {score}");
    }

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
        // Updated for view dedup (R6): escalation to Malicious needs six
        // DISTINCT rules. Six copies of one rule — what the decode layer
        // produces per view of the same payload — is one piece of evidence
        // and stays Suspicious (repeated_views_do_not_compound pins that).
        let cfg = ScanConfig::default();
        let findings: Vec<Finding> = (0..6)
            .map(|i| Finding::new(Engine::Rule, format!("rule.{i}"), Severity::Warn, "x"))
            .collect();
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

    // ── Policy: exceptions, shadow mode, tiered action (P1-4) ───────────

    /// Positive: shadow mode records a malicious verdict but never enforces —
    /// the action is Monitor (record-only), marked shadowed.
    #[test]
    fn shadow_mode_downgrades_block_to_monitor() {
        let cfg = ScanConfig {
            shadow_mode: true,
            ..Default::default()
        };
        let mut findings = vec![finding(Severity::Critical)];
        let d = decide(&mut findings, &cfg);
        assert_eq!(d.verdict, Verdict::Malicious, "verdict still computed");
        assert_eq!(d.action, Action::Monitor, "shadow mode must not block");
        assert!(d.shadowed);
    }

    /// Switch: with shadow mode off, a malicious payload blocks.
    #[test]
    fn shadow_off_blocks_malicious() {
        let cfg = ScanConfig {
            shadow_mode: false,
            ..Default::default()
        };
        let mut findings = vec![finding(Severity::Critical)];
        let d = decide(&mut findings, &cfg);
        assert_eq!(d.action, Action::Block);
        assert!(!d.shadowed);
    }

    /// Shadow mode does not suppress an Allow (clean stays clean).
    #[test]
    fn shadow_mode_keeps_allow() {
        let cfg = ScanConfig {
            shadow_mode: true,
            ..Default::default()
        };
        let mut findings = vec![];
        let d = decide(&mut findings, &cfg);
        assert_eq!(d.action, Action::Allow);
        assert!(!d.shadowed);
    }

    /// Positive: an exception prefix downgrades a matching finding so it no
    /// longer blocks (FP suppression).
    #[test]
    fn exception_suppresses_matching_rule() {
        let cfg = ScanConfig {
            exception_rule_prefixes: vec!["test.rule".to_string()],
            ..Default::default()
        };
        let mut findings = vec![finding(Severity::Critical)];
        let d = decide(&mut findings, &cfg);
        // The critical finding is downgraded to Info → verdict no longer malicious.
        assert_eq!(
            d.verdict,
            Verdict::Clean,
            "exception should suppress the hit"
        );
        assert_eq!(d.action, Action::Allow);
        assert_eq!(findings[0].severity, Severity::Info);
    }

    /// Negative: a non-matching exception prefix leaves the finding intact.
    #[test]
    fn exception_does_not_affect_other_rules() {
        let cfg = ScanConfig {
            exception_rule_prefixes: vec!["other.rule".to_string()],
            ..Default::default()
        };
        let mut findings = vec![finding(Severity::Critical)];
        let d = decide(&mut findings, &cfg);
        assert_eq!(d.verdict, Verdict::Malicious);
        assert_eq!(d.action, Action::Block);
    }

    /// Tiered action: quarantine policy maps malicious → Quarantine.
    #[test]
    fn quarantine_action_for_malicious() {
        let cfg = ScanConfig {
            action_malicious: crate::config::ActionOnMalicious::Quarantine,
            ..Default::default()
        };
        let mut findings = vec![finding(Severity::Critical)];
        let d = decide(&mut findings, &cfg);
        assert_eq!(d.action, Action::Quarantine);
    }

    /// Tiered action: suspicious → Monitor.
    #[test]
    fn suspicious_maps_to_monitor() {
        let cfg = ScanConfig::default();
        let mut findings = vec![finding(Severity::Warn)];
        let d = decide(&mut findings, &cfg);
        assert_eq!(d.action, Action::Monitor);
    }

    /// Confidence fusion: many weak findings saturate smoothly (probabilistic
    /// OR) rather than overshooting a linear sum.
    #[test]
    fn probabilistic_or_saturates() {
        let cfg = ScanConfig::default();
        // 3 info findings: 1 - 0.9^3 = 0.271 < 0.3 (suspect) → clean.
        // Distinct rule ids: identical findings dedup to one weight (R6).
        let infos = |n: usize| -> Vec<Finding> {
            (0..n)
                .map(|i| Finding::new(Engine::Rule, format!("rule.{i}"), Severity::Info, "x"))
                .collect()
        };
        let (v, s) = fuse(&infos(3), &cfg);
        assert_eq!(v, Verdict::Clean);
        assert!((s - 0.271).abs() < 0.01, "score was {s}");
        // 6 info: 1 - 0.9^6 = 0.469 → suspicious (not malicious).
        let (v2, s2) = fuse(&infos(6), &cfg);
        assert_eq!(v2, Verdict::Suspicious);
        assert!((s2 - 0.469).abs() < 0.01, "score was {s2}");
    }

    /// Boundary: empty findings → Allow, not shadowed.
    #[test]
    fn empty_findings_allow() {
        let cfg = ScanConfig::default();
        let mut findings = vec![];
        let d = decide(&mut findings, &cfg);
        assert_eq!(d.action, Action::Allow);
        assert_eq!(d.verdict, Verdict::Clean);
        assert!(!d.shadowed);
    }
}
