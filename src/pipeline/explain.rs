//! Verdict explainability (direction C2).
//!
//! The engine's positioning is transparency, but a ScanReport answered
//! "malicious, 0.87" without saying WHY: which findings drove the score,
//! what the exception list pardoned, which layers ran without a hit and
//! which never ran. This module derives that trace from the same data
//! `verdict::decide` already computes — dedup, weights, thresholds — so
//! the explanation cannot disagree with the verdict.

use serde::{Deserialize, Serialize};

use crate::config::ScanConfig;
use crate::pipeline::verdict::{self, Severity};
use crate::pipeline::{Engine, Finding, Verdict};

/// Weight of one severity class in the fusion (mirrors `verdict::fuse`).
fn severity_weight(severity: Severity) -> f32 {
    match severity {
        Severity::Info => 0.1,
        Severity::Warn => 0.4,
        Severity::Critical => 1.0,
    }
}

/// One finding that contributed to the fused score.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContributingFinding {
    pub engine: Engine,
    pub rule_id: String,
    pub severity: Severity,
    /// Fusion weight of this finding (0.1 / 0.4 / 1.0).
    pub weight: f32,
    /// How many raw findings deduplicated into this one (views of the
    /// same rule across decoded layers count once).
    pub occurrences: usize,
    /// Source tier when this finding came from a rule (D1): curated /
    /// distributed / imported / local. Findings from other engines carry
    /// the engine name instead.
    pub source: String,
}

/// A finding downgraded by the exception prefixes — what was pardoned.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuppressedFinding {
    pub rule_id: String,
    /// The prefix that matched.
    pub prefix: String,
}

/// The fusion arithmetic that produced the score.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FusionTrace {
    /// Score after probabilistic-OR over deduplicated evidence.
    pub score: f32,
    pub suspect_threshold: f32,
    pub block_threshold: f32,
    /// A Critical short-circuited the fusion (score forced to 1.0).
    pub critical_short_circuit: bool,
    /// Findings before dedup.
    pub raw_findings: usize,
    /// Distinct (engine, rule_id) pairs after dedup.
    pub distinct_evidence: usize,
}

/// Outcome of one detection layer for this scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerOutcome {
    pub layer: String,
    pub status: LayerStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum LayerStatus {
    /// Ran; produced the listed number of findings.
    RanNoHit,
    RanHit {
        findings: usize,
    },
    /// Disabled by configuration (`<flag>` names the switch).
    Off {
        flag: String,
    },
}

/// The final action mapping and shadow handling.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionTrace {
    pub verdict: Verdict,
    pub action: crate::pipeline::Action,
    pub shadowed: bool,
}

/// Compact explanation digest for the SIEM export (V2): layer statuses
/// plus the evidence that drove the score, with weights. Deliberately
/// small — SIEM lines are per-event, not per-scan-report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiemDigest {
    /// "layer:status" pairs, e.g. "rules:ran_hit=2".
    pub layers: Vec<String>,
    /// Top contributing rule ids with weights, heaviest first, capped.
    pub evidence: Vec<String>,
    /// Whether a Critical short-circuited the fusion.
    pub critical_short_circuit: bool,
    /// What the exception list pardoned (rule ids).
    pub suppressed: Vec<String>,
    /// F1: coverage vector in compact form, capped for SIEM line length.
    #[serde(default)]
    pub coverage: Vec<String>,
    /// X2: per-stage timing summary ("rules:12ms|parser:3ms|…").
    #[serde(default)]
    pub timings: String,
}

impl VerdictExplanation {
    /// Derive the SIEM digest (top-4 evidence by weight).
    pub fn siem_digest(&self) -> SiemDigest {
        let mut evidence: Vec<(f32, String)> = self
            .contributing
            .iter()
            .map(|c| (c.weight, format!("{}={:.1}", c.rule_id, c.weight)))
            .collect();
        evidence.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        SiemDigest {
            layers: self
                .layers
                .iter()
                .map(|l| match &l.status {
                    LayerStatus::RanNoHit => format!("{}:ran_no_hit", l.layer),
                    LayerStatus::RanHit { findings } => format!("{}:ran_hit={}", l.layer, findings),
                    LayerStatus::Off { flag } => format!("{}:off({})", l.layer, flag),
                })
                .collect(),
            evidence: evidence.into_iter().take(4).map(|(_, e)| e).collect(),
            critical_short_circuit: self.fusion.critical_short_circuit,
            suppressed: self
                .suppressed
                .iter()
                .map(|s| s.rule_id.clone())
                .take(4)
                .collect(),
            coverage: self.coverage_compact.iter().take(6).cloned().collect(),
            timings: self
                .stage_timings
                .iter()
                .map(|(s, ms)| format!("{s}:{ms}ms"))
                .collect::<Vec<_>>()
                .join("|"),
        }
    }
}

/// The complete explanation attached to a ScanReport.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerdictExplanation {
    /// Evidence that drove the score, in document order.
    pub contributing: Vec<ContributingFinding>,
    /// Evidence the exception list pardoned (downgraded to Info).
    pub suppressed: Vec<SuppressedFinding>,
    pub fusion: FusionTrace,
    pub layers: Vec<LayerOutcome>,
    pub action: ActionTrace,
    /// F1: compact coverage strings for the SIEM digest.
    #[serde(default)]
    pub coverage_compact: Vec<String>,
    /// X2: per-stage wall-clock timings (milliseconds) — the operator's
    /// answer to "where does my scan time go?"
    #[serde(default)]
    pub stage_timings: Vec<(String, u64)>,
}

impl VerdictExplanation {
    /// Derive the explanation for a finding set that has ALREADY been
    /// through `decide` (exceptions applied). `raw_count` is the number of
    /// findings before dedup — pass the same slice's length when the
    /// caller has not deduplicated separately.
    pub fn derive(
        findings: &[Finding],
        raw_count: usize,
        cfg: &ScanConfig,
        verdict_value: Verdict,
        action: crate::pipeline::Action,
        shadowed: bool,
    ) -> Self {
        // Dedup the same way fuse does, recording occurrence counts.
        let mut seen: std::collections::HashMap<(Engine, String), ContributingFinding> =
            std::collections::HashMap::new();
        let mut order: Vec<(Engine, String)> = Vec::new();
        for f in findings {
            let key = (f.engine, f.rule_id.clone());
            match seen.get_mut(&key) {
                Some(entry) => entry.occurrences += 1,
                None => {
                    order.push((f.engine, f.rule_id.clone()));
                    seen.insert(
                        key,
                        ContributingFinding {
                            engine: f.engine,
                            rule_id: f.rule_id.clone(),
                            severity: f.severity,
                            weight: severity_weight(f.severity),
                            occurrences: 1,
                            // D1: rule findings carry their trust tier in
                            // the message ([imported/observe] etc.); other
                            // engines report the engine name.
                            source: f.engine.as_str().to_string(),
                        },
                    );
                }
            }
        }
        let contributing: Vec<ContributingFinding> = order
            .into_iter()
            .map(|k| seen.remove(&k).expect("inserted above"))
            .collect();

        // What did the exception list pardon? Re-derive by matching the
        // configured prefixes against the (already downgraded) findings:
        // a suppressed finding now carries Info severity but its rule id
        // still matches the prefix.
        let suppressed = findings
            .iter()
            .filter(|f| f.severity == Severity::Info)
            .filter_map(|f| {
                cfg.exception_rule_prefixes
                    .iter()
                    .find(|p| f.rule_id.starts_with(p.as_str()))
                    .map(|p| SuppressedFinding {
                        rule_id: f.rule_id.clone(),
                        prefix: p.clone(),
                    })
            })
            .collect();

        let has_critical = findings.iter().any(|f| f.severity == Severity::Critical);
        let (_, score) = verdict::fuse(findings, cfg);
        let fusion = FusionTrace {
            score,
            suspect_threshold: cfg.suspect_threshold,
            block_threshold: cfg.block_threshold,
            critical_short_circuit: has_critical,
            raw_findings: raw_count,
            distinct_evidence: contributing.len(),
        };

        VerdictExplanation {
            contributing,
            suppressed,
            fusion,
            layers: Vec::new(), // filled by the caller, which knows the switches
            action: ActionTrace {
                verdict: verdict_value,
                action,
                shadowed,
            },
            coverage_compact: Vec::new(), // F1: filled by the caller
            stage_timings: Vec::new(),    // X2: filled by the caller
        }
    }

    /// Layer outcomes derived from the configuration switches and the
    /// finding engines that actually fired.
    pub fn with_layers(mut self, cfg: &ScanConfig, findings: &[Finding]) -> Self {
        let hit = |e: Engine| findings.iter().filter(|f| f.engine == e).count();
        let mut layers = Vec::new();
        let mut push = |layer: &str, on: bool, flag: &str, n: usize| {
            layers.push(LayerOutcome {
                layer: layer.to_string(),
                status: if !on {
                    LayerStatus::Off {
                        flag: flag.to_string(),
                    }
                } else if n == 0 {
                    LayerStatus::RanNoHit
                } else {
                    LayerStatus::RanHit { findings: n }
                },
            });
        };
        push(
            "precheck",
            cfg.precheck_enabled,
            "scan.precheck_enabled",
            hit(Engine::Precheck),
        );
        push("parser", true, "", hit(Engine::Parser));
        push(
            "rules",
            cfg.rules_enabled,
            "scan.rules_enabled",
            hit(Engine::Rule),
        );
        push(
            "decoder",
            cfg.decode_enabled,
            "scan.decode_enabled",
            hit(Engine::Decoder),
        );
        push("ai", cfg.ai_enabled, "scan.ai_enabled", hit(Engine::Ai));
        // L3 layers (sandbox/llm) are governed by the LlmConfig/SandboxConfig
        // the deep path carries, not by ScanConfig — the deep path appends
        // them itself.
        self.layers = layers;
        self
    }
}
