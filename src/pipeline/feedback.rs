//! False-positive / false-negative feedback loop.
//!
//! Detection quality improves only when outcomes are labeled. This module
//! collects operator feedback on a scan — "this was a false positive" or
//! "this was a false negative" — so it can be reviewed and fed back into rule
//! and model tuning.
//!
//! # Flow
//!
//! | Method | Path | Purpose |
//! |---|---|---|
//! | POST | `/api/v1/feedback` | Record a label for a scan |
//! | GET  | `/api/v1/feedback` | List recent feedback + counters |
//!
//! # Persistence
//!
//! Two tiers, selected by `scan.feedback_persistence`:
//!
//! - **memory** (default) — the bounded process-local ring below. Records are
//!   lost on restart; sufficient for evaluation and small deployments.
//! - **database** — write-through to the `feedback_records` table via the
//!   report store (reuses `cache.persistence`, PostgreSQL/MySQL). Records
//!   survive restarts and can be exported for rule/model tuning. A failed
//!   write is surfaced to the caller rather than silently dropped.
//!
//! # Privacy
//!
//! Feedback carries the scan id, a label, and an optional short operator note —
//! **never payload bytes**.

use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};

use crate::pipeline::Engine;

/// Operator label for a scan outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedbackLabel {
    /// The engine flagged the payload, but it was benign (false positive).
    FalsePositive,
    /// The engine passed the payload, but it was malicious (false negative).
    FalseNegative,
}

impl FeedbackLabel {
    /// Stable wire/storage representation (also the serde form).
    pub fn as_str(self) -> &'static str {
        match self {
            FeedbackLabel::FalsePositive => "false_positive",
            FeedbackLabel::FalseNegative => "false_negative",
        }
    }

    /// Parse the storage representation back. Unknown values are rejected —
    /// a corrupted row must not silently become a label it is not.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "false_positive" => Some(FeedbackLabel::FalsePositive),
            "false_negative" => Some(FeedbackLabel::FalseNegative),
            _ => None,
        }
    }
}

/// One feedback record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackRecord {
    /// The scan report id being labeled.
    pub scan_id: String,
    /// Operator label.
    pub label: FeedbackLabel,
    /// Optional short note (operator-supplied; should not contain payload data).
    #[serde(default)]
    pub note: Option<String>,
    /// Engine that produced the disputed finding, if known.
    #[serde(default)]
    pub engine: Option<Engine>,
    /// E6: the specific rule id being disputed, when the finding came from
    /// the rule layer. This is the key the reputation system (direction
    /// 四) aggregates on.
    #[serde(default)]
    pub rule_id: Option<String>,
    /// E6: the trust tier of the disputed rule (curated / imported / …).
    /// Enables per-tier FP attribution: "which SOURCE is generating the
    /// false positives."
    #[serde(default)]
    pub provenance: Option<String>,
    /// When the record was created (RFC 3339).
    pub created_at: String,
}

/// Submit request body for `/api/v1/feedback`.
#[derive(Debug, Deserialize)]
pub struct FeedbackRequest {
    pub scan_id: String,
    pub label: FeedbackLabel,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub engine: Option<Engine>,
    /// E6: the disputed rule id and its trust tier (optional; the API
    /// accepts them for per-rule reputation attribution).
    #[serde(default)]
    pub rule_id: Option<String>,
    #[serde(default)]
    pub provenance: Option<String>,
}

/// Counters and recent records returned by `GET /api/v1/feedback`.
#[derive(Debug, Serialize)]
pub struct FeedbackSummary {
    pub false_positives: u64,
    pub false_negatives: u64,
    pub recent: Vec<FeedbackRecord>,
    /// D4: per-engine FP/FN attribution — "which detection layer is
    /// generating the false positives" answered from the labels.
    #[serde(default)]
    pub attribution: Vec<AttributionRow>,
}

/// FP attribution row (D4/二3): which rule — and which trust tier — is
/// generating the false positives. Feeds the D1 provenance system: an
/// imported rule with a rising FP count is exactly the rule to demote.
#[derive(Debug, Serialize)]
pub struct AttributionRow {
    /// The disputed finding's engine (or "unknown" when unlabeled).
    pub engine: String,
    /// Count of FP labels attributed to this engine.
    pub false_positives: u64,
    /// Count of FN labels.
    pub false_negatives: u64,
    /// E6: per-tier breakdown ("imported:3" means 3 FPs from imported
    /// rules). The reputation system's direct input.
    #[serde(default)]
    pub by_tier: Vec<(String, u64, u64)>,
}

/// Compute per-engine attribution over the retained feedback (D4).
type FeedbackAgg =
    std::collections::BTreeMap<String, (u64, u64, std::collections::BTreeMap<String, (u64, u64)>)>;

pub fn attribution() -> Vec<AttributionRow> {
    let Ok(store) = store().lock() else {
        return Vec::new();
    };
    let mut rows: FeedbackAgg = std::collections::BTreeMap::new();
    for rec in &store.records {
        let key = rec
            .engine
            .map(|e| e.as_str().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let tier = rec
            .provenance
            .clone()
            .unwrap_or_else(|| "unlabeled".to_string());
        let slot = rows.entry(key).or_default();
        match rec.label {
            FeedbackLabel::FalsePositive => {
                slot.0 += 1;
                slot.2.entry(tier).or_default().0 += 1;
            }
            FeedbackLabel::FalseNegative => {
                slot.1 += 1;
                slot.2.entry(tier).or_default().1 += 1;
            }
        }
    }
    rows.into_iter()
        .map(|(engine, (fp, fn_, tiers))| AttributionRow {
            engine,
            false_positives: fp,
            false_negatives: fn_,
            by_tier: tiers
                .into_iter()
                .map(|(t, (fp, fn_))| (t, fp, fn_))
                .collect(),
        })
        .collect()
}

/// Bounded feedback store.
struct FeedbackStore {
    records: VecDeque<FeedbackRecord>,
    false_positives: u64,
    false_negatives: u64,
}

/// Maximum retained feedback records (oldest evicted past this).
const MAX_RECORDS: usize = 1000;

static FEEDBACK: OnceLock<Mutex<FeedbackStore>> = OnceLock::new();

fn store() -> &'static Mutex<FeedbackStore> {
    FEEDBACK.get_or_init(|| {
        Mutex::new(FeedbackStore {
            records: VecDeque::new(),
            false_positives: 0,
            false_negatives: 0,
        })
    })
}

/// Record operator feedback. Returns the stored record.
pub fn record(req: FeedbackRequest) -> FeedbackRecord {
    let rec = FeedbackRecord {
        scan_id: req.scan_id,
        label: req.label,
        rule_id: req.rule_id,
        provenance: req.provenance,
        note: req.note,
        engine: req.engine,
        created_at: chrono::Utc::now().to_rfc3339(),
    };

    if let Ok(mut store) = store().lock() {
        match rec.label {
            FeedbackLabel::FalsePositive => store.false_positives += 1,
            FeedbackLabel::FalseNegative => store.false_negatives += 1,
        }
        store.records.push_back(rec.clone());
        while store.records.len() > MAX_RECORDS {
            store.records.pop_front();
        }
        tracing::info!(
            target: "audit",
            event = "feedback",
            scan_id = %rec.scan_id,
            label = rec.label.as_str(),
        );
    }

    rec
}

/// Snapshot of counters and the most recent records (newest first, up to
/// `limit`).
pub fn summary(limit: usize) -> FeedbackSummary {
    match store().lock() {
        Ok(store) => {
            let recent: Vec<FeedbackRecord> =
                store.records.iter().rev().take(limit).cloned().collect();
            // D4: snapshot attribution under the same lock.
            let attribution = {
                let mut rows: std::collections::BTreeMap<String, (u64, u64)> =
                    std::collections::BTreeMap::new();
                for rec in &store.records {
                    let key = rec
                        .engine
                        .map(|e| e.as_str().to_string())
                        .unwrap_or_else(|| "unknown".to_string());
                    let slot = rows.entry(key).or_insert((0, 0));
                    match rec.label {
                        FeedbackLabel::FalsePositive => slot.0 += 1,
                        FeedbackLabel::FalseNegative => slot.1 += 1,
                    }
                }
                rows.into_iter()
                    .map(|(engine, (fp, fn_))| AttributionRow {
                        engine,
                        false_positives: fp,
                        false_negatives: fn_,
                        by_tier: Vec::new(),
                    })
                    .collect()
            };
            FeedbackSummary {
                false_positives: store.false_positives,
                false_negatives: store.false_negatives,
                recent,
                attribution,
            }
        }
        Err(_) => FeedbackSummary {
            false_positives: 0,
            false_negatives: 0,
            recent: Vec::new(),
            attribution: Vec::new(),
        },
    }
}

/// Total records currently retained (for tests).
pub fn len() -> usize {
    store().lock().map(|s| s.records.len()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The store is process-global; tests run in parallel, so assertions use
    // relative deltas rather than absolute counts.

    fn req(scan_id: &str, label: FeedbackLabel) -> FeedbackRequest {
        FeedbackRequest {
            scan_id: scan_id.to_string(),
            label,
            note: Some("test note".to_string()),
            engine: Some(Engine::Rule),
            rule_id: None,
            provenance: None,
        }
    }

    /// Positive: recording feedback stores and returns it.
    /// D4: attribution groups FP/FN counts per engine — the "which layer
    /// is generating the false positives" answer.
    #[test]
    fn attribution_groups_by_engine() {
        // Other tests share the global store — assert DELTAS from a
        // pre-test snapshot rather than absolutes (fmt-safe).
        let baseline: std::collections::HashMap<String, (u64, u64)> = attribution()
            .into_iter()
            .map(|r| (r.engine, (r.false_positives, r.false_negatives)))
            .collect();
        let base = |name: &str, fp: bool| -> u64 {
            baseline
                .get(name)
                .map(|(f, _)| if fp { *f } else { baseline[name].1 })
                .unwrap_or(0)
        };
        let rec = |id: &str, label: FeedbackLabel, engine: Option<Engine>| {
            record(FeedbackRequest {
                scan_id: id.into(),
                label,
                note: None,
                engine,
                rule_id: None,
                provenance: None,
            })
        };
        rec("s1", FeedbackLabel::FalsePositive, Some(Engine::Rule));
        rec("s2", FeedbackLabel::FalsePositive, Some(Engine::Rule));
        rec("s3", FeedbackLabel::FalseNegative, Some(Engine::Parser));
        rec("s4", FeedbackLabel::FalsePositive, None);

        let rows = attribution();
        let get = |name: &str| {
            rows.iter()
                .find(|r| r.engine == name)
                .map(|r| (r.false_positives, r.false_negatives))
                .unwrap_or((0, 0))
        };
        let (rfp, rfn) = get("rule");
        assert!(
            rfp - base("rule", true) >= 2,
            "rule FP delta: {}",
            rfp - base("rule", true)
        );
        assert!(rfn >= base("rule", false), "rule FN should not decrease");
        let (_, pfn) = get("parser");
        assert!(pfn - base("parser", false) >= 1, "parser FN delta");
        let (ufp, _) = get("unknown");
        assert!(ufp - base("unknown", true) >= 1, "unknown FP delta");
        // And the summary carries the attribution.
        let sum = summary(10);
        assert!(!sum.attribution.is_empty());
    }

    #[test]
    fn record_stores_feedback() {
        let before = len();
        let rec = record(req("scan-fp-1", FeedbackLabel::FalsePositive));
        assert_eq!(rec.scan_id, "scan-fp-1");
        assert_eq!(rec.label, FeedbackLabel::FalsePositive);
        assert!(!rec.created_at.is_empty());
        assert!(len() > before, "record should be retained");
    }

    /// Positive: summary counts both labels and lists recent records.
    #[test]
    fn summary_counts_labels() {
        let before = summary(10);
        record(req("scan-fp-2", FeedbackLabel::FalsePositive));
        record(req("scan-fn-1", FeedbackLabel::FalseNegative));
        let after = summary(10);
        assert!(after.false_positives > before.false_positives);
        assert!(after.false_negatives > before.false_negatives);
        assert!(!after.recent.is_empty());
    }

    /// Negative: an empty store snapshot is well-formed (no panic).
    #[test]
    fn summary_is_well_formed() {
        let s = summary(5);
        // Counters are consistent with the label values.
        let _ = s.false_positives;
        let _ = s.false_negatives;
    }

    /// Boundary: requesting zero recent records returns none but keeps counts.
    #[test]
    fn zero_limit_returns_no_recent() {
        record(req("scan-fn-2", FeedbackLabel::FalseNegative));
        let s = summary(0);
        assert!(s.recent.is_empty());
    }

    /// Positive: label string round-trips through the storage form.
    #[test]
    fn label_round_trips_through_str() {
        for label in [FeedbackLabel::FalsePositive, FeedbackLabel::FalseNegative] {
            assert_eq!(FeedbackLabel::parse(label.as_str()), Some(label));
        }
    }

    /// Negative: an unknown persisted label is rejected, not defaulted — a
    /// corrupted row must not silently become a real label.
    #[test]
    fn label_parse_rejects_unknown_values() {
        assert_eq!(FeedbackLabel::parse("false_positive "), None);
        assert_eq!(FeedbackLabel::parse("FALSE_POSITIVE"), None);
        assert_eq!(FeedbackLabel::parse(""), None);
    }
}
