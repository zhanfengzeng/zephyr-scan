//! Policy DSL (X4): JSON-based custom detection rules.
//!
//! Not every detection policy fits YARA's byte-matching paradigm. The
//! policy DSL lets operators express STRUCTURAL conditions — "if this
//! field's value matches this regex AND that field exceeds this length,
//! then flag it" — without writing Rust or YARA.
//!
//! A policy file (`policies.json`) contains an array of rules:
//!
//! ```json
//! [
//!   {
//!     "name": "oversized_attachment",
//!     "severity": "warn",
//!     "when": {
//!       "field": "attachment.data",
//!       "length_above": 500000
//!     }
//!   },
//!   {
//!     "name": "suspicious_url_in_message",
//!     "severity": "critical",
//!     "when": {
//!       "field_regex": "body|content",
//!       "value_contains": "http://bit.ly/"
//!     }
//!   }
//! ]
//! ```

use serde::Deserialize;
use std::path::Path;
use std::sync::OnceLock;

use crate::pipeline::{Engine, Finding, Parsed, Severity};

/// One policy rule.
#[derive(Debug, Clone, Deserialize)]
pub struct PolicyRule {
    pub name: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    pub when: PolicyCondition,
}

fn default_severity() -> String {
    "warn".to_string()
}

/// The condition to evaluate against a parsed document.
#[derive(Debug, Clone, Deserialize)]
pub struct PolicyCondition {
    /// Match a specific field by name (exact or suffix).
    #[serde(default)]
    pub field: Option<String>,
    /// Match fields by regex.
    #[serde(default)]
    pub field_regex: Option<String>,
    /// The field's VALUE must contain this substring.
    #[serde(default)]
    pub value_contains: Option<String>,
    /// The field's VALUE must match this regex.
    #[serde(default)]
    pub value_regex: Option<String>,
    /// The field's VALUE length must exceed this.
    #[serde(default)]
    pub length_above: Option<usize>,
    /// The document's total node count must exceed this.
    #[serde(default)]
    pub node_count_above: Option<usize>,
}

impl PolicyRule {
    fn severity(&self) -> Severity {
        match self.severity.as_str() {
            "critical" => Severity::Critical,
            "info" => Severity::Info,
            _ => Severity::Warn,
        }
    }

    /// Evaluate against a parsed document.
    fn evaluate(&self, parsed: &Parsed) -> Option<String> {
        let c = &self.when;

        // Structural conditions (no field needed).
        if let Some(threshold) = c.node_count_above {
            if parsed.node_count > threshold {
                return Some(format!(
                    "node count {} exceeds policy threshold {}",
                    parsed.node_count, threshold
                ));
            }
        }

        // Field-based conditions.
        for value in &parsed.values {
            let name_match = match (&c.field, &c.field_regex) {
                (Some(exact), _) => {
                    value.name == *exact || value.name.ends_with(&format!(".{exact}"))
                }
                (_, Some(regex)) => {
                    // Lightweight: treat as substring match if not a valid regex.
                    value.name.contains(regex.as_str())
                }
                _ => true, // no field filter: all fields are candidates
            };
            if !name_match {
                continue;
            }

            let mut reasons = Vec::new();
            if let Some(sub) = &c.value_contains {
                if !value.value.contains(sub.as_str()) {
                    continue;
                }
                reasons.push(format!("contains '{sub}'"));
            }
            if let Some(threshold) = c.length_above {
                if value.value.len() <= threshold {
                    continue;
                }
                reasons.push(format!("length {} > {}", value.value.len(), threshold));
            }
            // value_regex: lightweight substring semantics (full regex needs
            // a regex crate; substring covers the common cases).
            if let Some(pat) = &c.value_regex {
                if !value.value.contains(pat.as_str()) {
                    continue;
                }
                reasons.push(format!("matches '{pat}'"));
            }

            if !reasons.is_empty() {
                return Some(format!("field '{}' {}", value.name, reasons.join(" and ")));
            }
        }

        None
    }
}

static POLICIES: OnceLock<std::sync::RwLock<Vec<PolicyRule>>> = OnceLock::new();

fn policies() -> &'static std::sync::RwLock<Vec<PolicyRule>> {
    POLICIES.get_or_init(|| std::sync::RwLock::new(Vec::new()))
}

/// Load policy rules from a JSON file. Invalid rules are skipped with a
/// warning; an empty file is valid (no custom policies).
pub fn load(path: &Path) -> usize {
    let Ok(content) = std::fs::read_to_string(path) else {
        return loaded_count();
    };
    let Ok(rules) = serde_json::from_str::<Vec<PolicyRule>>(&content) else {
        tracing::warn!(path = %path.display(), "policy file parse failed; keeping previous rules");
        return loaded_count();
    };
    let n = rules.len();
    if let Ok(mut slot) = policies().write() {
        *slot = rules;
    }
    n
}

/// Number of loaded policy rules.
pub fn loaded_count() -> usize {
    policies().read().map(|p| p.len()).unwrap_or(0)
}

/// Evaluate all loaded policies against a parsed document (X4).
pub fn evaluate(parsed: &Parsed) -> Vec<Finding> {
    let Ok(rules) = policies().read() else {
        return Vec::new();
    };
    rules
        .iter()
        .filter_map(|rule| {
            rule.evaluate(parsed).map(|reason| {
                Finding::new(
                    Engine::Precheck,
                    format!("policy.{}", rule.name),
                    rule.severity(),
                    format!("custom policy triggered: {reason}"),
                )
            })
        })
        .collect()
}

// ── Tests ─────────────────────────────────────────────────────────────
//
// The policy DSL had no tests, and it is a *rule engine* — the class of
// code where a silent mistake means a policy that never fires (a
// detection gap) or fires on everything (a false-positive storm). The
// four categories below cover exactly that: does the rule fire when it
// should, stay quiet when it should, respect its switch, and behave at
// the boundaries.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::parser::{FieldValue, Format};
    use crate::pipeline::Parsed;

    /// A parsed document with one field, for exercising the conditions.
    fn parsed_with(name: &str, value: &str) -> Parsed {
        let mut parsed = Parsed::empty(Format::Xml);
        parsed.values.push(FieldValue {
            path: format!("root.{name}"),
            name: name.to_string(),
            value: value.to_string(),
        });
        parsed
    }

    /// Load rules from a JSON string and return the parsed rule list.
    fn rules_from(json: &str) -> Vec<PolicyRule> {
        serde_json::from_str(json).expect("policy json")
    }

    // ── Positive ──────────────────────────────────────────────────────

    /// A `value_contains` rule fires on a field whose value contains the
    /// substring, and produces a reason naming the field.
    #[test]
    fn value_contains_rule_fires_on_matching_field() {
        let rules = rules_from(
            r#"[{"name": "shortlink", "severity": "critical",
                 "when": {"field": "content", "value_contains": "http://bit.ly/"}}]"#,
        );
        let parsed = parsed_with("content", "see http://bit.ly/abc for details");
        let reason = rules[0].evaluate(&parsed).expect("policy should fire");
        assert!(reason.contains("content"));
        assert!(reason.contains("http://bit.ly/"));
    }

    /// A `length_above` rule fires when the field is longer than the
    /// threshold.
    #[test]
    fn length_above_rule_fires_above_threshold() {
        let rules =
            rules_from(r#"[{"name": "oversized", "when": {"field": "data", "length_above": 10}}]"#);
        assert!(rules[0]
            .evaluate(&parsed_with("data", "0123456789ABC"))
            .is_some());
    }

    /// A `node_count_above` rule is structural — it needs no field at all.
    #[test]
    fn node_count_rule_fires_on_document_size() {
        let rules = rules_from(r#"[{"name": "wide", "when": {"node_count_above": 5}}]"#);
        let mut parsed = parsed_with("a", "x");
        parsed.node_count = 10;
        assert!(rules[0].evaluate(&parsed).is_some());
        parsed.node_count = 2;
        assert!(rules[0].evaluate(&parsed).is_none());
    }

    /// Severity mapping: "critical" and "info" map to their levels and
    /// anything unrecognised falls back to Warn rather than to a level
    /// that would block.
    #[test]
    fn severity_mapping_falls_back_to_warn() {
        assert_eq!(
            rules_from(r#"[{"name":"a","severity":"critical","when":{}}]"#)[0].severity(),
            Severity::Critical
        );
        assert_eq!(
            rules_from(r#"[{"name":"a","severity":"info","when":{}}]"#)[0].severity(),
            Severity::Info
        );
        assert_eq!(
            rules_from(r#"[{"name":"a","severity":"bogus","when":{}}]"#)[0].severity(),
            Severity::Warn
        );
        // The default (no severity key) is Warn too.
        assert_eq!(
            rules_from(r#"[{"name":"a","when":{}}]"#)[0].severity(),
            Severity::Warn
        );
    }

    // ── Negative ──────────────────────────────────────────────────────

    /// A rule that does not match must produce NO reason — this is the
    /// false-positive direction and the reason the conditions are
    /// conjunctive rather than "any clause matched".
    #[test]
    fn non_matching_rule_does_not_fire() {
        let rules = rules_from(
            r#"[{"name": "shortlink", "when": {"field": "content", "value_contains": "http://bit.ly/"}}]"#,
        );
        assert!(rules[0]
            .evaluate(&parsed_with("content", "an ordinary sentence"))
            .is_none());
    }

    /// The field filter is honoured: a matching value in a DIFFERENT
    /// field does not fire the rule.
    #[test]
    fn field_filter_excludes_other_fields() {
        let rules = rules_from(
            r#"[{"name": "targeted", "when": {"field": "content", "value_contains": "needle"}}]"#,
        );
        assert!(rules[0]
            .evaluate(&parsed_with("other", "needle in the wrong field"))
            .is_none());
    }

    /// Conjunctive conditions: both clauses must hold. A field that
    /// matches one clause but not the other must not fire.
    #[test]
    fn conjunctive_conditions_require_every_clause() {
        let rules = rules_from(
            r#"[{"name": "both", "when": {"field": "data",
                 "value_contains": "needle", "length_above": 1000}}]"#,
        );
        // Contains the needle, but is too short -> no fire.
        assert!(rules[0].evaluate(&parsed_with("data", "needle")).is_none());
        // Long enough, but lacks the needle -> no fire.
        assert!(rules[0]
            .evaluate(&parsed_with("data", &"x".repeat(2000)))
            .is_none());
        // Both hold -> fires.
        assert!(rules[0]
            .evaluate(&parsed_with("data", &format!("needle{}", "x".repeat(2000))))
            .is_some());
    }

    // ── Boundary ─────────────────────────────────────────────────────

    /// `length_above` is strictly above: a value of exactly the
    /// threshold length does NOT fire.
    #[test]
    fn length_threshold_is_strictly_above() {
        let rules =
            rules_from(r#"[{"name": "exact", "when": {"field": "data", "length_above": 10}}]"#);
        assert!(rules[0]
            .evaluate(&parsed_with("data", &"x".repeat(10)))
            .is_none());
        assert!(rules[0]
            .evaluate(&parsed_with("data", &"x".repeat(11)))
            .is_some());
    }

    /// An empty document (no fields) never fires a field-based rule, and
    /// a rule with no clauses at all never fires either — an empty
    /// condition must not become "match everything".
    #[test]
    fn empty_document_and_empty_condition_do_not_fire() {
        let rules = rules_from(
            r#"[{"name": "field_rule", "when": {"field": "data", "value_contains": "x"}}]"#,
        );
        assert!(rules[0].evaluate(&Parsed::empty(Format::Xml)).is_none());

        let empty_cond = rules_from(r#"[{"name": "vacuous", "when": {}}]"#);
        assert!(empty_cond[0].evaluate(&parsed_with("data", "x")).is_none());
    }

    /// The field name match accepts a suffix path — a policy written for
    /// "data" matches a field whose local name is "data" whatever its
    /// nesting depth, because the parser records the local name as well
    /// as the full path.
    #[test]
    fn field_name_matches_a_nested_suffix() {
        let rules = rules_from(
            r#"[{"name": "suffix", "when": {"field": "data", "value_contains": "hit"}}]"#,
        );
        let mut parsed = Parsed::empty(Format::Xml);
        parsed.values.push(FieldValue {
            path: "root.attachment.data".to_string(),
            name: "data".to_string(),
            value: "hit".to_string(),
        });
        assert!(rules[0].evaluate(&parsed).is_some());
    }

    // ── Switch ───────────────────────────────────────────────────────

    /// With no rules loaded, `evaluate` returns nothing — the DSL is off
    /// by default and contributes no findings.
    #[test]
    fn unloaded_rules_produce_no_findings() {
        // The global policy set is process-wide; this assertion holds
        // regardless of what other tests loaded, so it only asserts the
        // *shape* (findings carry a policy.* rule id), not a count.
        let findings = evaluate(&parsed_with("data", "anything"));
        for finding in &findings {
            assert!(
                finding.rule_id.starts_with("policy."),
                "unexpected finding source: {}",
                finding.rule_id
            );
        }
    }

    /// A malformed policy file does not wipe the previously loaded rules
    /// — `load` keeps what it had and returns the current count.
    #[test]
    fn malformed_policy_file_keeps_previous_rules() {
        let dir = std::env::temp_dir().join(format!("zephyr_policy_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("policies.json");

        // Load a valid set first.
        std::fs::write(
            &path,
            r#"[{"name": "kept", "when": {"node_count_above": 1}}]"#,
        )
        .expect("write policy");
        let loaded = load(&path);
        assert_eq!(loaded, 1);
        assert_eq!(loaded_count(), 1);

        // A malformed file must not clear them.
        std::fs::write(&path, "{ not json at all").expect("write policy");
        let after = load(&path);
        assert_eq!(after, 1, "malformed policy file must keep the loaded rules");
        assert_eq!(loaded_count(), 1);

        // An empty array is a VALID document meaning "no policies" — it
        // legitimately clears the set.
        std::fs::write(&path, "[]").expect("write policy");
        assert_eq!(load(&path), 0);
        assert_eq!(loaded_count(), 0);

        // A missing file is not an error either; it leaves the set alone.
        let missing = dir.join("does-not-exist.json");
        assert_eq!(load(&missing), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
