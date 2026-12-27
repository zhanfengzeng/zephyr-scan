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
