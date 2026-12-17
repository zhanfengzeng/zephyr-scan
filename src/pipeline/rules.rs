//! Stage 4 — rule matching (L1).
//!
//! Two backends:
//!
//! * **yara-x** — the real engine. Loads every `*.yar` file from the rules
//!   directory and matches against raw bytes. This is the default once
//!   [`init_global`] has been called.
//! * **built-in** — a small static signature set used as a fallback when no
//!   rule corpus is loaded, so the pipeline still has an L1 layer in tests
//!   and in minimal deployments.
//!
//! Matching is always against raw bytes, so rules fire even on payloads the
//! parser could not handle.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::pipeline::{Engine, Finding, Severity};
use crate::{Error, Result};

/// A compiled set of YARA rules.
pub struct RuleEngine {
    rules: yara_x::Rules,
    /// Number of rules compiled, for the status endpoint.
    rule_count: usize,
    /// Files that contributed, for diagnostics.
    sources: Vec<PathBuf>,
}

impl RuleEngine {
    /// Load and compile every `*.yar` file in `dir`.
    ///
    /// # Errors
    /// Returns an error if the directory cannot be read, contains no rules,
    /// or any rule fails to compile. A rule corpus that does not compile is a
    /// deployment error — the caller decides whether to fail startup or fall
    /// back to the built-in set.
    pub fn from_dir(dir: &Path) -> Result<Self> {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
            .map_err(|e| {
                Error::Other(anyhow::anyhow!(
                    "cannot read rules dir {}: {e}",
                    dir.display()
                ))
            })?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("yar"))
            })
            .collect();

        // Deterministic order so compile errors are reproducible.
        entries.sort();

        if entries.is_empty() {
            return Err(Error::Other(anyhow::anyhow!(
                "no .yar files found in {}",
                dir.display()
            )));
        }

        let mut compiler = yara_x::Compiler::new();
        let mut sources = Vec::new();

        for path in &entries {
            let source = std::fs::read_to_string(path).map_err(|e| {
                Error::Other(anyhow::anyhow!("cannot read {}: {e}", path.display()))
            })?;

            compiler.add_source(source.as_str()).map_err(|e| {
                Error::Other(anyhow::anyhow!(
                    "rule compile failed in {}: {e}",
                    path.display()
                ))
            })?;

            sources.push(path.clone());
        }

        let rules = compiler.build();
        let rule_count = rules.iter().count();

        Ok(Self {
            rules,
            rule_count,
            sources,
        })
    }

    /// Scan raw bytes and return one [`Finding`] per matching rule.
    pub fn scan(&self, body: &[u8]) -> Vec<Finding> {
        let mut scanner = yara_x::Scanner::new(&self.rules);

        let results = match scanner.scan(body) {
            Ok(results) => results,
            Err(err) => {
                // A scan error must not fail open — surface it as a finding
                // so the verdict stage can decide.
                return vec![Finding::new(
                    Engine::Rule,
                    "rules.scan_error",
                    Severity::Warn,
                    format!("rule scan failed: {err}"),
                )];
            }
        };

        results
            .matching_rules()
            .map(|rule| {
                let id = rule.identifier().to_owned();
                let severity = severity_of(&rule);
                let message = description_of(&rule).unwrap_or_else(|| format!("matched rule {id}"));
                Finding::new(Engine::Rule, id, severity, message)
            })
            .collect()
    }

    /// Number of compiled rules.
    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Files that contributed to this engine.
    pub fn sources(&self) -> &[PathBuf] {
        &self.sources
    }
}

/// Read `meta.severity`, defaulting to `warn` when absent or unrecognised.
fn severity_of(rule: &yara_x::Rule) -> Severity {
    let Some(value) = rule.metadata().find_map(|(identifier, value)| match value {
        yara_x::MetaValue::String(s) if identifier == "severity" => Some(s),
        _ => None,
    }) else {
        return Severity::Warn;
    };

    match value.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "warn" | "warning" => Severity::Warn,
        "info" => Severity::Info,
        _ => Severity::Warn,
    }
}

/// Read `meta.description` for the finding message.
fn description_of(rule: &yara_x::Rule) -> Option<String> {
    rule.metadata().find_map(|(identifier, value)| match value {
        yara_x::MetaValue::String(s) if identifier == "description" => Some(s.to_owned()),
        _ => None,
    })
}

// ---------------------------------------------------------------------------
// Global engine
// ---------------------------------------------------------------------------

static ENGINE: OnceLock<RuleEngine> = OnceLock::new();

/// Install the process-wide rule engine.
///
/// Returns an error if an engine is already installed.
pub fn init_global(engine: RuleEngine) -> Result<()> {
    ENGINE
        .set(engine)
        .map_err(|_| Error::Other(anyhow::anyhow!("rule engine already initialized")))
}

/// The process-wide engine, if one has been installed.
pub fn global() -> Option<&'static RuleEngine> {
    ENGINE.get()
}

/// Match every rule against `body`.
///
/// Uses the yara-x engine when one is installed, otherwise falls back to the
/// built-in signature set.
pub fn match_all(body: &[u8]) -> Vec<Finding> {
    match ENGINE.get() {
        Some(engine) => engine.scan(body),
        None => builtin_match(body),
    }
}

/// Number of loaded rules. Surfaced by the management API.
pub fn rule_count() -> usize {
    match ENGINE.get() {
        Some(engine) => engine.rule_count(),
        None => BUILTIN_RULES.len(),
    }
}

/// Which backend is active, for the status endpoint.
pub fn backend() -> &'static str {
    if ENGINE.get().is_some() {
        "yara-x"
    } else {
        "builtin"
    }
}

// ---------------------------------------------------------------------------
// Built-in fallback
// ---------------------------------------------------------------------------

/// A single byte-signature rule.
struct Rule {
    id: &'static str,
    /// Lowercased needle; matching is case-insensitive.
    needle: &'static [u8],
    severity: Severity,
    message: &'static str,
}

/// Built-in rules. Kept intentionally small — the real rule corpus lives in
/// `rules/*.yar` and is loaded by the yara-x backend.
static BUILTIN_RULES: &[Rule] = &[
    Rule {
        id: "xml.xxe.external_entity",
        needle: b"<!entity",
        severity: Severity::Critical,
        message: "XML entity declaration (possible XXE / entity expansion)",
    },
    Rule {
        id: "xml.xinclude.remote",
        needle: b"xi:include",
        severity: Severity::Warn,
        message: "XInclude directive may pull in external content",
    },
    Rule {
        id: "xml.xslt.script",
        needle: b"xsl:stylesheet",
        severity: Severity::Critical,
        message: "embedded XSLT stylesheet",
    },
    Rule {
        id: "active.javascript_uri",
        needle: b"javascript:",
        severity: Severity::Critical,
        message: "javascript: URI scheme in payload",
    },
    Rule {
        id: "active.script_tag",
        needle: b"<script",
        severity: Severity::Critical,
        message: "script element in payload",
    },
    Rule {
        id: "active.iframe_tag",
        needle: b"<iframe",
        severity: Severity::Warn,
        message: "iframe element in payload",
    },
    Rule {
        id: "hl7.command_injection",
        needle: b"$(",
        severity: Severity::Warn,
        message: "shell-style command substitution sequence",
    },
];

/// Match every built-in rule against `body`.
fn builtin_match(body: &[u8]) -> Vec<Finding> {
    // Lowercase once rather than per rule.
    let haystack: Vec<u8> = body.iter().map(|b| b.to_ascii_lowercase()).collect();

    BUILTIN_RULES
        .iter()
        .filter(|rule| contains(&haystack, rule.needle))
        .map(|rule| Finding::new(Engine::Rule, rule.id, rule.severity, rule.message))
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_payload_matches_nothing() {
        assert!(match_all(b"<patient><name>Alice</name></patient>").is_empty());
    }

    #[test]
    fn detects_script_tag_case_insensitively() {
        let hits = match_all(b"<SCRIPT>alert(1)</SCRIPT>");
        assert!(hits.iter().any(|f| f.rule_id == "active.script_tag"));
    }

    #[test]
    fn detects_entity_declaration() {
        let hits = match_all(b"<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]>");
        assert!(hits.iter().any(|f| f.rule_id == "xml.xxe.external_entity"));
    }

    #[test]
    fn rule_count_is_nonzero() {
        assert!(rule_count() > 0);
    }

    #[test]
    fn builtin_backend_without_engine() {
        // No engine is installed in unit tests, so the fallback is active.
        assert_eq!(backend(), "builtin");
    }

    #[test]
    fn from_dir_rejects_missing_directory() {
        assert!(RuleEngine::from_dir(Path::new("rules-does-not-exist")).is_err());
    }

    #[test]
    fn from_dir_loads_project_rules() {
        let engine =
            RuleEngine::from_dir(Path::new("rules")).expect("project rules should compile");
        assert!(engine.rule_count() > 0, "no rules compiled");
        assert!(!engine.sources().is_empty());
    }

    #[test]
    fn yara_engine_detects_script_tag() {
        let engine = RuleEngine::from_dir(Path::new("rules")).unwrap();
        let hits = engine.scan(b"<doc><script>alert(1)</script></doc>");
        assert!(
            hits.iter().any(|f| f.severity == Severity::Critical),
            "expected a critical finding, got {hits:?}"
        );
    }

    #[test]
    fn yara_engine_ignores_clean_payload() {
        let engine = RuleEngine::from_dir(Path::new("rules")).unwrap();
        let hits = engine.scan(b"<patient><name>Alice</name></patient>");
        assert!(hits.is_empty(), "unexpected findings: {hits:?}");
    }
}
