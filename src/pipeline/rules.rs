//! Stage 4 — Rule matching (L1).
//!
//! Two backends:
//!
//! * **yara-x** — the real engine. Loads every `*.yar` file from the rules
//!   directory, matches on raw bytes. This is the default after
//!   [`init_global`] is called. Supports hot reload via [`reload_global`].
//! * **Built-in** — a small set of static signatures used as a fallback
//!   when no corpus is loaded, so the pipeline still has an L1 layer in
//!   tests and minimal deployments.
//!
//! Matching is always on raw bytes, so rules fire even when the parser
//! could not handle the payload.

use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};

use crate::pipeline::{Engine, Finding, Severity};
use crate::{Error, Result};

/// A compiled set of YARA rules.
pub struct RuleEngine {
    rules: yara_x::Rules,
    /// Number of compiled rules, for the status endpoint.
    rule_count: usize,
    /// Contributing files, for diagnostics.
    sources: Vec<PathBuf>,
}

impl RuleEngine {
    /// Load and compile every `*.yar` file in `dir`.
    ///
    /// # Errors
    /// Returns an error when the directory cannot be read, contains no
    /// rules, or any rule fails to compile. A corpus that fails to compile
    /// is a deployment error — the caller decides whether to fail startup
    /// or fall back to the built-in set.
    pub fn from_dir(dir: &Path) -> Result<Self> {
        Self::from_dirs(&[dir])
    }

    /// Load and compile every `*.yar` file from multiple directories.
    ///
    /// This is useful when rules are split across the built-in `rules/`
    /// directory and an external signatures repository.
    ///
    /// # Errors
    /// Returns an error when no `.yar` files are found in any directory,
    /// or any rule fails to compile. Individual directory read failures
    /// are logged and skipped — a missing external signatures directory
    /// should not prevent the engine from starting.
    pub fn from_dirs(dirs: &[&Path]) -> Result<Self> {
        let mut entries: Vec<PathBuf> = Vec::new();

        // Recursively collect all .yar files from each directory.
        for dir in dirs {
            if !dir.exists() {
                tracing::warn!(
                    dir = %dir.display(),
                    "rules directory does not exist, skipping"
                );
                continue;
            }
            if let Err(err) = collect_yar_files(dir, &mut entries) {
                tracing::warn!(
                    dir = %dir.display(),
                    error = %err,
                    "failed to read rules directory, skipping"
                );
                continue;
            }
        }

        // Deterministic sort so compilation errors are reproducible.
        entries.sort();

        if entries.is_empty() {
            return Err(Error::Other(anyhow::anyhow!(
                "no .yar files found in any of the specified directories"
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
                    "rule compilation failed for {}: {e}",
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

    /// Scan raw bytes, returning one [`Finding`] per matching rule.
    pub fn scan(&self, body: &[u8]) -> Vec<Finding> {
        let mut scanner = yara_x::Scanner::new(&self.rules);

        let results = match scanner.scan(body) {
            Ok(results) => results,
            Err(err) => {
                // Scan error must not fail open — report as a finding
                // and let the verdict stage decide.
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

/// Recursively collect all `.yar` files from a directory tree.
fn collect_yar_files(dir: &Path, entries: &mut Vec<PathBuf>) -> Result<()> {
    let read_dir = std::fs::read_dir(dir).map_err(|e| {
        Error::Other(anyhow::anyhow!(
            "cannot read rules directory {}: {e}",
            dir.display()
        ))
    })?;

    for entry in read_dir {
        let entry = entry.map_err(|e| {
            Error::Other(anyhow::anyhow!(
                "cannot read directory entry in {}: {e}",
                dir.display()
            ))
        })?;
        let path = entry.path();

        if path.is_dir() {
            // Skip the "imported" directory — it contains third-party rules
            // that may not be compatible with yara-x.
            if path.file_name().is_some_and(|n| n == "imported") {
                continue;
            }
            collect_yar_files(&path, entries)?;
        } else if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("yar"))
        {
            entries.push(path);
        }
    }

    Ok(())
}

/// Read `meta.severity`, defaulting to `warn` when missing or unrecognized.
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

/// Read `meta.description` as the finding message.
fn description_of(rule: &yara_x::Rule) -> Option<String> {
    rule.metadata().find_map(|(identifier, value)| match value {
        yara_x::MetaValue::String(s) if identifier == "description" => Some(s.to_owned()),
        _ => None,
    })
}

// ---------------------------------------------------------------------------
// Global engine
// ---------------------------------------------------------------------------

/// Global rule engine. `RwLock` supports hot reload — call [`reload_global`]
/// to replace the engine at runtime without interrupting scan service.
static ENGINE: OnceLock<RwLock<Option<RuleEngine>>> = OnceLock::new();

fn engine_slot() -> &'static RwLock<Option<RuleEngine>> {
    ENGINE.get_or_init(|| RwLock::new(None))
}

/// Install the process-wide rule engine.
///
/// Returns an error if an engine is already installed. Use [`reload_global`]
/// to replace at runtime.
pub fn init_global(engine: RuleEngine) -> Result<()> {
    let slot = engine_slot();
    let mut guard = slot
        .write()
        .map_err(|_| Error::Other(anyhow::anyhow!("rule engine lock poisoned")))?;
    if guard.is_some() {
        return Err(Error::Other(anyhow::anyhow!(
            "rule engine already initialized"
        )));
    }
    *guard = Some(engine);
    Ok(())
}

/// Recompile rules from `dir` and replace the global engine.
///
/// On compilation failure the old engine is preserved unchanged — updates
/// must never weaken existing protection. Returns the new rule count.
pub fn reload_global(dir: &Path) -> Result<usize> {
    let new_engine = RuleEngine::from_dir(dir)?;
    let count = new_engine.rule_count();
    let slot = engine_slot();
    let mut guard = slot
        .write()
        .map_err(|_| Error::Other(anyhow::anyhow!("rule engine lock poisoned")))?;
    *guard = Some(new_engine);
    Ok(count)
}

/// Recompile rules from multiple directories and replace the global engine.
///
/// This is the preferred entry point when rules are split across the
/// built-in `rules/` directory and an external signatures repository.
///
/// On compilation failure the old engine is preserved unchanged — updates
/// must never weaken existing protection. Returns the new rule count.
pub fn reload_global_dirs(dirs: &[&Path]) -> Result<usize> {
    let new_engine = RuleEngine::from_dirs(dirs)?;
    let count = new_engine.rule_count();
    let slot = engine_slot();
    let mut guard = slot
        .write()
        .map_err(|_| Error::Other(anyhow::anyhow!("rule engine lock poisoned")))?;
    *guard = Some(new_engine);
    Ok(count)
}

/// Snapshot of the process-wide engine's rule count, if installed.
pub fn global_rule_count() -> Option<usize> {
    let slot = ENGINE.get()?;
    let guard = slot.read().ok()?;
    guard.as_ref().map(|e| e.rule_count())
}

/// Match all rules against `body`.
///
/// Uses the yara-x engine if installed, otherwise falls back to the built-in set.
pub fn match_all(body: &[u8]) -> Vec<Finding> {
    if let Some(slot) = ENGINE.get() {
        if let Ok(guard) = slot.read() {
            if let Some(engine) = guard.as_ref() {
                return engine.scan(body);
            }
        }
    }
    builtin_match(body)
}

/// Number of loaded rules. Exposed by the management API.
pub fn rule_count() -> usize {
    match global_rule_count() {
        Some(n) => n,
        None => BUILTIN_RULES.len(),
    }
}

/// Current active backend, for the status endpoint.
pub fn backend() -> &'static str {
    if ENGINE
        .get()
        .and_then(|s| s.read().ok())
        .map(|g| g.is_some())
        .unwrap_or(false)
    {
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
    /// Lowercase pattern; matching is case-insensitive.
    needle: &'static [u8],
    severity: Severity,
    message: &'static str,
}

/// Built-in rules. Deliberately small — the real corpus lives in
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
        message: "XInclude directive may fetch external content",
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
    Rule {
        id: "eicar.test_file",
        needle: b"x5o!p%@ap[4\\pzx54(p^)7cc)7}$eicar-standard-antivirus-test-file!$h+h*",
        severity: Severity::Critical,
        message: "EICAR standard antivirus test file",
    },
];

/// Match all built-in rules against `body`.
fn builtin_match(body: &[u8]) -> Vec<Finding> {
    // Lowercase once, not per rule.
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
        // No engine is installed in unit tests, so the fallback backend is active.
        assert_eq!(backend(), "builtin");
    }

    #[test]
    fn detects_eicar() {
        let hits =
            match_all(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        assert!(hits.iter().any(|f| f.rule_id == "eicar.test_file"));
    }

    #[test]
    fn from_dir_rejects_missing_directory() {
        assert!(RuleEngine::from_dir(Path::new("rules-does-not-exist")).is_err());
    }

    #[test]
    fn from_dir_loads_signatures_repo() {
        let engine = RuleEngine::from_dir(Path::new("./zephyr-scan-signatures/yara"))
            .expect("signatures repo rules should compile");
        assert!(engine.rule_count() > 0, "no rules compiled");
        assert!(!engine.sources().is_empty());
    }

    #[test]
    fn yara_engine_detects_script_tag() {
        let engine =
            RuleEngine::from_dir(Path::new("./zephyr-scan-signatures/yara/documents")).unwrap();
        let hits = engine.scan(b"<doc><script>alert(1)</script></doc>");
        assert!(
            hits.iter().any(|f| f.severity == Severity::Critical),
            "expected a critical finding, got {hits:?}"
        );
    }

    #[test]
    fn yara_engine_ignores_clean_payload() {
        let engine =
            RuleEngine::from_dir(Path::new("./zephyr-scan-signatures/yara/documents")).unwrap();
        let hits = engine.scan(b"<patient><name>Alice</name></patient>");
        assert!(hits.is_empty(), "unexpected findings: {hits:?}");
    }

    #[test]
    fn reload_replaces_engine() {
        let count = reload_global(Path::new("./zephyr-scan-signatures/yara"))
            .expect("reload should succeed");
        assert!(count > 0, "no rules compiled");
        // After reload the engine should still match known threats.
        let hits = match_all(b"<script>alert(1)</script>");
        assert!(!hits.is_empty(), "rules not matching after reload");
    }
}
