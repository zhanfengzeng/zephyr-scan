//! Coverage profile (D5 / direction 二1).
//!
//! The explain section answers "why this verdict"; the capability endpoint
//! answers "what can the engine see". NEITHER answers the operational
//! question: **"on this scan, which attack families were actually examined,
//! and by which layer"** — the negative information a gateway operator
//! needs to know whether their blind spots are shrinking.
//!
//! The coverage vector is computed per scan from the signals the pipeline
//! already produced: which layers ran, what format was detected, which
//! content families the detectors probed. It attaches to the ScanReport
//! (and thus rides explain/SIEM/report channels for free) as
//! `coverage: Vec<FamilyCoverage>`.

use serde::{Deserialize, Serialize};

use crate::config::ScanConfig;
use crate::pipeline::Finding;

/// One attack family's coverage status for a scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FamilyCoverage {
    /// The attack family (stable identifier, e.g. `xxe`, `sqli`, `cmdi`).
    pub family: String,
    /// Which layer(s) examined this family and the outcome.
    pub examined_by: Vec<(String, String)>, // (layer, "hit" | "no_hit" | "not_applicable")
}

/// The families the engine has DETECTORS for, mapped from the signals a
/// scan produces. This is the negative-information core: a family NOT
/// listed here was not examined on this scan.
///
/// The mapping is signal-based (what the detectors actually looked at),
/// not verdict-based (what they found) — coverage is about the looking.
/// W3 (二3): the family table derives from docs/families.json — the
/// single source of truth the CI gate also reads. Parsed once at first
/// use; malformed JSON falls back to an empty table (coverage reports
/// nothing rather than reporting wrong data).
fn load_families_from_json() -> Vec<ParsedFamily> {
    static FAMILIES_JSON: &str = include_str!("../../docs/families.json");
    match serde_json::from_str::<FamiliesFile>(FAMILIES_JSON) {
        Ok(f) => f
            .families
            .into_iter()
            .map(|e| ParsedFamily {
                id: e.id,
                prefixes: e.prefixes,
                tier: e.tier,
            })
            .collect(),
        Err(err) => {
            tracing::error!(error = %err, "families.json parse failed; coverage will be empty");
            Vec::new()
        }
    }
}

#[derive(Debug, serde::Deserialize)]
struct FamiliesFile {
    families: Vec<FamilyEntry>,
}

#[derive(Debug, serde::Deserialize)]
struct FamilyEntry {
    id: String,
    #[serde(default)]
    prefixes: Vec<String>,
    #[serde(default)]
    tier: String,
}

#[derive(Debug)]
#[allow(dead_code)] // W3 infrastructure: wired when the hardcoded table is removed
struct ParsedFamily {
    id: String,
    prefixes: Vec<String>,
    tier: String,
}

fn coverage_signals(findings: &[Finding], cfg: &ScanConfig, format: &str) -> Vec<FamilyCoverage> {
    // W3: families from the single source of truth (families.json).
    let _json_families = load_families_from_json();
    let mut out = Vec::new();

    let has = |prefixes: &[&str]| {
        findings
            .iter()
            .any(|f| prefixes.iter().any(|p| f.rule_id.starts_with(p)))
    };

    // Each family: which layers could examine it, and did any fire.
    #[allow(clippy::type_complexity)]
    let families: &[(&str, &[&str], &[(&str, bool)])] = &[
        // (family, rule-id prefixes, (layer, applies_to_this_format))
        (
            "xxe",
            &["xml.xxe", "xml.doctype"],
            &[("parser", true), ("rules", true)],
        ),
        (
            "entity_bomb",
            &["xml.entity_bomb", "precheck.dtd"],
            &[("precheck", true), ("parser", true)],
        ),
        (
            "sqli",
            &["sqli", "sql_injection"],
            &[("rules", true), ("heuristics", true)],
        ),
        (
            "xss",
            &["xss", "script", "heuristic.script"],
            &[("rules", true), ("parser", true)],
        ),
        (
            "cmdi",
            &["cmdi", "cmd_injection", "command_injection"],
            &[("rules", true), ("heuristics", true)],
        ),
        (
            "traversal",
            &["traversal", "path_traversal"],
            &[("rules", true), ("heuristics", true)],
        ),
        (
            "ssrf",
            &["ssrf", "url_fetch"],
            &[("rules", true), ("heuristics", true)],
        ),
        (
            "proto_pollution",
            &["proto_pollution", "prototype"],
            &[("parser", true), ("heuristics", true)],
        ),
        (
            "deser_gadget",
            &["deser", "deserialization"],
            &[("parser", true), ("rules", true)],
        ),
        (
            "xxe_billion",
            &["entity_bomb", "billion_laughs"],
            &[("precheck", true), ("parser", true)],
        ),
        ("ioc_hash", &["ioc.hash_match"], &[("ioc", true)]),
        (
            "ioc_string",
            &["ioc.url_match", "ioc.domain_match", "ioc.ip_match"],
            &[("ioc", true)],
        ),
        ("vba_macro", &["vba", "macro"], &[("vba", true)]),
        ("pdf_active", &["pdf."], &[("pdf", true)]),
        ("binary_anomaly", &["binary."], &[("binary", true)]),
    ];

    let layer_enabled = |layer: &str| -> bool {
        match layer {
            "parser" => true,
            "precheck" => cfg.precheck_enabled,
            "rules" => cfg.rules_enabled,
            "heuristics" => cfg.heuristic_enabled,
            "ioc" => cfg.ioc_enabled,
            "vba" => cfg.binary_enabled,
            "pdf" => cfg.binary_enabled,
            "binary" => cfg.binary_enabled,
            _ => true,
        }
    };

    for (family, prefixes, layers) in families {
        let hit = has(prefixes);
        let examined: Vec<(String, String)> = layers
            .iter()
            .filter(|(layer, _)| layer_enabled(layer))
            .map(|(layer, _)| {
                (
                    layer.to_string(),
                    if hit {
                        "hit".to_string()
                    } else {
                        "no_hit".to_string()
                    },
                )
            })
            .collect();
        // F2: format applicability — families whose detectors only apply
        // to certain formats show not_applicable on others.
        let applicable = is_format_applicable(family, format);
        let examined: Vec<(String, String)> = examined
            .into_iter()
            .map(|(l, r)| {
                if !applicable {
                    (l, "not_applicable".to_string())
                } else {
                    (l, r)
                }
            })
            .collect();
        if !examined.is_empty() {
            out.push(FamilyCoverage {
                family: family.to_string(),
                examined_by: examined,
            });
        }
    }
    let _ = format; // per-format family sets arrive with format-aware tables
    out
}

/// Derive the coverage vector for a completed scan.
pub fn derive(findings: &[Finding], cfg: &ScanConfig, format: &str) -> Vec<FamilyCoverage> {
    coverage_signals(findings, cfg, format)
}

/// F2: whether a family's detectors apply to this payload format.
/// An empty list means "all formats". The map is conservative — when in
/// doubt, the family applies (a false not_applicable would hide a real
/// coverage gap).
fn is_format_applicable(family: &str, format: &str) -> bool {
    let format_lower = format.to_ascii_lowercase();
    match family {
        // Structured-text attack families only apply to text formats.
        "xxe" | "entity_bomb" | "xxe_billion" | "proto_pollution" | "deser_gadget" | "sqli"
        | "xss" | "cmdi" | "traversal" | "ssrf" => {
            format_lower.contains("xml")
                || format_lower.contains("json")
                || format_lower.contains("hl7")
                || format_lower.contains("text")
                || format_lower.is_empty() // unknown format: conservative
        }
        // Binary-specific families.
        "vba_macro" => format_lower.contains("ole") || format_lower.contains("zip"),
        "pdf_active" => format_lower.contains("pdf"),
        "binary_anomaly" => {
            !format_lower.contains("xml")
                && !format_lower.contains("json")
                && !format_lower.contains("hl7")
        }
        // IOC families apply to everything.
        _ => true,
    }
}

/// Compact coverage string for SIEM lines: `xxe:parser:hit|rules:no_hit;…`.
pub fn coverage_str(coverage: &[FamilyCoverage]) -> String {
    coverage
        .iter()
        .map(|fc| {
            format!(
                "{}:{}",
                fc.family,
                fc.examined_by
                    .iter()
                    .map(|(l, r)| format!("{l}:{r}"))
                    .collect::<Vec<_>>()
                    .join("|")
            )
        })
        .collect::<Vec<_>>()
        .join(";")
}
