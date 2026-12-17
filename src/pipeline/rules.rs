//! Stage 4 — rule matching (L1).
//!
//! A minimal built-in signature engine. It exists so the pipeline has a
//! working L1 layer from day one; Phase 2 swaps the implementation for
//! `yara-x` while keeping [`match_all`]'s signature stable.
//!
//! Rules are matched against raw bytes, so they still fire on payloads the
//! parser could not handle.

use crate::pipeline::{Engine, Finding, Severity};

/// A single byte-signature rule.
struct Rule {
    id: &'static str,
    /// Lowercased needle; matching is case-insensitive.
    needle: &'static [u8],
    severity: Severity,
    message: &'static str,
}

/// Built-in rules. Kept intentionally small — the real rule corpus lives in
/// `rules/*.yar` and is loaded by the yara-x backend in Phase 2.
static RULES: &[Rule] = &[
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
pub fn match_all(body: &[u8]) -> Vec<Finding> {
    // Lowercase once rather than per rule.
    let haystack: Vec<u8> = body.iter().map(|b| b.to_ascii_lowercase()).collect();

    RULES
        .iter()
        .filter(|rule| contains(&haystack, rule.needle))
        .map(|rule| Finding::new(Engine::Rule, rule.id, rule.severity, rule.message))
        .collect()
}

/// Number of loaded rules. Surfaced by the management API.
pub fn rule_count() -> usize {
    RULES.len()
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
}
