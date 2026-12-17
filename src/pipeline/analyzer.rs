//! Stage 3 — AI analysis (L2).
//!
//! This module is a **stub** until Phase 3 lands a trained ONNX model. The
//! seam is in place so the pipeline, config and verdict fusion do not change
//! when inference is wired in.
//!
//! Design constraints carried over from the brief:
//!
//! * Model size ≤ 100 MB, loaded once at startup and shared immutably.
//! * Inference must be sub-millisecond for typical payloads.
//! * A model that fails to load must **not** fail open — the pipeline records
//!   the failure and the verdict stage treats it as a degraded signal.

use crate::pipeline::parser::Parsed;
use crate::pipeline::{Engine, Finding, Severity};

/// Run AI analysis over a parsed payload.
///
/// Returns an empty vector while no model is loaded.
pub fn analyze(parsed: &Parsed) -> Vec<Finding> {
    // Phase 3: tokenize `parsed.fields` + extracted text, run the ONNX
    // classifier, and emit a Finding when the malicious probability clears
    // the configured threshold.
    let _ = parsed;
    Vec::new()
}

/// Placeholder for the loaded model handle.
///
/// Phase 3 replaces this with an `ort::Session` wrapped in `Arc`.
#[derive(Debug, Default)]
pub struct Analyzer {
    loaded: bool,
}

impl Analyzer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a model is currently resident.
    pub fn is_loaded(&self) -> bool {
        self.loaded
    }

    /// Load a model from disk.
    ///
    /// # Errors
    /// Always errors in the skeleton — no model ships with Phase 1.
    pub fn load(&mut self, _path: &std::path::Path) -> crate::Result<()> {
        Err(crate::Error::Other(anyhow::anyhow!(
            "AI model loading is not implemented until Phase 3"
        )))
    }
}

/// Emitted when AI analysis is enabled in config but no model is resident.
pub fn model_missing_finding() -> Finding {
    Finding::new(
        Engine::Ai,
        "ai.model_missing",
        Severity::Warn,
        "AI analysis is enabled but no model is loaded; running degraded",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::parser::Format;

    #[test]
    fn stub_returns_no_findings() {
        let parsed = Parsed {
            format: Format::Xml,
            fields: vec!["a".into()],
            node_count: 1,
            max_depth: 1,
            findings: Vec::new(),
            text: String::new(),
            values: Vec::new(),
        };
        assert!(analyze(&parsed).is_empty());
    }

    #[test]
    fn load_is_unimplemented() {
        let mut a = Analyzer::new();
        assert!(!a.is_loaded());
        assert!(a.load(std::path::Path::new("models/none.onnx")).is_err());
    }
}
