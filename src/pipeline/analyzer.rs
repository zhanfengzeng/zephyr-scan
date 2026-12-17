//! Stage 3 — AI analysis (L2).
//!
//! Runs an ONNX classifier over the parsed payload. The model contract is
//! fixed (see `models/README.md`):
//!
//! | | |
//! |---|---|
//! | Input | `input_ids`, `int64`, shape `[batch, 512]` |
//! | Output | `malicious_prob`, `float32`, shape `[batch, 1]`, range `0..1` |
//!
//! A model that fails to load must **not** fail open — the pipeline records
//! the failure and the verdict stage treats it as a degraded signal.

use std::path::Path;
use std::sync::{Mutex, OnceLock};

use crate::pipeline::parser::Parsed;
use crate::pipeline::{Engine, Finding, Severity};
use crate::{Error, Result};

/// Fixed sequence length the model expects.
pub const MAX_TOKENS: usize = 512;

/// A loaded ONNX classifier.
///
/// `Session::run` requires `&mut self`, so the session sits behind a mutex —
/// the analyzer is shared across request handlers.
pub struct Analyzer {
    session: Mutex<ort::session::Session>,
    /// Probability at or above which the payload is flagged.
    threshold: f32,
}

impl Analyzer {
    /// Load a model from disk.
    ///
    /// # Errors
    /// Returns an error if the file is missing, unreadable, or not a valid
    /// ONNX model matching the expected contract.
    pub fn load(path: &Path, threshold: f32) -> Result<Self> {
        if !path.exists() {
            return Err(Error::Other(anyhow::anyhow!(
                "model file not found: {}",
                path.display()
            )));
        }

        let environment = ort::init()
            .with_name("zephyr-scan")
            .build()
            .map_err(|e| Error::Other(anyhow::anyhow!("ort environment init failed: {e}")))?;

        let session = ort::session::Session::builder(&environment)
            .map_err(|e| Error::Other(anyhow::anyhow!("ort session builder failed: {e}")))?
            .commit_from_file(path)
            .map_err(|e| {
                Error::Other(anyhow::anyhow!(
                    "failed to load model {}: {e}",
                    path.display()
                ))
            })?;

        Ok(Self {
            session: Mutex::new(session),
            threshold,
        })
    }

    /// Run inference over a parsed payload.
    ///
    /// Returns a single [`Finding`] when the malicious probability clears the
    /// threshold, or an empty vector otherwise.
    pub fn analyze(&self, parsed: &Parsed) -> Vec<Finding> {
        let tokens = tokenize(&parsed.text);

        let input = match ort::value::Tensor::from_array(([1usize, MAX_TOKENS], tokens.clone())) {
            Ok(t) => t,
            Err(err) => {
                return vec![Finding::new(
                    Engine::Ai,
                    "ai.input_error",
                    Severity::Warn,
                    format!("failed to build model input: {err}"),
                )];
            }
        };

        let mut session = match self.session.lock() {
            Ok(s) => s,
            Err(err) => {
                return vec![Finding::new(
                    Engine::Ai,
                    "ai.lock_error",
                    Severity::Warn,
                    format!("analyzer lock poisoned: {err}"),
                )];
            }
        };

        let outputs = match session.run(ort::inputs![input]) {
            Ok(o) => o,
            Err(err) => {
                // Inference failure must not fail open.
                return vec![Finding::new(
                    Engine::Ai,
                    "ai.inference_error",
                    Severity::Warn,
                    format!("model inference failed: {err}"),
                )];
            }
        };

        let Ok((_shape, data)) = outputs[0].try_extract_tensor::<f32>() else {
            return vec![Finding::new(
                Engine::Ai,
                "ai.output_error",
                Severity::Warn,
                "model output could not be read as float32",
            )];
        };

        let probability = data.first().copied().unwrap_or(0.0);

        if probability >= self.threshold {
            vec![Finding::new(
                Engine::Ai,
                "ai.classifier",
                Severity::Critical,
                format!("AI classifier flagged payload (p={probability:.3})"),
            )]
        } else {
            Vec::new()
        }
    }

    /// The configured decision threshold.
    pub fn threshold(&self) -> f32 {
        self.threshold
    }
}

/// Convert text into a fixed-length token-id vector.
///
/// This is a **byte-level** tokenizer: each byte becomes its numeric value,
/// padded with zeros and truncated to [`MAX_TOKENS`]. It exists so the
/// pipeline can be exercised before a real vocabulary is trained.
///
/// Phase 3.2 replaces this with the tokenizer that ships alongside the
/// trained model.
pub fn tokenize(text: &str) -> Vec<i64> {
    let mut tokens: Vec<i64> = text.bytes().take(MAX_TOKENS).map(i64::from).collect();
    tokens.resize(MAX_TOKENS, 0);
    tokens
}

// ---------------------------------------------------------------------------
// Global analyzer
// ---------------------------------------------------------------------------

static ANALYZER: OnceLock<Analyzer> = OnceLock::new();

/// Install the process-wide analyzer.
///
/// Returns an error if one is already installed.
pub fn init_global(analyzer: Analyzer) -> Result<()> {
    ANALYZER
        .set(analyzer)
        .map_err(|_| Error::Other(anyhow::anyhow!("analyzer already initialized")))
}

/// The process-wide analyzer, if one has been installed.
pub fn global() -> Option<&'static Analyzer> {
    ANALYZER.get()
}

/// Run AI analysis over a parsed payload.
///
/// Returns an empty vector when no model is loaded — the pipeline treats
/// that as "AI layer unavailable", not as "clean".
pub fn analyze(parsed: &Parsed) -> Vec<Finding> {
    match ANALYZER.get() {
        Some(analyzer) => analyzer.analyze(parsed),
        None => Vec::new(),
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

    fn parsed_with_text(text: &str) -> Parsed {
        Parsed {
            format: Format::Xml,
            fields: vec!["a".into()],
            node_count: 1,
            max_depth: 1,
            findings: Vec::new(),
            text: text.to_owned(),
            values: Vec::new(),
        }
    }

    #[test]
    fn tokenize_pads_to_fixed_length() {
        let tokens = tokenize("hello");
        assert_eq!(tokens.len(), MAX_TOKENS);
        assert_eq!(tokens[0], i64::from(b'h'));
        assert_eq!(tokens[4], i64::from(b'o'));
        assert_eq!(tokens[5], 0);
    }

    #[test]
    fn tokenize_truncates_long_input() {
        let long = "x".repeat(MAX_TOKENS * 2);
        let tokens = tokenize(&long);
        assert_eq!(tokens.len(), MAX_TOKENS);
    }

    #[test]
    fn tokenize_handles_empty_input() {
        let tokens = tokenize("");
        assert_eq!(tokens.len(), MAX_TOKENS);
        assert!(tokens.iter().all(|&t| t == 0));
    }

    #[test]
    fn load_rejects_missing_file() {
        let err = Analyzer::load(Path::new("models/does-not-exist.onnx"), 0.5);
        assert!(err.is_err());
    }

    #[test]
    fn analyze_without_model_returns_nothing() {
        // No analyzer is installed in unit tests.
        let parsed = parsed_with_text("hello");
        assert!(analyze(&parsed).is_empty());
    }

    #[test]
    fn placeholder_model_loads_and_runs() {
        let path = Path::new("models/zephyrscan-v1.onnx");
        if !path.exists() {
            // Placeholder model is generated by scripts/make_placeholder_model.py
            // and is gitignored; skip when absent.
            return;
        }

        let analyzer = Analyzer::load(path, 0.5).expect("placeholder model should load");
        assert_eq!(analyzer.threshold(), 0.5);

        // The placeholder computes sigmoid(mean(bytes)/1000). A payload of
        // high-valued bytes should clear a 0.5 threshold.
        let high = parsed_with_text(&"\u{00ff}".repeat(100));
        let findings = analyzer.analyze(&high);
        assert!(
            findings.iter().any(|f| f.rule_id == "ai.classifier"),
            "expected the classifier to fire, got {findings:?}"
        );
    }
}
