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
//! A model that fails to load **must not** fail open — the pipeline records
//! the failure and the verdict stage treats it as a degraded signal.
//!
//! # Fast Mode
//!
//! When `fast_mode` is enabled, the analyzer performs lightweight feature
//! extraction instead of full model inference. This provides:
//! - Entropy calculation
//! - Pattern density scoring
//! - Obfuscation detection
//!
//! Fast mode is useful for:
//! - Quick pre-screening before full model inference
//! - Environments where model loading is expensive
//! - High-throughput scenarios with latency requirements

use std::path::Path;
use std::sync::{Mutex, OnceLock};

use crate::pipeline::parser::Parsed;
use crate::pipeline::{Engine, Finding, Severity};
use crate::{Error, Result};

/// Fixed sequence length the model expects.
pub const MAX_TOKENS: usize = 512;

/// Fast-mode analysis result.
#[derive(Debug, Clone)]
pub struct FastModeResult {
    /// Anomaly score 0.0-1.0.
    pub score: f32,
    /// Reasons for the score.
    pub reasons: Vec<String>,
}

/// Perform fast-mode analysis without model inference.
///
/// Uses statistical features:
/// - Character entropy (high entropy = potential obfuscation)
/// - Pattern density (suspicious keyword concentration)
/// - Encoding indicators (longest base64-like run)
///
/// `entropy_threshold` is the same knob as L1.5 heuristic analysis
/// (`scan.heuristic_entropy_threshold`), so both layers judge obfuscation by
/// one consistent standard.
pub fn fast_analyze(text: &str, entropy_threshold: f32) -> FastModeResult {
    let mut score = 0.0f32;
    let mut reasons = Vec::new();

    if text.is_empty() {
        return FastModeResult {
            score: 0.0,
            reasons: vec![],
        };
    }

    // Lowercase once for pattern matching (avoid repeated allocation).
    let lower = text.to_lowercase();

    // 1. Entropy analysis
    let entropy = calculate_entropy(text);
    if entropy > entropy_threshold {
        score += 0.3;
        reasons.push(format!("high entropy ({:.2}) suggests obfuscation", entropy));
    }

    // 2. Suspicious pattern density. Patterns are lowercase literals and are
    // matched against the pre-lowercased text.
    let patterns = [
        "eval(", "exec(", "system(", "shell_exec",
        "cmd", "powershell", "base64_decode", "fromcharcode",
        "document.cookie", "innerhtml", "xmlhttprequest",
        "runtime.exec", "processbuilder", "wget ", "curl ",
        "chmod +x", "/dev/tcp/", "nc -e", "bash -i",
    ];

    let pattern_count: usize = patterns
        .iter()
        .filter(|p| lower.contains(*p))
        .count();

    if pattern_count >= 3 {
        score += 0.3;
        reasons.push(format!("{} suspicious patterns detected", pattern_count));
    } else if pattern_count >= 1 {
        score += 0.15;
        reasons.push(format!("{} suspicious pattern(s) detected", pattern_count));
    }

    // 3. Encoding indicators — detect long base64-like sequences. The signal
    // is the longest contiguous run of base64-alphabet characters, measured
    // on the raw bytes so padding (`=`) counts and case is irrelevant.
    let (_, longest_b64) = text.bytes().fold((0usize, 0usize), |(cur, max), b| {
        let is_b64 = b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=';
        let cur = if is_b64 { cur + 1 } else { 0 };
        (cur, max.max(cur))
    });
    if longest_b64 > 40 {
        score += 0.2;
        reasons.push("possible base64 encoding detected".to_string());
    }

    // 4. Obfuscation indicators
    let hex_escapes = text.matches("\\x").count() + text.matches("\\u00").count();
    if hex_escapes > 10 {
        score += 0.2;
        reasons.push("hex/unicode escape sequences detected".to_string());
    }

    // 5. Length anomaly (very short or very long)
    if text.len() < 20 {
        score += 0.1;
        reasons.push("unusually short content".to_string());
    } else if text.len() > 100_000 {
        score += 0.1;
        reasons.push("unusually long content".to_string());
    }

    FastModeResult {
        score: score.min(1.0),
        reasons,
    }
}

/// Calculate Shannon entropy of text.
fn calculate_entropy(text: &str) -> f32 {
    if text.is_empty() {
        return 0.0;
    }

    let mut freq = [0u32; 256];
    for byte in text.bytes() {
        freq[byte as usize] += 1;
    }

    let len = text.len() as f32;
    let mut entropy = 0.0f32;

    for &count in &freq {
        if count > 0 {
            let p = count as f32 / len;
            entropy -= p * p.log2();
        }
    }

    entropy
}

/// A loaded ONNX classifier.
///
/// `Session::run` needs `&mut self`, so the session is behind a mutex —
/// the analyzer is shared across request handlers.
pub struct Analyzer {
    session: Mutex<ort::session::Session>,
    /// Flag the payload when probability reaches or exceeds this value.
    threshold: f32,
}

impl Analyzer {
    /// Load a model from disk.
    ///
    /// # Errors
    /// Returns an error when the file is missing, unreadable, or not a valid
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
            .map_err(|e| Error::Other(anyhow::anyhow!("ONNX runtime init failed: {e}")))?;

        let session = ort::session::Session::builder(&environment)
            .map_err(|e| Error::Other(anyhow::anyhow!("session builder failed: {e}")))?
            .commit_from_file(path)
            .map_err(|e| Error::Other(anyhow::anyhow!("model load failed: {e}")))?;

        Ok(Self {
            session: Mutex::new(session),
            threshold,
        })
    }

    /// Run inference on the parsed payload.
    ///
    /// Returns a single [`Finding`] when the malicious probability reaches the
    /// threshold, otherwise an empty vec.
    pub fn analyze(&self, parsed: &Parsed) -> Vec<Finding> {
        let tokens = tokenize(&parsed.text);

        let input = match ort::value::Tensor::from_array(([1usize, MAX_TOKENS], tokens)) {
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

    /// Configured decision threshold.
    pub fn threshold(&self) -> f32 {
        self.threshold
    }
}

/// Convert text to a fixed-length token-id vector.
///
/// This is a **byte-level** tokenizer: each byte becomes its numeric value,
/// padded with zeros and truncated to [`MAX_TOKENS`]. It exists so the pipeline
/// can be exercised before a real vocabulary is trained.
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
/// Returns an error if already installed.
pub fn init_global(analyzer: Analyzer) -> Result<()> {
    ANALYZER
        .set(analyzer)
        .map_err(|_| Error::Other(anyhow::anyhow!("analyzer already initialized")))
}

/// Process-wide analyzer, if installed.
pub fn global() -> Option<&'static Analyzer> {
    ANALYZER.get()
}

/// Run AI analysis on the parsed payload.
///
/// Returns an empty vec when no model is loaded — the pipeline treats this
/// as "AI layer unavailable", not "clean".
pub fn analyze(parsed: &Parsed) -> Vec<Finding> {
    match ANALYZER.get() {
        Some(analyzer) => analyzer.analyze(parsed),
        None => Vec::new(),
    }
}

/// Emitted when AI analysis is enabled in config but no model was loaded.
pub fn model_missing_finding() -> Finding {
    Finding::new(
        Engine::Ai,
        "ai.model_missing",
        Severity::Warn,
        "AI analysis enabled but no model loaded; running degraded",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenize_truncates_and_pads() {
        let tokens = tokenize("hello");
        assert_eq!(tokens.len(), MAX_TOKENS);
        assert_eq!(tokens[0], b'h' as i64);
        assert_eq!(tokens[4], b'o' as i64);
        assert_eq!(tokens[5], 0);
    }

    #[test]
    fn tokenize_handles_empty() {
        let tokens = tokenize("");
        assert_eq!(tokens.len(), MAX_TOKENS);
        assert!(tokens.iter().all(|&t| t == 0));
    }

    #[test]
    fn fast_analyze_detects_obfuscation() {
        let result = fast_analyze("eval(atob('malicious code'))", 4.5);
        assert!(result.score > 0.0);
    }

    #[test]
    fn fast_analyze_clean_content() {
        let result = fast_analyze("Hello, this is a normal document.", 4.5);
        assert!(result.score < 0.3);
    }

    #[test]
    fn entropy_calculation() {
        // All same characters = low entropy
        let low = calculate_entropy("aaaaaaaaaa");
        assert!(low < 1.0);

        // Random-ish characters = higher entropy
        let high = calculate_entropy("a1b2c3d4e5");
        assert!(high > 2.0);
    }

    #[test]
    fn fast_mode_handles_empty() {
        let result = fast_analyze("", 4.5);
        assert_eq!(result.score, 0.0);
        assert!(result.reasons.is_empty());
    }

    #[test]
    fn load_missing_model_fails_closed() {
        let path = Path::new("does/not/exist.onnx");
        let result = Analyzer::load(path, 0.9);
        assert!(result.is_err());
    }

    #[test]
    fn fast_analyze_high_entropy_scores() {
        // Pseudo-random-looking blob should trigger the entropy signal.
        let blob: String = (0..2000u32)
            .map(|i| char::from(b'!' + ((i.wrapping_mul(2654435761)) % 90) as u8))
            .collect();
        let result = fast_analyze(&blob, 4.5);
        assert!(result.score > 0.0);
        assert!(result.reasons.iter().any(|r| r.contains("entropy")));
    }

    #[test]
    fn fast_analyze_respects_entropy_threshold() {
        // The entropy threshold parameter must gate the entropy signal:
        // a blob with entropy ~6.2 flags at 4.5 but stays silent at 8.0.
        let blob: String = (0..2000u32)
            .map(|i| char::from(b'!' + ((i.wrapping_mul(2654435761)) % 90) as u8))
            .collect();
        let strict = fast_analyze(&blob, 4.5);
        assert!(strict.reasons.iter().any(|r| r.contains("entropy")));

        let lenient = fast_analyze(&blob, 8.0);
        assert!(!lenient.reasons.iter().any(|r| r.contains("entropy")));
    }

    #[test]
    fn fast_analyze_detects_base64_in_middle_of_document() {
        // Regression: the longest base64 run must be detected even when the
        // document ends with a short alphanumeric run. A naive fold that
        // tracks only the trailing run would miss this payload.
        let blob = "QWxhZGRpbjpvcGVuIHNlc2FtZQ==".repeat(20); // 560 chars
        let text = format!("Normal document text. {blob} trailing v1");
        let result = fast_analyze(&text, 4.5);
        assert!(
            result.reasons.iter().any(|r| r.contains("base64")),
            "base64 payload in document middle must be detected, reasons: {:?}",
            result.reasons
        );
    }

    #[test]
    fn fast_analyze_ignores_short_alphanumeric_runs() {
        // Ordinary identifiers are short runs and must not trip the signal.
        let text = "The patient id is 12345 and the code is ABCD1234.";
        let result = fast_analyze(text, 4.5);
        assert!(!result.reasons.iter().any(|r| r.contains("base64")));
    }

    #[test]
    fn fast_analyze_detects_base64_padding_run() {
        // A long run ending in base64 padding (`=`) is still one blob.
        let blob = format!("{}==", "QUJD".repeat(30)); // 122 chars
        let text = format!("prefix {blob} suffix");
        let result = fast_analyze(&text, 4.5);
        assert!(result.reasons.iter().any(|r| r.contains("base64")));
    }

    #[test]
    fn fast_analyze_detects_base64_sequences() {
        // Long base64-like sequence should trigger encoding signal.
        // The fold counts consecutive base64 chars, so == at the end doesn't help.
        // Use a longer sequence without padding to get the count.
        let b64 = "SGVsbG8gd29ybGQgdGhpcyBpcyBhIGxvbmcgYmFzZTY0IHN0cmluZw";
        let result = fast_analyze(b64, 5.0);
        assert!(result.score > 0.0);
        assert!(result.reasons.iter().any(|r| r.contains("base64")));
    }

    #[test]
    fn fast_analyze_ignores_normal_code_comparison() {
        // Normal code with == should not trigger base64 detection.
        let code = "if (a == b && c == d) { return true; }";
        let result = fast_analyze(code, 5.0);
        // Should have low score (no base64, no patterns)
        assert!(result.score < 0.3);
    }
}
