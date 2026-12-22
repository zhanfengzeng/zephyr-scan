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

/// Model version / contract identifier.
///
/// Bumped whenever the tokenizer, input shape, or output semantics change.
/// The management API reports this alongside the loaded model so operators
/// can tell whether a running engine matches the artifact they deployed.
pub const MODEL_VERSION: &str = "zephyrscan-v1";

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
        reasons.push(format!(
            "high entropy ({:.2}) suggests obfuscation",
            entropy
        ));
    }

    // 2. Suspicious pattern density. Patterns are lowercase literals and are
    // matched against the pre-lowercased text.
    let patterns = [
        "eval(",
        "exec(",
        "system(",
        "shell_exec",
        "cmd",
        "powershell",
        "base64_decode",
        "fromcharcode",
        "document.cookie",
        "innerhtml",
        "xmlhttprequest",
        "runtime.exec",
        "processbuilder",
        "wget ",
        "curl ",
        "chmod +x",
        "/dev/tcp/",
        "nc -e",
        "bash -i",
    ];

    let pattern_count: usize = patterns.iter().filter(|p| lower.contains(*p)).count();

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
    /// The payload is split into [`MAX_TOKENS`]-length windows (see
    /// [`tokenize_windows`]) and every window is scored; the highest
    /// probability wins. This keeps a payload whose malicious content sits
    /// beyond the first window from being silently truncated away.
    ///
    /// Returns a single [`Finding`] when the malicious probability reaches the
    /// threshold, otherwise an empty vec.
    pub fn analyze(&self, parsed: &Parsed) -> Vec<Finding> {
        let windows = tokenize_windows(&parsed.text);
        if windows.is_empty() {
            return Vec::new();
        }

        let mut max_probability = 0.0f32;

        for (index, tokens) in windows.into_iter().enumerate() {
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
            if probability > max_probability {
                max_probability = probability;
            }

            // Short-circuit: a decisive window needs no further scoring.
            if max_probability >= self.threshold {
                return vec![Finding::new(
                    Engine::Ai,
                    "ai.classifier",
                    Severity::Critical,
                    format!(
                        "AI classifier flagged payload (p={max_probability:.3}, window {index})"
                    ),
                )];
            }
        }

        Vec::new()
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
///
/// # Contract
///
/// Every window passed to the model has exactly [`MAX_TOKENS`] entries:
/// bytes fill the prefix, the remainder is zero-padded. Text longer than
/// [`MAX_TOKENS`] is **not** silently truncated by the caller — see
/// [`tokenize_windows`], which yields one window per chunk so late-positioned
/// payloads are not dropped.
pub fn tokenize(text: &str) -> Vec<i64> {
    let mut tokens: Vec<i64> = text.bytes().take(MAX_TOKENS).map(i64::from).collect();
    tokens.resize(MAX_TOKENS, 0);
    tokens
}

/// Maximum number of windows scanned per payload.
///
/// Bounds inference cost for very large documents; each window covers
/// [`MAX_TOKENS`] bytes, so the default cap scans the first ~1 MiB of
/// extracted text.
pub const MAX_WINDOWS: usize = 2048;

/// Split text into overlapping token windows, each exactly [`MAX_TOKENS`]
/// entries long.
///
/// A payload longer than [`MAX_TOKENS`] is covered by consecutive windows
/// instead of being truncated to its first window. Windows overlap by half
/// so a pattern straddling a boundary is not missed.
///
/// Returns an empty vec for empty input; the caller then skips inference.
pub fn tokenize_windows(text: &str) -> Vec<Vec<i64>> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Vec::new();
    }

    let stride = MAX_TOKENS / 2;
    let mut windows = Vec::new();
    let mut start = 0usize;

    while start < bytes.len() && windows.len() < MAX_WINDOWS {
        let end = (start + MAX_TOKENS).min(bytes.len());
        let mut window: Vec<i64> = bytes[start..end].iter().map(|b| i64::from(*b)).collect();
        window.resize(MAX_TOKENS, 0);
        windows.push(window);

        if end == bytes.len() {
            break;
        }
        start += stride;
    }

    windows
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
///
/// The pipeline attaches this finding so a degraded AI layer is visible in the
/// report rather than silently reporting "clean".
pub fn model_missing_finding() -> Finding {
    Finding::new(
        Engine::Ai,
        "ai.model_missing",
        Severity::Warn,
        format!(
            "AI analysis enabled but no model loaded (expected version {MODEL_VERSION}); running degraded"
        ),
    )
}

/// Run AI analysis, reporting a missing model as a finding.
///
/// When no model is installed this returns [`model_missing_finding`] instead
/// of an empty vec, so the verdict stage can see that the AI layer was not
/// available — the invariant is "never silently pass", not "never produce a
/// finding".
pub fn analyze_or_degraded(parsed: &Parsed) -> Vec<Finding> {
    match ANALYZER.get() {
        Some(analyzer) => analyzer.analyze(parsed),
        None => vec![model_missing_finding()],
    }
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

    // ─── Multi-window tokenization (P0-4) ───────────────────────────────

    /// Positive: long text is covered by consecutive overlapping windows.
    #[test]
    fn tokenize_windows_covers_long_text() {
        let text = "a".repeat(MAX_TOKENS * 4);
        let windows = tokenize_windows(&text);
        assert!(
            windows.len() >= 7,
            "expected multiple windows, got {}",
            windows.len()
        );
        for w in &windows {
            assert_eq!(w.len(), MAX_TOKENS, "every window must be fixed length");
        }
    }

    /// Negative: short text yields exactly one window.
    #[test]
    fn tokenize_windows_short_text_is_single_window() {
        let windows = tokenize_windows("hello");
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[0].len(), MAX_TOKENS);
    }

    /// Switch/boundary: empty input produces no windows, so inference is
    /// skipped rather than run on a zero-filled tensor.
    #[test]
    fn tokenize_windows_empty_input_yields_none() {
        assert!(tokenize_windows("").is_empty());
    }

    /// Boundary: exactly one window's worth of bytes is one window, and the
    /// final window is not duplicated.
    #[test]
    fn tokenize_windows_exact_boundary() {
        let text = "a".repeat(MAX_TOKENS);
        let windows = tokenize_windows(&text);
        assert_eq!(windows.len(), 1);
    }

    /// Boundary: a window count never exceeds the hard cap.
    #[test]
    fn tokenize_windows_respects_cap() {
        let text = "a".repeat(MAX_TOKENS * (MAX_WINDOWS + 100));
        let windows = tokenize_windows(&text);
        assert!(windows.len() <= MAX_WINDOWS);
    }

    /// Positive: the last window contains the payload's tail, so content past
    /// the first window is actually scanned (not truncated away).
    #[test]
    fn tokenize_windows_includes_tail_content() {
        let text = format!("{}MARKER", "a".repeat(MAX_TOKENS * 2));
        let windows = tokenize_windows(&text);
        let last = windows.last().expect("at least one window");
        let marker: Vec<i64> = b"MARKER".iter().map(|b| i64::from(*b)).collect();
        let found = last.windows(marker.len()).any(|w| w == marker.as_slice());
        assert!(found, "tail content must appear in the final window");
    }

    /// Positive: a missing model produces an explicit finding rather than a
    /// silent pass.
    #[test]
    fn missing_model_produces_finding() {
        let finding = model_missing_finding();
        assert_eq!(finding.rule_id, "ai.model_missing");
        assert_eq!(finding.severity, Severity::Warn);
        assert!(finding.message.contains(MODEL_VERSION));
    }

    /// Negative: `analyze_or_degraded` reports the missing model when none is
    /// installed (unit tests never install one).
    #[test]
    fn analyze_or_degraded_reports_missing_model() {
        let parsed = Parsed {
            format: crate::pipeline::Format::Xml,
            fields: vec![],
            node_count: 0,
            max_depth: 0,
            findings: vec![],
            text: "<a/>".to_string(),
            values: vec![],
        };
        let findings = analyze_or_degraded(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "ai.model_missing");
    }

    /// Boundary: an empty payload with a missing model still reports the
    /// degraded state (the layer is unavailable regardless of input).
    #[test]
    fn analyze_or_degraded_reports_on_empty_payload() {
        let parsed = Parsed::empty(crate::pipeline::Format::Unknown);
        let findings = analyze_or_degraded(&parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "ai.model_missing");
    }

    /// Positive: the model version is exposed and stable.
    #[test]
    fn model_version_is_exposed() {
        assert!(!MODEL_VERSION.is_empty());
        assert!(MODEL_VERSION.starts_with("zephyrscan"));
    }
}
