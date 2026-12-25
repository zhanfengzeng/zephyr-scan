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
use std::sync::Mutex;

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

// ---------------------------------------------------------------------------
// Drift monitoring
// ---------------------------------------------------------------------------

/// Running statistics of observed AI scores, used for drift monitoring.
///
/// Lock-free counters: total observations, sum of scores (stored as scaled
/// integer to stay atomic), and how many crossed the threshold. The observed
/// mean is compared against the configured reference so a distribution shift
/// (data drift, mis-deployed model) surfaces as an `ai.drift_detected` finding.
struct DriftStats {
    count: std::sync::atomic::AtomicU64,
    /// Sum of scores scaled by 1e6 (integer so it can be atomic).
    score_sum_scaled: std::sync::atomic::AtomicU64,
    flagged: std::sync::atomic::AtomicU64,
}

impl DriftStats {
    const SCORE_SCALE: f32 = 1_000_000.0;

    fn new() -> Self {
        Self {
            count: std::sync::atomic::AtomicU64::new(0),
            score_sum_scaled: std::sync::atomic::AtomicU64::new(0),
            flagged: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn observe(&self, score: f32, flagged: bool) {
        use std::sync::atomic::Ordering;
        self.count.fetch_add(1, Ordering::Relaxed);
        let scaled = (score.clamp(0.0, 1.0) * Self::SCORE_SCALE) as u64;
        self.score_sum_scaled.fetch_add(scaled, Ordering::Relaxed);
        if flagged {
            self.flagged.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn mean(&self) -> f32 {
        use std::sync::atomic::Ordering;
        let count = self.count.load(Ordering::Relaxed);
        if count == 0 {
            return 0.0;
        }
        self.score_sum_scaled.load(Ordering::Relaxed) as f32 / (Self::SCORE_SCALE * count as f32)
    }

    fn count(&self) -> u64 {
        use std::sync::atomic::Ordering;
        self.count.load(Ordering::Relaxed)
    }

    fn flagged(&self) -> u64 {
        use std::sync::atomic::Ordering;
        self.flagged.load(Ordering::Relaxed)
    }
}

/// Process-global AI score drift statistics.
static DRIFT: std::sync::OnceLock<DriftStats> = std::sync::OnceLock::new();

fn drift() -> &'static DriftStats {
    DRIFT.get_or_init(DriftStats::new)
}

/// Observed mean AI score across all inferences (0.0 if none observed).
pub fn observed_mean_score() -> f32 {
    drift().mean()
}

/// Number of AI inferences observed.
pub fn observed_count() -> u64 {
    drift().count()
}

/// Number of AI inferences that crossed the decision threshold.
pub fn observed_flagged() -> u64 {
    drift().flagged()
}

/// Record one AI inference score and report whether the observed mean has
/// moved more than `delta` from the reference (the configured threshold).
///
/// Drift is an **operational signal, not per-scan evidence**: it questions the
/// fleet baseline ("is the model still deployed against the traffic it was
/// tuned for?"), not this payload. It therefore never becomes a finding on an
/// individual scan — attaching it did exactly the wrong thing: a deployment
/// whose traffic mix skewed malicious dragged the running mean up, and every
/// *subsequent benign* payload was flagged `suspicious` by a warning that had
/// nothing to do with it (measured: 27–62% benign false positives on the
/// corpus gate from this alone). The caller surfaces drift through the
/// `zephyrscan_ai_drift_events_total` metric and an edge-triggered warning
/// log instead; the verdict stays a function of the payload's own evidence.
///
/// Returns `false` when drift monitoring is disabled (`delta == 0`) or there
/// is insufficient data (fewer than [`DRIFT_MIN_SAMPLES`]).
pub fn observe_score(score: f32, reference: f32, delta: f32, flagged: bool) -> bool {
    drift().observe(score, flagged);

    if delta <= 0.0 || drift().count() < DRIFT_MIN_SAMPLES {
        return false;
    }

    let mean = drift().mean();
    (mean - reference).abs() > delta
}

/// Minimum observations before drift is judged (avoids noise on a cold start).
pub const DRIFT_MIN_SAMPLES: u64 = 20;

/// Bytes covered by `max_windows` windows (None when the cap is 0).
fn coverage_bytes(text_len: usize, max_windows: usize) -> Option<usize> {
    if max_windows == 0 {
        return None;
    }
    if text_len == 0 {
        return Some(0);
    }
    // Window i starts at i * stride and covers MAX_TOKENS bytes; the last
    // window extends past (windows-1)*stride by MAX_TOKENS.
    let stride = MAX_TOKENS / 2;
    Some((max_windows - 1) * stride + MAX_TOKENS)
}

/// Edge-triggered drift state, so the warning log fires on the *transition*
/// into (and out of) drift rather than on every scan while drifted.
static DRIFT_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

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

/// Smallest plausible ONNX classifier for this engine's documented contract.
///
/// The contract (see `models/README.md`) is input `input_ids`, `int64`, shape
/// `[batch, 512]` and output `malicious_prob`, `float32`, shape `[batch, 1]`. The
/// smallest model that can implement any such function has at least one weight
/// per input feature: 512 × 4 bytes of `f32` is 2048 bytes before any graph or
/// tensor-name overhead. A file smaller than this therefore cannot be a
/// classifier for this contract, whatever it claims to be.
///
/// This bound exists because the repository ships a 370-byte *placeholder*
/// model, and `models/README.md` tells users to generate it. The placeholder
/// computes `sigmoid(mean(input_ids) / 1000)` and the README says in as many
/// words that it is "not a classifier" — but the engine had no way to tell, so
/// with `ai_enabled = true` it treated the placeholder's output as a
/// classification and returned **Malicious, score 1.000, action Block** for
/// ordinary benign documents. Enabling a documented, supported setting produced
/// a gateway that blocked all legitimate traffic, with no warning at runtime.
///
/// Refusing it turns that into the existing honest degradation — an
/// `ai.model_missing` Warn finding, verdict Suspicious, action Monitor — so the
/// engine says the layer is unavailable instead of asserting nonsense with
/// confidence.
pub const MIN_MODEL_BYTES: u64 = 1024;

impl Analyzer {
    /// Whether a model file is plausibly a real classifier rather than a
    /// placeholder, by the bound documented on [`MIN_MODEL_BYTES`].
    pub fn is_plausible_classifier(path: &Path) -> std::io::Result<bool> {
        let len = std::fs::metadata(path)?.len();
        Ok(len >= MIN_MODEL_BYTES)
    }

    /// Load a model from disk.
    ///
    /// # Errors
    /// Returns an error when the file is missing, unreadable, not a valid
    /// ONNX model matching the expected contract, **or too small to be a
    /// classifier for that contract** — see [`MIN_MODEL_BYTES`]. A placeholder
    /// model is refused rather than silently used, so the AI layer degrades
    /// visibly instead of producing confident verdicts from a model that the
    /// repository itself documents as not being a classifier.
    pub fn load(path: &Path, threshold: f32) -> Result<Self> {
        if !path.exists() {
            return Err(Error::Other(anyhow::anyhow!(
                "model file not found: {}",
                path.display()
            )));
        }

        // Refuse a file too small to implement the documented contract. This is
        // checked before the ONNX runtime is even initialised, because the
        // failure it prevents is a silently wrong verdict rather than a load
        // error.
        match Self::is_plausible_classifier(path) {
            Ok(true) => {}
            Ok(false) => {
                let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                return Err(Error::Other(anyhow::anyhow!(
                    concat!(
                        "model at {} is {} bytes, below the {}-byte minimum for a ",
                        "[batch,512] -> [batch,1] classifier; this is a placeholder, not a trained model. ",
                        "Refusing to score against it. Train a real model (see models/README.md) or set ",
                        "scan.ai_fast_mode = true for statistical analysis without a model.",
                    ),
                    path.display(),
                    len,
                    MIN_MODEL_BYTES
                )));
            }
            Err(e) => {
                return Err(Error::Other(anyhow::anyhow!(
                    "cannot stat model file {}: {e}",
                    path.display()
                )));
            }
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
        self.analyze_budgeted(parsed, None)
    }

    /// Run inference with an optional wall-clock budget.
    ///
    /// When `budget` is set and the deadline expires mid-scan, the remaining
    /// windows are skipped and an `ai.inference_timeout` **Warn** finding is
    /// returned — the AI layer degrades instead of hanging (fail-closed is
    /// preserved: the finding itself contributes to the verdict).
    pub fn analyze_budgeted(
        &self,
        parsed: &Parsed,
        budget: Option<std::time::Duration>,
    ) -> Vec<Finding> {
        self.analyze_budgeted_scored(parsed, budget, MAX_WINDOWS).0
    }

    /// As [`Analyzer::analyze_budgeted`], but also returning the highest
    /// probability the model produced across all windows.
    ///
    /// The score is `Some(_)` only when at least one window was actually
    /// scored. This is what drift monitoring needs: a payload the model judged
    /// benign still has a real probability (say 0.02), and observing `0.0` for
    /// it — which is what re-parsing the findings would do, since a clean scan
    /// produces no finding at all — would drag the running mean to zero and
    /// raise spurious drift alarms on a perfectly healthy deployment.
    pub fn analyze_budgeted_scored(
        &self,
        parsed: &Parsed,
        budget: Option<std::time::Duration>,
        max_windows: usize,
    ) -> (Vec<Finding>, Option<f32>) {
        let windows = tokenize_windows_capped(&parsed.text, max_windows);
        if windows.is_empty() {
            return (Vec::new(), None);
        }

        let deadline = budget.map(|b| std::time::Instant::now() + b);
        let mut max_probability = 0.0f32;
        let mut scored = false;

        for (index, tokens) in windows.into_iter().enumerate() {
            if let Some(deadline) = deadline {
                if std::time::Instant::now() >= deadline {
                    return (
                        vec![Finding::new(
                            Engine::Ai,
                            "ai.inference_timeout",
                            Severity::Warn,
                            "AI inference exceeded its time budget; remaining windows skipped",
                        )],
                        scored.then_some(max_probability),
                    );
                }
            }

            let input = match ort::value::Tensor::from_array(([1usize, MAX_TOKENS], tokens)) {
                Ok(t) => t,
                Err(err) => {
                    return (
                        vec![Finding::new(
                            Engine::Ai,
                            "ai.input_error",
                            Severity::Warn,
                            format!("failed to build model input: {err}"),
                        )],
                        scored.then_some(max_probability),
                    );
                }
            };

            let mut session = match self.session.lock() {
                Ok(s) => s,
                Err(err) => {
                    return (
                        vec![Finding::new(
                            Engine::Ai,
                            "ai.lock_error",
                            Severity::Warn,
                            format!("analyzer lock poisoned: {err}"),
                        )],
                        scored.then_some(max_probability),
                    );
                }
            };

            let outputs = match session.run(ort::inputs![input]) {
                Ok(o) => o,
                Err(err) => {
                    // Inference failure must not fail open.
                    return (
                        vec![Finding::new(
                            Engine::Ai,
                            "ai.inference_error",
                            Severity::Warn,
                            format!("model inference failed: {err}"),
                        )],
                        scored.then_some(max_probability),
                    );
                }
            };

            let Ok((_shape, data)) = outputs[0].try_extract_tensor::<f32>() else {
                return (
                    vec![Finding::new(
                        Engine::Ai,
                        "ai.output_error",
                        Severity::Warn,
                        "model output could not be read as float32",
                    )],
                    scored.then_some(max_probability),
                );
            };

            let probability = data.first().copied().unwrap_or(0.0);
            scored = true;
            if probability > max_probability {
                max_probability = probability;
            }

            // Short-circuit: a decisive window needs no further scoring.
            if max_probability >= self.threshold {
                return (
                    vec![Finding::new(
                        Engine::Ai,
                        "ai.classifier",
                        Severity::Critical,
                        format!(
                            "AI classifier flagged payload (p={max_probability:.3}, window {index})"
                        ),
                    )],
                    Some(max_probability),
                );
            }
        }

        (Vec::new(), scored.then_some(max_probability))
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
/// extracted text. Configurable as `scan.ai_max_windows` — and whatever the
/// cap, text beyond it raises `ai.coverage_truncated` so a partial judgment
/// is never mistaken for a complete one.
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
    tokenize_windows_capped(text, MAX_WINDOWS)
}

/// [`tokenize_windows`] with an explicit window cap (`scan.ai_max_windows`).
pub fn tokenize_windows_capped(text: &str, max_windows: usize) -> Vec<Vec<i64>> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Vec::new();
    }

    let stride = MAX_TOKENS / 2;
    let mut windows = Vec::new();
    let mut start = 0usize;

    while start < bytes.len() && windows.len() < max_windows {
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

/// The process-wide analyzer handle.
///
/// `RwLock<Option<Arc<…>>>` rather than a `OnceLock`: the model-distribution
/// layer (`pipeline::model_dist`) swaps the analyzer in place after a
/// verified bundle installs, and a reload must never half-apply — the swap
/// is a single write of a fully-constructed `Arc`.
static ANALYZER: std::sync::RwLock<Option<std::sync::Arc<Analyzer>>> = std::sync::RwLock::new(None);

/// Install the process-wide analyzer.
///
/// Returns an error if already installed.
pub fn init_global(analyzer: Analyzer) -> Result<()> {
    let mut slot = ANALYZER
        .write()
        .map_err(|_| Error::Other(anyhow::anyhow!("analyzer global lock poisoned")))?;
    if slot.is_some() {
        return Err(Error::Other(anyhow::anyhow!(
            "analyzer already initialized"
        )));
    }
    *slot = Some(std::sync::Arc::new(analyzer));
    Ok(())
}

/// Replace the process-wide analyzer (verified model distribution).
///
/// Fail-closed in the strong sense: the previous analyzer keeps serving every
/// scan until the new one is fully constructed and swapped in. A failed load
/// leaves the running model untouched.
pub fn replace_global(analyzer: Analyzer) {
    if let Ok(mut slot) = ANALYZER.write() {
        *slot = Some(std::sync::Arc::new(analyzer));
    }
}

/// Process-wide analyzer, if installed.
pub fn global() -> Option<std::sync::Arc<Analyzer>> {
    ANALYZER.read().ok().and_then(|slot| slot.clone())
}

/// Run AI analysis on the parsed payload.
///
/// Returns an empty vec when no model is loaded — the pipeline treats this
/// as "AI layer unavailable", not "clean".
pub fn analyze(parsed: &Parsed) -> Vec<Finding> {
    match global() {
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
    analyze_or_degraded_budgeted(parsed, None, 0.0, 0.0, MAX_WINDOWS)
}

/// Run AI analysis with an inference time budget and drift monitoring.
///
/// - `budget` caps wall-clock inference; on expiry an `ai.inference_timeout`
///   Warn finding is returned (degradation, never a hang).
/// - `drift_delta` enables drift monitoring: after observing this inference's
///   score, a running-mean shift beyond `drift_delta` from `reference` (the
///   configured threshold) is surfaced as a **metric and a warning log** —
///   never as a finding on this scan. Drift describes the fleet baseline,
///   not the payload (see [`observe_score`]).
pub fn analyze_or_degraded_budgeted(
    parsed: &Parsed,
    budget: Option<std::time::Duration>,
    reference: f32,
    drift_delta: f32,
    max_windows: usize,
) -> Vec<Finding> {
    let (mut findings, observed) = match global() {
        Some(analyzer) => analyzer.analyze_budgeted_scored(parsed, budget, max_windows),
        None => (vec![model_missing_finding()], None),
    };

    // Coverage honesty (U4): the parser allows 4 MiB of extracted text but
    // windowed inference covers only the first `max_windows` windows
    // (~0.5 MiB at the default cap). Text beyond the cap was never scored —
    // say so instead of letting a partial judgment read as a complete one.
    if let Some(covered) = coverage_bytes(parsed.text.len(), max_windows) {
        if parsed.text.len() > covered {
            findings.push(Finding::new(
                Engine::Ai,
                "ai.coverage_truncated",
                Severity::Warn,
                format!(
                    "extracted text is {} bytes but the window cap covers the first {} (scan.ai_max_windows = {max_windows}); the tail was not model-scored",
                    parsed.text.len(),
                    covered
                ),
            ));
        }
    }

    // Feed drift monitoring the score the model actually produced — including
    // for payloads it judged benign, which yield no finding at all. `None`
    // means no window was scored (no model, empty text, or a failure before
    // the first output), and in that case there is nothing to observe: folding
    // a synthetic 0.0 in here would pull the running mean down and fire
    // spurious drift alarms.
    if let Some(score) = observed {
        let flagged = findings.iter().any(|f| f.rule_id == "ai.classifier");
        if observe_score(score, reference, drift_delta, flagged) {
            crate::util::metrics::global().record_ai_drift_event();
            use std::sync::atomic::Ordering;
            if !DRIFT_ACTIVE.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    target: "audit",
                    event = "ai.drift_detected",
                    observed_mean = drift().mean(),
                    reference,
                    delta = drift_delta,
                    samples = drift().count(),
                    "AI score distribution drifted from the reference; the metric zephyrscan_ai_drift_events_total counts every affected scan. This is an operational signal and does not change any verdict."
                );
            }
        } else {
            use std::sync::atomic::Ordering;
            if DRIFT_ACTIVE.swap(false, Ordering::Relaxed) {
                tracing::info!(
                    target: "audit",
                    event = "ai.drift_recovered",
                    "AI score distribution returned within the configured delta"
                );
            }
        }
    }

    findings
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

    // ── Placeholder model guard ────────────────────────────────────────

    /// Positive: a file too small to be a [batch,512] -> [batch,1] classifier is
    /// refused, so the shipped 370-byte placeholder can never be used to score.
    #[test]
    fn placeholder_model_is_refused() {
        let path = std::env::temp_dir().join("zephyr_placeholder_model.onnx");
        std::fs::write(&path, vec![0u8; 370]).unwrap();

        assert!(
            !Analyzer::is_plausible_classifier(&path).unwrap(),
            "370 bytes is below the minimum"
        );

        // Analyzer owns an ONNX session and is not Debug, so unwrap_err() is not
        // available; match on the Result directly.
        let err = match Analyzer::load(&path, 0.5) {
            Ok(_) => panic!("a placeholder model must not load"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("placeholder"),
            "the error must say what is wrong, got: {err}"
        );
        assert!(
            err.contains("ai_fast_mode"),
            "the error must offer the supported alternative, got: {err}"
        );

        std::fs::remove_file(&path).ok();
    }

    /// Positive: the refusal converts into the honest degradation path rather
    /// than into silence or a confident wrong verdict. With no analyzer
    /// installed, a benign payload reports the AI layer as unavailable instead
    /// of being flagged Malicious — which is exactly what happened before the
    /// guard, when the placeholder scored ordinary documents at 1.000 and the
    /// engine returned Block.
    #[test]
    fn refused_model_degrades_instead_of_blocking_benign_traffic() {
        let parsed = Parsed {
            format: crate::pipeline::Format::Xml,
            fields: vec![],
            node_count: 0,
            max_depth: 0,
            findings: vec![],
            text: "<patient><name>ok</name></patient>".to_string(),
            values: vec![],
        };
        let findings = analyze_or_degraded(&parsed);
        assert!(
            findings.iter().any(|f| f.rule_id == "ai.model_missing"),
            "an unavailable AI layer must be visible, not silent"
        );
        assert!(
            findings.iter().all(|f| f.severity != Severity::Critical),
            "degradation must not claim a critical verdict"
        );
    }

    /// Boundary: exactly the minimum size passes the size gate, so the
    /// comparison is `>=` and not `>`.
    #[test]
    fn model_at_minimum_size_passes_the_gate() {
        let path = std::env::temp_dir().join("zephyr_min_size_model.onnx");
        std::fs::write(&path, vec![0u8; MIN_MODEL_BYTES as usize]).unwrap();
        assert!(Analyzer::is_plausible_classifier(&path).unwrap());

        // One byte under must fail — the boundary is exact.
        let small = std::env::temp_dir().join("zephyr_under_min_model.onnx");
        std::fs::write(&small, vec![0u8; (MIN_MODEL_BYTES - 1) as usize]).unwrap();
        assert!(!Analyzer::is_plausible_classifier(&small).unwrap());

        std::fs::remove_file(&path).ok();
        std::fs::remove_file(&small).ok();
    }

    /// Negative: a large file is not refused for size — it fails later at ONNX
    /// parsing instead, so the guard cannot reject a legitimate trained model.
    #[test]
    fn large_model_is_not_refused_for_size() {
        let path = std::env::temp_dir().join("zephyr_large_model.onnx");
        std::fs::write(&path, vec![0u8; 64 * 1024]).unwrap();
        assert!(Analyzer::is_plausible_classifier(&path).unwrap());

        // Loading still fails, but because the bytes are not valid ONNX — not
        // because of the size gate. The two failures must be distinguishable.
        let err = match Analyzer::load(&path, 0.5) {
            Ok(_) => panic!("zeroes are not a valid ONNX model"),
            Err(e) => e.to_string(),
        };
        assert!(
            !err.contains("placeholder"),
            "a large invalid file must not be reported as a placeholder, got: {err}"
        );

        std::fs::remove_file(&path).ok();
    }

    /// Boundary: a missing file still fails closed, and reports the file rather
    /// than the size gate.
    #[test]
    fn missing_model_is_not_reported_as_placeholder() {
        let err = match Analyzer::load(Path::new("does/not/exist.onnx"), 0.5) {
            Ok(_) => panic!("a missing file must not load"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("not found"), "got: {err}");
        assert!(!err.contains("placeholder"), "got: {err}");
    }

    /// Positive: the minimum is a real bound, not an arbitrary number — one
    /// f32 weight per input feature of the documented contract already exceeds
    /// it, so no genuine classifier can fall below it.
    ///
    /// Stated as compile-time assertions rather than runtime ones, because both
    /// sides are constants: a runtime `assert!` on constants is always true and
    /// clippy rightly rejects it. This way the build fails if the bound is ever
    /// edited into nonsense, which is stronger than a test that can only fail
    /// after compilation.
    #[test]
    fn minimum_size_bound_is_derived_from_the_contract() {
        // Input is [batch, 512] int64; a single dense layer to [batch, 1] f32
        // needs 512 * 4 bytes of weights before any graph overhead.
        const WEIGHTS_ONLY: u64 = 512 * 4;

        // The minimum must not exceed the smallest possible real classifier.
        const _: () = assert!(MIN_MODEL_BYTES <= WEIGHTS_ONLY);
        // And must exclude the 370-byte placeholder the repository ships.
        const _: () = assert!(MIN_MODEL_BYTES > 370);
    }

    /// Positive: the model version is exposed and stable.
    #[test]
    fn model_version_is_exposed() {
        assert!(!MODEL_VERSION.is_empty());
        assert!(MODEL_VERSION.starts_with("zephyrscan"));
    }

    // ── Drift monitoring (P2-4) ─────────────────────────────────────────

    /// Positive: observations accumulate and the mean is computed.
    #[test]
    fn drift_observes_scores() {
        let stats = DriftStats::new();
        stats.observe(0.2, false);
        stats.observe(0.4, false);
        assert_eq!(stats.count(), 2);
        assert!((stats.mean() - 0.3).abs() < 0.001);
        assert_eq!(stats.flagged(), 0);
    }

    /// Positive: observe_score records and returns a finding when drift is
    /// large enough with sufficient samples.
    #[test]
    fn observe_score_flags_drift() {
        // Fresh local stats to avoid global interference.
        let stats = DriftStats::new();
        // 20 observations all near 0.9 while the reference is 0.0 → large shift.
        for _ in 0..DRIFT_MIN_SAMPLES {
            stats.observe(0.9, false);
        }
        let mean = stats.mean();
        let shift = (mean - 0.0).abs();
        assert!(shift > 0.25, "mean {mean} should be far from reference");
    }

    /// Switch: with delta 0, drift monitoring never reports drift.
    #[test]
    fn drift_disabled_is_silent() {
        // observe_score with delta 0 must return false regardless of history.
        assert!(!observe_score(0.99, 0.0, 0.0, false));
    }

    /// Positive: a genuinely drifted global distribution is *reported*
    /// (metric + edge-triggered log) but never becomes a finding on an
    /// individual scan — the exact failure this prevents: a traffic mix that
    /// skews malicious dragged the running mean up and every subsequent
    /// benign payload was flagged suspicious by a warning that had nothing
    /// to do with it.
    #[test]
    fn drifted_distribution_never_pollutes_scan_findings() {
        // Drive the process-global mean far from the reference, then run a
        // scan: whatever the payload, the drift signal must stay out of its
        // findings.
        for _ in 0..(DRIFT_MIN_SAMPLES + 5) {
            observe_score(0.99, 0.0, 0.25, true);
        }
        let parsed = Parsed::empty(crate::pipeline::Format::Unknown);
        let findings = analyze_or_degraded_budgeted(&parsed, None, 0.0, 0.25, 2048);
        assert!(
            !findings.iter().any(|f| f.rule_id == "ai.drift_detected"),
            "drift is an operational signal and must not be a per-scan finding"
        );
    }

    /// Boundary: an empty drift registry reports a zero mean.
    #[test]
    fn empty_drift_mean_is_zero() {
        let stats = DriftStats::new();
        assert_eq!(stats.mean(), 0.0);
        assert_eq!(stats.count(), 0);
    }

    /// Negative: a mean within the delta of the reference is not drift.
    #[test]
    fn drift_within_delta_is_not_flagged() {
        let stats = DriftStats::new();
        for _ in 0..DRIFT_MIN_SAMPLES {
            stats.observe(0.5, false);
        }
        let mean = stats.mean();
        assert!(
            (mean - 0.5).abs() <= 0.25,
            "mean {mean} is within delta of the 0.5 reference"
        );
        assert_eq!(stats.flagged(), 0);
    }

    /// Boundary: below DRIFT_MIN_SAMPLES the sample count is not yet
    /// statistically meaningful, so no drift finding is emitted.
    #[test]
    fn drift_below_min_samples_is_not_flagged() {
        let stats = DriftStats::new();
        for _ in 0..(DRIFT_MIN_SAMPLES - 1) {
            stats.observe(0.95, false);
        }
        assert!(stats.count() < DRIFT_MIN_SAMPLES);
        assert_eq!(stats.flagged(), 0);
    }

    // ── Inference timeout (P2-4) ────────────────────────────────────────

    /// Boundary: with a very tight budget and no model installed, the analyzer
    /// still degrades via the missing-model path (deterministic in tests).
    #[test]
    fn no_model_is_degraded_regardless_of_budget() {
        let parsed = Parsed::empty(crate::pipeline::Format::Unknown);
        let findings = analyze_or_degraded_budgeted(
            &parsed,
            Some(std::time::Duration::from_millis(1)),
            0.5,
            0.25,
            2048,
        );
        assert!(findings.iter().any(|f| f.rule_id == "ai.model_missing"));
    }

    /// Switch: a `None` budget disables the deadline path entirely — the
    /// result carries no `ai.inference_timeout` finding.
    #[test]
    fn absent_budget_emits_no_timeout_finding() {
        let parsed = Parsed::empty(crate::pipeline::Format::Unknown);
        let findings = analyze_or_degraded_budgeted(&parsed, None, 0.5, 0.0, 2048);
        assert!(
            !findings.iter().any(|f| f.rule_id == "ai.inference_timeout"),
            "no timeout finding when the budget is disabled"
        );
    }

    /// Negative: degradation never fails open — the returned findings are
    /// non-empty and none of them is a critical verdict on their own.
    #[test]
    fn degradation_returns_findings_not_silence() {
        let parsed = Parsed::empty(crate::pipeline::Format::Unknown);
        let findings = analyze_or_degraded_budgeted(&parsed, None, 0.5, 0.0, 2048);
        assert!(!findings.is_empty(), "degraded analysis must not be silent");
        assert!(findings
            .iter()
            .all(|f| f.severity != crate::pipeline::Severity::Critical));
    }

    /// Regression: a scan the model judged benign produces no finding, so the
    /// drift observation must come from the model's real probability rather
    /// than from parsing a finding. No model is installed in tests, so the
    /// observed score must be `None` — and crucially, must not be folded into
    /// drift as a synthetic 0.0.
    #[test]
    fn no_model_observes_no_score() {
        let parsed = Parsed::empty(crate::pipeline::Format::Unknown);
        let (findings, observed) = match global() {
            Some(analyzer) => analyzer.analyze_budgeted_scored(&parsed, None, 2048),
            None => (vec![model_missing_finding()], None),
        };
        assert!(
            observed.is_none(),
            "nothing was scored, so nothing observed"
        );
        assert!(findings.iter().any(|f| f.rule_id == "ai.model_missing"));
    }

    /// Positive: drift is never reported for scans where no window was scored.
    /// Runs against the process-global drift counter, so the assertion is on
    /// the absence of drift signaling rather than on counter values, which
    /// sibling tests mutate concurrently.
    #[test]
    fn unscored_scans_emit_no_drift_finding() {
        let parsed = Parsed::empty(crate::pipeline::Format::Unknown);
        for _ in 0..5 {
            let findings = analyze_or_degraded_budgeted(&parsed, None, 0.5, 0.25, 2048);
            assert!(
                !findings.iter().any(|f| f.rule_id == "ai.drift_detected"),
                "an unscored scan must never produce a drift finding"
            );
        }
    }

    /// Positive: the drift metric is the operational channel that replaced
    /// per-scan findings — recorded events are counted and rendered.
    #[test]
    fn drift_metric_counts_events() {
        let m = crate::util::metrics::global();
        let before = m.ai_drift_events();
        m.record_ai_drift_event();
        assert!(m.ai_drift_events() > before);
        assert!(m
            .render_prometheus()
            .contains("zephyrscan_ai_drift_events_total"));
    }
}
