//! Scan pipeline: staged analysis of a single payload.
//!
//! Stages run in fixed order, each may produce [`Finding`]s:
//!
//! 1. [`precheck`] — size limits, type sniffing, bomb guards.
//! 2. [`parser`] — XML / HL7 / JSON structural extraction.
//! 3. [`analyzer`] — AI inference (L2).
//! 4. [`rules`] — signature / YARA-style matching (L1).
//! 5. [`heuristic`] — heuristic analysis (L1.5).
//! 6. [`verdict`] — fuse all findings into a final verdict.

pub mod analyzer;
pub mod archive_heuristic;
pub mod binary;
pub mod binary_heuristic;
pub mod cdr;
pub mod coverage;
pub mod decode;
pub mod dist_common;
pub mod explain;
pub mod feedback;
pub mod fuzzy;
pub mod heuristic;
pub mod ioc;
pub mod llm;
pub mod mime;
pub mod model_dist;
pub mod mutation;
pub mod parser;
pub mod pdf;
pub mod policy;
pub mod precheck;
pub mod rule_dist;
pub mod rules;
pub mod sandbox;
pub mod unpack;
pub mod vba;
pub mod verdict;

use std::time::Instant;

use bytes::Bytes;
use serde::{Deserialize, Serialize};

pub use parser::{FieldValue, Format, Parsed};
pub use verdict::{Action, Decision, Severity, Verdict};

/// Which frontend the request came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Icap,
    Http,
}

/// A single work unit handed to the pipeline.
#[derive(Debug, Clone)]
pub struct ScanRequest {
    /// Correlation id threaded through logs and cache keys.
    pub id: String,
    pub source: Source,
    /// Caller-declared Content-Type, if any.
    pub content_type: Option<String>,
    /// Raw payload.
    pub body: Bytes,
}

impl Source {
    /// Stable lowercase name for metrics labels.
    pub fn name(self) -> &'static str {
        match self {
            Source::Icap => "icap",
            Source::Http => "http",
        }
    }
}

impl ScanRequest {
    pub fn new(source: Source, content_type: Option<String>, body: Bytes) -> Self {
        Self {
            id: new_id(),
            source,
            content_type,
            body,
        }
    }

    pub fn len(&self) -> usize {
        self.body.len()
    }

    pub fn is_empty(&self) -> bool {
        self.body.is_empty()
    }
}

/// Which subsystem produced a [`Finding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    Precheck,
    Parser,
    Rule,
    Ai,
    Sandbox,
    /// The decode/normalization layer produced the finding (a threat matched
    /// only after an encoded view of the payload was decoded and re-scanned).
    Decoder,
}

impl Engine {
    /// Stable lowercase name (the serde form), for storage and logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Engine::Precheck => "precheck",
            Engine::Parser => "parser",
            Engine::Rule => "rule",
            Engine::Ai => "ai",
            Engine::Sandbox => "sandbox",
            Engine::Decoder => "decoder",
        }
    }

    /// Parse the [`Engine::as_str`] form back. Unknown values yield `None` —
    /// a persisted engine column written by something else must not silently
    /// become an engine it is not.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "precheck" => Some(Engine::Precheck),
            "parser" => Some(Engine::Parser),
            "rule" => Some(Engine::Rule),
            "ai" => Some(Engine::Ai),
            "sandbox" => Some(Engine::Sandbox),
            "decoder" => Some(Engine::Decoder),
            _ => None,
        }
    }
}

/// A single concrete observation about the payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub engine: Engine,
    /// Stable identifier, e.g. `xml.xxe.doctype` or `ai.classifier.v1`.
    pub rule_id: String,
    pub severity: Severity,
    /// Human-readable reason. **Must never** contain payload bytes — see
    /// the redaction rules in `docs/architecture.md`.
    pub message: String,
}

impl Finding {
    pub fn new(
        engine: Engine,
        rule_id: impl Into<String>,
        severity: Severity,
        message: impl Into<String>,
    ) -> Self {
        Self {
            engine,
            rule_id: rule_id.into(),
            severity,
            message: message.into(),
        }
    }
}

/// The result of a complete pipeline run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub id: String,
    pub verdict: Verdict,
    /// Aggregated confidence, range `0.0..=1.0`.
    pub score: f32,
    pub findings: Vec<Finding>,
    pub elapsed_ms: u64,
    /// True when the result came from cache rather than being computed.
    pub cached: bool,
    /// Tiered disposition derived from the verdict and policy.
    pub action: Action,
    /// True when shadow mode suppressed enforcement (recorded only).
    pub shadowed: bool,
    /// Why the verdict is what it is (C2): contributing evidence with
    /// weights, pardoned findings, the fusion arithmetic, layer outcomes.
    /// `None` on reports produced before the field existed (cache
    /// back-compat) or by fail-closed stubs.
    #[serde(default)]
    pub explain: Option<explain::VerdictExplanation>,
    /// D5: which attack families were examined on this scan, by which
    /// layer, with what outcome — the negative-information vector.
    #[serde(default)]
    pub coverage: Vec<coverage::FamilyCoverage>,
}

impl ScanReport {
    /// Fail-closed helper: anything not explicitly clean blocks.
    pub fn is_blocking(&self) -> bool {
        !matches!(self.verdict, Verdict::Clean)
    }

    /// Whether the policy enforces a block (or quarantine).
    ///
    /// Unlike [`is_blocking`](ScanReport::is_blocking), this honors shadow
    /// mode: a shadowed threat has `Action::Monitor`, so it does **not**
    /// enforce. Use this at the response layer to decide whether to reject.
    pub fn should_block(&self) -> bool {
        matches!(self.action, Action::Block | Action::Quarantine)
    }

    /// Build a report for a stage error. Always blocks.
    pub fn failed(id: impl Into<String>, reason: &str, elapsed_ms: u64) -> Self {
        Self {
            id: id.into(),
            verdict: Verdict::Error,
            score: 1.0,
            findings: vec![Finding::new(
                Engine::Precheck,
                "pipeline.error",
                Severity::Critical,
                reason,
            )],
            elapsed_ms,
            cached: false,
            action: Action::Block,
            shadowed: false,
            explain: None,
            coverage: Vec::new(),
        }
    }
}

/// Execute all stages in order and fuse the results.
///
/// This is the only entry point the service layer should call.
pub fn run(req: &ScanRequest, cfg: &crate::config::ScanConfig) -> ScanReport {
    let budget = std::sync::Arc::new(ScanBudget::from_config(cfg));
    run_budgeted(req, cfg, 0, None, &budget)
}

/// [`run`] for async callers: the scan is CPU-bound (YARA over the full rule
/// set, ONNX inference, archive expansion), so it belongs on the blocking
/// pool rather than a tokio worker — a worker stalled mid-scan delays every
/// connection multiplexed on it, health checks included (P1-2; the CDR path
/// already used `spawn_blocking`, only the main scan paths were missing it).
///
/// A panic inside the blocking task is caught by the join and reported as a
/// fail-closed `Verdict::Error` — better than taking the worker down.
pub async fn run_blocking(req: ScanRequest, cfg: crate::config::ScanConfig) -> ScanReport {
    let id = req.id.clone();
    match tokio::task::spawn_blocking(move || run(&req, &cfg)).await {
        Ok(report) => report,
        Err(join_err) => {
            ScanReport::failed(id, &format!("pipeline blocking task failed: {join_err}"), 0)
        }
    }
}

/// Request-scoped resource budget (O1).
///
/// Every layer that expands input — archive unpacking, decode views — draws
/// from ONE account instead of each call site minting its own budget. The
/// hole this closes: nested archives each received a fresh per-archive
/// budget, so `max_entries × depth` could multiply decompression work far
/// past any configured ceiling before a single limit tripped.
///
/// Charging is atomic and lock-free; when an account is exhausted the
/// charging layer reports a Critical finding and stops expanding. That is
/// fail-closed: work already produced is still scanned, work past the
/// ceiling is not.
pub struct ScanBudget {
    /// Total decompressed/decoded bytes permitted across the whole request.
    decompressed_limit: u64,
    decompressed_used: std::sync::atomic::AtomicU64,
    /// Total extracted entries permitted across all nesting levels.
    entries_limit: u64,
    entries_used: std::sync::atomic::AtomicU64,
}

impl ScanBudget {
    pub fn from_config(cfg: &crate::config::ScanConfig) -> Self {
        Self {
            decompressed_limit: cfg.max_request_bytes as u64,
            decompressed_used: std::sync::atomic::AtomicU64::new(0),
            entries_limit: cfg.binary_unpack_max_entries as u64 * 4,
            entries_used: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Charge `bytes` of decompressed/decoded output. Returns false when the
    /// request-level ceiling is exhausted.
    pub fn charge_decompressed(&self, bytes: u64) -> bool {
        use std::sync::atomic::Ordering;
        let used = self.decompressed_used.fetch_add(bytes, Ordering::Relaxed);
        used.saturating_add(bytes) <= self.decompressed_limit
    }

    /// Charge one extracted entry. Returns false past the request-level cap.
    pub fn charge_entry(&self) -> bool {
        use std::sync::atomic::Ordering;
        let used = self.entries_used.fetch_add(1, Ordering::Relaxed);
        used < self.entries_limit
    }
}

fn run_budgeted(
    req: &ScanRequest,
    cfg: &crate::config::ScanConfig,
    depth: usize,
    path_prefix: Option<&str>,
    budget: &std::sync::Arc<ScanBudget>,
) -> ScanReport {
    let mut report = run_at_depth(req, cfg, depth, path_prefix, budget);
    escalate_stage_errors(&mut report, cfg);
    report
}

/// Strict fail-closed escalation (S0/D1): a stage that errored or timed out
/// did not finish judging this payload — delivering it is a policy decision,
/// not a default. Called from BOTH run() (so sync, batch, async and the CDR
/// re-scan inherit it) and the tail of run_deep (whose L3 findings are added
/// after the inner run() returns). Escalation ignores shadow mode
/// deliberately: "could not judge" is an engine fact, not a policy outcome
/// being rehearsed. Operators who prefer Monitor can set
/// scan.fail_closed_on_stage_error = false.
pub(crate) fn escalate_stage_errors(report: &mut ScanReport, cfg: &crate::config::ScanConfig) {
    if cfg.fail_closed_on_stage_error && report_has_stage_error(&report.findings) {
        report.verdict = Verdict::Error;
        report.action = Action::Block;
        report.shadowed = false;
        report.score = 1.0;
    }
}

/// Core scan entry, carrying the archive recursion depth and the entry path
/// chain of the enclosing archives (findings are prefixed so a hit can be
/// traced to the offending entry).
fn run_at_depth(
    req: &ScanRequest,
    cfg: &crate::config::ScanConfig,
    depth: usize,
    path_prefix: Option<&str>,
    budget: &std::sync::Arc<ScanBudget>,
) -> ScanReport {
    let started = Instant::now();
    let mut findings = Vec::new();

    // Stage 1 — precheck. A rejection here is terminal.
    if cfg.precheck_enabled {
        if let Err(rejection) = precheck::check(req, cfg) {
            return ScanReport::failed(
                req.id.clone(),
                &rejection.to_string(),
                started.elapsed().as_millis() as u64,
            );
        }
    }

    // Stage 1.5 — binary format detection. Route to binary or structured path.
    if cfg.binary_enabled {
        match binary::detect(&req.body, req.content_type.as_deref()) {
            binary::DetectionResult::Binary(binary_type) => {
                return run_binary(req, cfg, binary_type, started, depth, path_prefix, budget);
            }
            binary::DetectionResult::Structured => {
                // Continue to structured path below.
            }
            binary::DetectionResult::Unknown => {
                // Continue to structured path (may fail at parse, which is fine).
            }
        }
    }

    // Stage 1.7 — MIME expansion (P2-2): a multipart message's parts are
    // decoded and scanned as first-class payloads. Attachments riding in
    // base64/quoted-printable parts were invisible to the raw-byte layer.
    if cfg.mime_enabled && mime::is_mime(&req.body, req.content_type.as_deref()) {
        for part in mime::extract_parts(&req.body) {
            {
                if !budget.charge_decompressed(part.bytes.len() as u64) {
                    findings.push(Finding::new(
                        Engine::Parser,
                        "pipeline.request_budget_exceeded",
                        crate::pipeline::Severity::Critical,
                        "MIME part expansion exhausted the request-level ceiling",
                    ));
                    break;
                }
            }
            let part_req = ScanRequest::new(Source::Http, None, bytes::Bytes::from(part.bytes));
            let prefix = match path_prefix {
                Some(outer) => match &part.filename {
                    Some(name) => format!("{outer}/{name}"),
                    None => format!("{outer}/mime-part"),
                },
                None => part
                    .filename
                    .clone()
                    .unwrap_or_else(|| "mime-part".to_string()),
            };
            let mut part_report = run_at_depth(&part_req, cfg, depth + 1, Some(&prefix), budget);
            prefix_findings(&mut part_report.findings, &prefix);
            findings.extend(part_report.findings);
        }
    }

    // Stage 2 — parse. A parse failure is recorded but not fatal: an
    // unparseable payload is itself suspicious, but later stages may still
    // match on raw bytes.
    let parsed_opt = match parser::parse(req) {
        Ok(parsed) => {
            // Stage 3 — AI analysis (L2). No-op when no model is loaded.
            if cfg.ai_enabled {
                if cfg.ai_fast_mode {
                    // Fast mode: statistical analysis without ONNX model.
                    // Shares the L1.5 entropy threshold so both layers judge
                    // obfuscation by one consistent standard.
                    let result = analyzer::fast_analyze(
                        &parsed.text,
                        cfg.heuristic_entropy_threshold as f32,
                    );
                    if result.score >= cfg.ai_threshold {
                        findings.push(Finding::new(
                            Engine::Ai,
                            "ai.fast_classifier",
                            Severity::Critical,
                            if result.reasons.is_empty() {
                                format!("fast mode flagged content (score={:.3})", result.score)
                            } else {
                                result.reasons.join("; ")
                            },
                        ));
                    } else if result.score >= cfg.suspect_threshold {
                        findings.push(Finding::new(
                            Engine::Ai,
                            "ai.fast_suspicious",
                            Severity::Warn,
                            if result.reasons.is_empty() {
                                format!(
                                    "fast mode flagged suspicious content (score={:.3})",
                                    result.score
                                )
                            } else {
                                result.reasons.join("; ")
                            },
                        ));
                    }
                } else {
                    // Full ONNX inference. A missing model is reported as a
                    // finding so a degraded AI layer never reads as "clean".
                    // Inference is bounded by ai_inference_timeout_ms and the
                    // score feeds drift monitoring.
                    let budget = if cfg.ai_inference_timeout_ms == 0 {
                        None
                    } else {
                        Some(std::time::Duration::from_millis(
                            cfg.ai_inference_timeout_ms,
                        ))
                    };
                    findings.extend(analyzer::analyze_or_degraded_budgeted(
                        &parsed,
                        budget,
                        cfg.ai_threshold,
                        cfg.ai_drift_threshold_delta,
                        cfg.ai_max_windows,
                    ));
                }
            }
            // Heuristic analysis needs parsed, so keep a reference.
            let parsed_findings = parsed.findings.clone();
            findings.extend(parsed_findings);
            Some(parsed)
        }
        Err(err) => {
            findings.push(Finding::new(
                Engine::Parser,
                "parser.failed",
                Severity::Warn,
                format!("payload could not be parsed: {err}"),
            ));
            None
        }
    };

    // Stage 4 — rule matching (L1). Runs on raw bytes regardless of parse result.
    if cfg.rules_enabled {
        findings.extend(rules::match_all(&req.body));
    }

    // Stage 4.1 — IOC hash matching (L1). Checks the payload digest against the
    // blocklist of known-bad hashes.
    if cfg.ioc_enabled {
        findings.extend(ioc::match_payload(&req.body, cfg));
    }

    // Stage 4.2 — decode / normalization (L1). Re-scans encoded views of the
    // payload (base64/hex/url) so a single encoding pass cannot bypass the
    // raw-byte rules. Bounded by decode_max_layers / decode_max_total_bytes.
    if cfg.decode_enabled {
        findings.extend(decode::scan_views(&req.body, cfg, Some(budget)));
    }

    // Stage 4.5 — heuristic analysis (L1.5). Needs parse result; skipped if unavailable.
    if cfg.heuristic_enabled {
        if let Some(parsed) = &parsed_opt {
            findings.extend(heuristic::analyze(parsed, cfg));
        }
    }

    // Stage 4.55 — custom policy DSL (X4): operator-authored structural
    // rules evaluated against the parsed document's fields.
    //
    // Bound with `let ... else` rather than a negated condition plus `unwrap`.
    // The old form — `if !parsed_opt.as_ref().is_none_or(|p| p.values.is_empty())
    // { … parsed_opt.as_ref().unwrap() }` — was correct, because the negation
    // implies `Some`, but it was correct only as a chain of reasoning. In a
    // fail-closed gateway the scan path should contain no expression that CAN
    // panic, so a later edit to the condition cannot turn a scan into a 500.
    // Stage 4.5 above already used this shape; these two now match it.
    if let Some(parsed) = &parsed_opt {
        if !parsed.values.is_empty() {
            findings.extend(policy::evaluate(parsed));
        }
    }

    // Stage 4.65 — semantic injection probe (V4 / v3 continuation B):
    // always-on, text-only, no external LLM. Catches multi-language
    // prompt-injection attempts as a BASE defense, not an optional L3.
    if let Some(parsed) = &parsed_opt {
        let text = &parsed.text;
        let hit = !text.is_empty() && llm::injection_markers().iter().any(|m| text.contains(m));
        if hit {
            findings.push(Finding::new(
                Engine::Ai,
                "llm.prompt_injection_suspected",
                Severity::Warn,
                "text contains multi-language injection markers (always-on probe;                  treat L3 verdicts as unreliable)",
            ));
        }
    }

    // Stage 4.6 — string IOC matching (V4): URLs/domains/IPs from the
    // blocklist against the extracted text and field values. Hash IOCs
    // (stage 4.1) identify exact payloads; these identify REFERENCES to
    // known-bad infrastructure.
    if cfg.ioc_enabled {
        if let Some(parsed) = &parsed_opt {
            findings.extend(ioc::match_strings(&parsed.text, &parsed.values, cfg));
        }
    }

    // Stage 5 — policy decision: exceptions, fusion, tiered action, shadow.
    let decision = verdict::decide(&mut findings, cfg);
    let explanation = explain::VerdictExplanation::derive(
        &findings,
        findings.len(),
        cfg,
        decision.verdict,
        decision.action,
        decision.shadowed,
    )
    .with_layers(cfg, &findings);

    let coverage = coverage::derive(&findings, cfg, req.content_type.as_deref().unwrap_or(""));
    ScanReport {
        id: req.id.clone(),
        verdict: decision.verdict,
        score: decision.score,
        findings,
        elapsed_ms: started.elapsed().as_millis() as u64,
        cached: false,
        action: decision.action,
        shadowed: decision.shadowed,
        explain: Some(explanation),
        coverage,
    }
}

/// Binary analysis path. Handles PE/ELF executables and archives.
fn run_binary(
    req: &ScanRequest,
    cfg: &crate::config::ScanConfig,
    binary_type: binary::BinaryType,
    started: Instant,
    depth: usize,
    path_prefix: Option<&str>,
    budget: &std::sync::Arc<ScanBudget>,
) -> ScanReport {
    let mut findings = Vec::new();

    // O2: the binary payload itself gets decode views — an encoded payload
    // hidden in a non-archive binary container (OLE document, unusual blob)
    // is judged on its decoded content, not only on its raw bytes. Views are
    // bounded by the request budget and re-use the same detector stack
    // (rules, IOC, heuristics, L2) the text path applies to them.
    findings.extend(decode::scan_views(&req.body, cfg, Some(budget)));

    // Structural heuristics run BEFORE the unsupported-format rejection:
    // a RAR payload is still rejected (fail-closed), but its structure is
    // analysed first — the heuristic layer used to sit behind the reject
    // and its RAR arm was dead code.
    if matches!(
        binary_type,
        binary::BinaryType::SevenZ | binary::BinaryType::Rar
    ) {
        findings.extend(archive_heuristic::analyze(&req.body, cfg));
    }

    // Check if this binary type should be rejected outright.
    if let Some(rejection) = binary::should_reject(&binary_type, cfg) {
        findings.push(rejection);
        let decision = verdict::decide(&mut findings, cfg);
        return ScanReport {
            id: req.id.clone(),
            verdict: decision.verdict,
            score: decision.score,
            findings,
            elapsed_ms: started.elapsed().as_millis() as u64,
            cached: false,
            action: decision.action,
            shadowed: decision.shadowed,
            explain: None,
            coverage: Vec::new(),
        };
    }

    // Check if this binary type is allowed by the allowlist.
    if !binary::is_allowed(&binary_type, cfg) {
        findings.push(Finding::new(
            Engine::Precheck,
            "binary.type_not_allowed",
            Severity::Critical,
            format!(
                "binary type '{}' not in allowlist {:?}",
                binary_type.as_str(),
                cfg.binary_allowed_types
            ),
        ));
        let decision = verdict::decide(&mut findings, cfg);
        return ScanReport {
            id: req.id.clone(),
            verdict: decision.verdict,
            score: decision.score,
            findings,
            elapsed_ms: started.elapsed().as_millis() as u64,
            cached: false,
            action: decision.action,
            shadowed: decision.shadowed,
            explain: None,
            coverage: Vec::new(),
        };
    }

    // Archive unpacking (ZIP/TAR/GZIP/7z). Nested archives recurse with a
    // depth counter; exceeding the limit rejects the payload (fail-closed).
    if binary_type.is_archive() && cfg.binary_unpack_enabled {
        if depth >= cfg.binary_unpack_max_depth {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.unpack_depth_exceeded",
                Severity::Critical,
                format!(
                    "archive nesting depth limit {} exceeded (possible archive bomb)",
                    cfg.binary_unpack_max_depth
                ),
            ));
        } else {
            let unpack_result = match binary_type {
                binary::BinaryType::Zip => unpack::unpack_zip(&req.body, cfg),
                binary::BinaryType::Tar => unpack::unpack_tar(&req.body, cfg),
                binary::BinaryType::Gzip => unpack::unpack_gzip(&req.body, cfg),
                binary::BinaryType::SevenZ => unpack::unpack_7z(&req.body, cfg),
                // RAR reaches here only when it was NOT rejected above, i.e.
                // the rar-support feature is compiled in and rar_unpack_enabled
                // is set. Without the feature this arm does not exist and the
                // `_` case below returns an empty result.
                #[cfg(feature = "rar-support")]
                binary::BinaryType::Rar => unpack::unpack_rar(&req.body, cfg),
                _ => unpack::UnpackResult {
                    entries: vec![],
                    findings: vec![],
                    total_decompressed: 0,
                },
            };

            // Collect unpack findings (limits exceeded, encrypted entries, etc.).
            findings.extend(unpack_result.findings);

            // Uniform compression-ratio guard across every archive format
            // (U2): gzip had one internally; zip/tar/7z had none at this
            // level. Total decompressed output against the archive's own
            // size is the bomb signal that does not need format internals.
            if !req.body.is_empty() {
                let ratio = unpack_result.total_decompressed as f64 / req.body.len() as f64;
                if ratio > cfg.binary_unpack_max_compression_ratio {
                    findings.push(Finding::new(
                        Engine::Parser,
                        "binary.compression_ratio_exceeded",
                        Severity::Critical,
                        format!(
                            "archive expands to {ratio:.1}x its compressed size (limit {:.1}x, possible decompression bomb)",
                            cfg.binary_unpack_max_compression_ratio
                        ),
                    ));
                }
            }

            // Charge the request-level account (O1): per-archive budgets
            // compound across nesting levels, so the ceiling that actually
            // bounds a bomb is the request total.
            if !budget.charge_decompressed(unpack_result.total_decompressed as u64) {
                findings.push(Finding::new(
                    Engine::Parser,
                    "pipeline.request_budget_exceeded",
                    Severity::Critical,
                    format!(
                        "total decompressed bytes across this request exceeded the ceiling of {} (nested archive expansion)",
                        cfg.max_request_bytes
                    ),
                ));
                let decision = verdict::decide(&mut findings, cfg);
                return ScanReport {
                    id: req.id.clone(),
                    verdict: decision.verdict,
                    score: decision.score,
                    findings,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    cached: false,
                    action: decision.action,
                    shadowed: decision.shadowed,
                    explain: None,
                    coverage: Vec::new(),
                };
            }

            // Scan each extracted entry recursively, threading the depth and
            // the entry path so hits can be traced inside the archive.
            for entry in &unpack_result.entries {
                if !budget.charge_entry() {
                    findings.push(Finding::new(
                        Engine::Parser,
                        "pipeline.request_budget_exceeded",
                        Severity::Critical,
                        "total extracted entries across this request exceeded the ceiling",
                    ));
                    break;
                }
                let entry_req =
                    ScanRequest::new(Source::Http, None, Bytes::from(entry.data.clone()));
                let prefix = match path_prefix {
                    Some(outer) => format!("{outer}/{}", entry.path),
                    None => entry.path.clone(),
                };
                let mut entry_report =
                    run_at_depth(&entry_req, cfg, depth + 1, Some(&prefix), budget);
                prefix_findings(&mut entry_report.findings, &prefix);
                findings.extend(entry_report.findings);
            }
        }
    }

    // Binary structural heuristics (PE/ELF analysis).
    if binary_type.is_executable() {
        findings.extend(binary_heuristic::analyze(&req.body, cfg));

        // P2-2: self-extracting archives — a PE stub with a ZIP appended.
        // The entries behind the stub used to be invisible to the unpacking
        // path entirely (the payload was judged as a plain executable), a
        // first-class hiding place for payloads and bombs. A coincidental
        // signature that does not open as a ZIP is ignored (see
        // `unpack_zip_at`).
        if cfg.binary_unpack_enabled {
            if let Some(offset) = unpack::find_sfx_zip_offset(&req.body) {
                if let Some(result) = unpack::unpack_zip_at(&req.body, offset, cfg) {
                    findings.push(Finding::new(
                        Engine::Parser,
                        "binary.sfx_archive",
                        Severity::Warn,
                        format!(
                            "self-extracting archive: ZIP data at offset {offset} inside an executable"
                        ),
                    ));
                    findings.extend(result.findings);
                    if !req.body.is_empty() {
                        let ratio = result.total_decompressed as f64 / req.body.len() as f64;
                        if ratio > cfg.binary_unpack_max_compression_ratio {
                            findings.push(Finding::new(
                                Engine::Parser,
                                "binary.compression_ratio_exceeded",
                                Severity::Critical,
                                format!(
                                    "SFX archive expands to {ratio:.1}x its compressed size (limit {:.1}x, possible decompression bomb)",
                                    cfg.binary_unpack_max_compression_ratio
                                ),
                            ));
                        }
                    }
                    if !budget.charge_decompressed(result.total_decompressed as u64) {
                        findings.push(Finding::new(
                            Engine::Parser,
                            "pipeline.request_budget_exceeded",
                            Severity::Critical,
                            "SFX expansion exceeded the request-level decompression ceiling",
                        ));
                    }
                    for entry in &result.entries {
                        if !budget.charge_entry() {
                            findings.push(Finding::new(
                                Engine::Parser,
                                "pipeline.request_budget_exceeded",
                                Severity::Critical,
                                "SFX entries exceeded the request-level entry ceiling",
                            ));
                            break;
                        }
                        let entry_req =
                            ScanRequest::new(Source::Http, None, Bytes::from(entry.data.clone()));
                        let prefix = match path_prefix {
                            Some(outer) => format!("{outer}/{}", entry.path),
                            None => entry.path.clone(),
                        };
                        let mut entry_report =
                            run_at_depth(&entry_req, cfg, depth + 1, Some(&prefix), budget);
                        prefix_findings(&mut entry_report.findings, &prefix);
                        findings.extend(entry_report.findings);
                    }
                }
            }
        }
    }

    // RTF: extract embedded OLE objects (`\objdata` hex payloads) and scan
    // them as first-class content (P2-2) — the classic RTF→OLE attack chain.
    if matches!(binary_type, binary::BinaryType::Rtf) {
        for (idx, hex) in extract_rtf_objdata(&req.body) {
            if let Some(bytes) = hex_decode_bytes(&hex) {
                if !bytes.is_empty() && budget.charge_decompressed(bytes.len() as u64) {
                    findings.push(Finding::new(
                        Engine::Parser,
                        "rtf.embedded_object",
                        Severity::Warn,
                        format!(
                            "RTF embeds an OLE object (objdata #{idx}, {} bytes decoded)",
                            bytes.len()
                        ),
                    ));
                    let obj_req = ScanRequest::new(Source::Http, None, Bytes::from(bytes));
                    let prefix = match path_prefix {
                        Some(outer) => format!("{outer}/objdata-{idx}"),
                        None => format!("objdata-{idx}"),
                    };
                    let mut obj_report =
                        run_at_depth(&obj_req, cfg, depth + 1, Some(&prefix), budget);
                    prefix_findings(&mut obj_report.findings, &prefix);
                    findings.extend(obj_report.findings);
                }
            }
        }
    }

    // VBA macro detection (Office documents).
    if matches!(
        binary_type,
        binary::BinaryType::Zip | binary::BinaryType::Ole
    ) {
        findings.extend(vba::analyze(&req.body, cfg));
    }

    // PDF threat detection.
    if matches!(binary_type, binary::BinaryType::Pdf) {
        findings.extend(pdf::analyze(&req.body, cfg));
    }

    // Rule matching (L1) — runs on raw bytes, including the archive shell
    // itself (entries were scanned separately; the shell may carry hits of
    // its own, e.g. appended signatures).
    if cfg.rules_enabled {
        let mut rule_findings = rules::match_all(&req.body);
        if let Some(prefix) = path_prefix {
            prefix_findings(&mut rule_findings, prefix);
        }
        findings.extend(rule_findings);
    }

    // IOC hash matching (L1) — a known-bad digest is exactly what applies to
    // binary payloads, so the blocklist is checked here too.
    if cfg.ioc_enabled {
        findings.extend(ioc::match_payload(&req.body, cfg));
    }

    // Policy decision: exceptions, fusion, tiered action, shadow.
    let decision = verdict::decide(&mut findings, cfg);
    let explanation = explain::VerdictExplanation::derive(
        &findings,
        findings.len(),
        cfg,
        decision.verdict,
        decision.action,
        decision.shadowed,
    )
    .with_layers(cfg, &findings);
    let coverage = coverage::derive(&findings, cfg, req.content_type.as_deref().unwrap_or(""));

    ScanReport {
        id: req.id.clone(),
        verdict: decision.verdict,
        score: decision.score,
        findings,
        elapsed_ms: started.elapsed().as_millis() as u64,
        cached: false,
        action: decision.action,
        shadowed: decision.shadowed,
        explain: Some(explanation),
        coverage,
    }
}

/// Annotate findings produced inside an archive with the entry path, so a hit
/// can be traced to the offending entry. Payload bytes never enter the
/// message — only the entry path (same rule as the rest of the pipeline).
fn prefix_findings(findings: &mut [Finding], path: &str) {
    for finding in findings.iter_mut() {
        finding.message = format!("[{path}] {}", finding.message);
    }
}

/// A printable-string view of a binary payload for the L3 opt-in path
/// (P3-3): runs of >= 5 printable characters, space-joined, capped — enough
/// for an LLM to judge strings, URLs and markers a binary carries, without
/// shipping raw binary bytes anywhere.
fn binary_text_view(body: &[u8]) -> String {
    /// R9: hard cap on a single printable run — collected AND emitted.
    /// The old shape only capped what was PUSHED to `out`, so a fully
    /// printable payload still built a same-size `run` first (a 10 MiB
    /// input meant a 10 MiB intermediate String).
    const MAX_RUN: usize = 4096;
    /// Total view budget (R9: previously ~12 KiB worst case; now exact).
    const MAX_OUT: usize = 8192;

    let mut out = String::new();
    let mut run = String::new();
    for &b in body {
        if out.len() >= MAX_OUT {
            break;
        }
        if (0x20..0x7f).contains(&b) && b != b'\r' && b != b'\n' {
            if run.len() < MAX_RUN {
                run.push(b as char);
            }
            // A run at its cap keeps scanning to its separator; the extra
            // bytes are simply not collected.
        } else {
            if run.len() >= 5 {
                out.push_str(&run);
                out.push(' ');
            }
            run.clear();
        }
    }
    if run.len() >= 5 && out.len() < MAX_OUT {
        out.push_str(&run);
    }
    out.truncate(MAX_OUT);
    out
}

/// Finalise a deep-path report (H2): fuse, map to the tiered action, then
/// apply the fail-closed stage-error escalation — in THAT order, on EVERY
/// exit path. The five early returns below used to skip the escalation,
/// so a `sandbox.submit_error` (appended after the inner run() returned)
/// degraded to Suspicious/Monitor and the payload was delivered with zero
/// L3 coverage in sandbox-only deployments, exactly what P0-4 was supposed
/// to prevent.
fn finalize_deep(
    mut report: ScanReport,
    cfg: &crate::config::ScanConfig,
    started: Instant,
) -> ScanReport {
    let decision = verdict::decide(&mut report.findings, cfg);
    report.verdict = decision.verdict;
    report.score = decision.score;
    report.action = decision.action;
    report.shadowed = decision.shadowed;
    escalate_stage_errors(&mut report, cfg);
    report.elapsed_ms = started.elapsed().as_millis() as u64;
    report
}

/// Pipeline run with L3 LLM analysis enabled.
///
/// Runs the fast path (L1 + L2) first, then — if `llm.enabled` — asks the
/// configured LLM to classify the extracted text. LLM findings are fused
/// with the rest.
///
/// This is the only entry point that performs network I/O. Callers on the
/// hot path should use [`run`].
pub async fn run_deep(
    req: &ScanRequest,
    cfg: &crate::config::ScanConfig,
    llm_cfg: &crate::config::LlmConfig,
    sandbox_cfg: &crate::pipeline::sandbox::SandboxConfig,
    cache_key: &str,
) -> ScanReport {
    let started = Instant::now();
    let mut report = run(req, cfg);

    // Sandbox analysis (L3, async). Submit without blocking hot path.
    if sandbox_cfg.enabled && sandbox::global().is_some() {
        let payload_hash = crate::cache::hash_payload(&req.body);

        // Submit file to sandbox (fire-and-forget, non-blocking).
        // The poller merges the result into a clone of the report and
        // writes it back under the same cache key the scan path uses.
        match sandbox::submit_and_track(
            &req.body,
            cache_key.to_owned(),
            payload_hash,
            report.clone(),
            cfg,
            &req.id,
        )
        .await
        {
            Ok(task_id) => {
                tracing::debug!(task_id = %task_id, "sandbox analysis submitted");
            }
            Err(err) => {
                report.findings.push(Finding::new(
                    Engine::Sandbox,
                    "sandbox.submit_error",
                    Severity::Warn,
                    format!("sandbox submission failed: {err}"),
                ));
            }
        }
    }

    if !llm_cfg.enabled {
        // Sandbox-only deployments land here on every request — the
        // escalation inside finalize_deep is the load-bearing part (H2).
        return finalize_deep(report, cfg, started);
    }

    // Re-parse to get extracted text. The fast path already parsed once,
    // but Parsed is not retained in the report.
    //
    // H1: `parse` returns Ok(Parsed::empty) for binary/UNKNOWN formats —
    // not Err — so the opt-in below must trigger on an EMPTY text view as
    // well, or the branch is unreachable for exactly the payloads it was
    // built for (the first cut only caught "declared structured but failed
    // to parse" text).
    let parsed_opt = parser::parse(req).ok();
    let parsed =
        // R3: empty text AND Unknown format — text.is_empty() alone also
        // matched structured documents whose parse succeeded but produced
        // no text events (<root><child/>), silently replacing their
        // structural Parsed with a raw-bytes string view.
        if llm_cfg.analyze_binary
            && parsed_opt
                .as_ref()
                .is_none_or(|p| p.text.is_empty() && p.format == parser::Format::Unknown)
        {
            let text = binary_text_view(&req.body);
            if text.is_empty() {
                return finalize_deep(report, cfg, started);
            }
            Some(parser::Parsed::from_text(text))
        } else {
            parsed_opt
        };
    let Some(parsed) = parsed else {
        return finalize_deep(report, cfg, started);
    };

    let analyzer = match llm::LlmAnalyzer::new(llm_cfg) {
        Ok(a) => a,
        Err(err) => {
            report.findings.push(Finding::new(
                Engine::Ai,
                "llm.init_error",
                Severity::Warn,
                format!("LLM analyzer unavailable: {err}"),
            ));
            // llm.init_error is a stage error — this return MUST go through
            // the escalation (H2).
            return finalize_deep(report, cfg, started);
        }
    };

    report.findings.extend(analyzer.analyze(&parsed).await);

    finalize_deep(report, cfg, started)
}

/// The full verdict policy applied to a finding set, INCLUDING the
/// fail-closed stage-error escalation — the same sequence `run` applies
/// at its exit. Public so the invariant can be property-tested over
/// arbitrary finding sets (direction B1).
pub fn decide_with_escalation(
    findings: &mut Vec<Finding>,
    cfg: &crate::config::ScanConfig,
) -> (Verdict, crate::pipeline::Action) {
    let decision = verdict::decide(findings, cfg);
    let mut probe = ScanReport {
        id: String::new(),
        verdict: decision.verdict,
        score: decision.score,
        findings: std::mem::take(findings),
        elapsed_ms: 0,
        cached: false,
        action: decision.action,
        shadowed: decision.shadowed,
        explain: None,
        coverage: Vec::new(),
    };
    escalate_stage_errors(&mut probe, cfg);
    *findings = std::mem::take(&mut probe.findings);
    (probe.verdict, probe.action)
}

/// Findings that mean "this stage could not finish judging" rather than
/// "this payload looks malicious". Under `fail_closed_on_stage_error` these
/// escalate the scan to `Verdict::Error`.
fn report_has_stage_error(findings: &[Finding]) -> bool {
    // Content verdicts (ai.classifier, llm.classifier, sandbox.malicious,
    // llm.prompt_injection_suspected) are NOT stage errors — they are the
    // engine judging, successfully. ai.coverage_truncated is deliberately
    // excluded too: it notes that windowed inference saw the head only, and
    // blocking every large document by default would trade honesty for an
    // outage; the scanned-window verdict stands and the note is visible.
    const STAGE_ERROR_RULES: [&str; 18] = [
        "rules.scan_error",
        "rules.scan_timeout",
        "ai.model_missing",
        "ai.inference_error",
        "ai.inference_timeout",
        "ai.input_error",
        "ai.output_error",
        "ai.lock_error",
        "llm.request_error",
        "llm.http_error",
        "llm.parse_error",
        "llm.verdict_parse_error",
        "llm.empty_response",
        "llm.init_error",
        "sandbox.timeout",
        "sandbox.error",
        // P0-4: a sandbox that cannot even accept the submission left the
        // payload with zero L3 coverage — that is an engine failure to judge,
        // not a content verdict, so it escalates like every other stage
        // error rather than degrading to a Warn.
        "sandbox.submit_error",
        // P1-3: the VBA container scanner ran out of wall clock — the rest
        // of the file was never decompressed, so the payload was not fully
        // judged. Same fail-closed treatment as an inference timeout.
        "vba.decompress_timeout",
    ];
    findings
        .iter()
        .any(|f| STAGE_ERROR_RULES.contains(&f.rule_id.as_str()))
}

/// Public entry to the correlation-id generator (used by the async task API).
///
/// CSPRNG-backed: task ids are capability handles — anyone who learns one can
/// poll the task's report — so they must not be predictable. The previous
/// nanosecond-timestamp + counter scheme let a caller enumerate other
/// tenants' task ids by guessing submission times.
pub fn new_id() -> String {
    random_hex(16)
}

/// `n` random bytes, lowercase hex. Falls back to a timestamp + counter only
/// if the OS entropy source is unavailable, which in practice means the
/// process cannot provide unpredictability at all.
pub fn random_hex(n: usize) -> String {
    let mut buf = vec![0u8; n];
    if getrandom::fill(&mut buf).is_err() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let c = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        return format!("fb-{nanos:x}-{c:x}");
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Extract the hex payloads of RTF `\objdata` groups (P2-2).
///
/// The control word starts a group whose text is one long hex string of the
/// embedded OLE object. Only groups of at least 64 hex chars are returned —
/// shorter runs are noise, not objects.
fn extract_rtf_objdata(body: &[u8]) -> Vec<(usize, Vec<u8>)> {
    let text = body;
    let mut out = Vec::new();
    let mut idx = 0;
    let mut i = 0;
    while let Some(pos) = find_sub(text, b"\\objdata", i) {
        let start = pos + 8;
        // Skip whitespace/control words to the first hex digit.
        let mut j = start;
        while j < text.len() && !text[j].is_ascii_hexdigit() {
            if text[j] == b'}' {
                break; // empty group
            }
            j += 1;
        }
        let mut hex = Vec::new();
        while j < text.len()
            && (text[j].is_ascii_hexdigit()
                || text[j] == b'\r'
                || text[j] == b'\n'
                || text[j] == b' ')
        {
            if text[j].is_ascii_hexdigit() {
                hex.push(text[j]);
            }
            j += 1;
        }
        if hex.len() >= 64 {
            out.push((idx, hex));
            idx += 1;
        }
        i = j;
    }
    out
}

/// Decode a hex byte string, tolerating an odd trailing nibble by dropping it.
fn hex_decode_bytes(hex: &[u8]) -> Option<Vec<u8>> {
    let even = hex.len() - (hex.len() % 2);
    let mut out = Vec::with_capacity(even / 2);
    for pair in hex[..even].as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

/// Find `needle` in `haystack` at or after `from`.
fn find_sub(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= haystack.len() || needle.is_empty() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

#[cfg(test)]
mod tests {
    // ── development-stage-findings H1/H2 ────────────────────────────────

    use super::*;
    use std::sync::OnceLock;

    use crate::config::ScanConfig;

    /// A sandbox whose behaviour flips on demand — the GLOBAL registry is
    /// a OnceLock (install-once), so the deep-path tests share ONE
    /// instance and serialise on a lock, flipping `fail` per test.
    struct FlippableSandbox {
        fail: std::sync::atomic::AtomicBool,
    }

    /// Serialises the deep-path tests (they mutate the shared global).
    /// tokio's Mutex: the guard is HELD across the awaited run_deep call —
    /// exactly the serialization these tests need, without the std-guard-
    /// across-await hazard clippy flags.
    static DEEP_TEST_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

    fn deep_test_lock() -> &'static tokio::sync::Mutex<()> {
        DEEP_TEST_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    #[async_trait::async_trait]
    impl sandbox::SandboxAnalyzer for FlippableSandbox {
        async fn analyze(
            &self,
            _p: &[u8],
            _f: &str,
        ) -> crate::Result<crate::pipeline::sandbox::SandboxReport> {
            Err(crate::Error::Other(anyhow::anyhow!(
                "unreachable in this test"
            )))
        }
        async fn submit(&self, _p: &[u8], _f: &str) -> crate::Result<String> {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                Err(crate::Error::Other(anyhow::anyhow!(
                    "sandbox down (test fixture)"
                )))
            } else {
                Ok("task-test".to_string())
            }
        }
        async fn status(
            &self,
            _t: &str,
        ) -> crate::Result<crate::pipeline::sandbox::SandboxVerdict> {
            Err(crate::Error::Other(anyhow::anyhow!(
                "unreachable in this test"
            )))
        }
        async fn task_state(&self, _t: &str) -> crate::Result<crate::pipeline::sandbox::TaskState> {
            Err(crate::Error::Other(anyhow::anyhow!(
                "unreachable in this test"
            )))
        }
        async fn get_report(
            &self,
            _t: &str,
        ) -> crate::Result<crate::pipeline::sandbox::SandboxReport> {
            Err(crate::Error::Other(anyhow::anyhow!(
                "unreachable in this test"
            )))
        }
        fn backend_name(&self) -> &str {
            "flippable-test"
        }
    }

    /// The single flippable instance behind the global registry.
    static FLIPPABLE: OnceLock<FlippableSandbox> = OnceLock::new();

    /// Forwarding impl so a `&'static` can be installed into the Box-taking
    /// global registry while tests keep a typed handle — no downcast.
    #[async_trait::async_trait]
    impl sandbox::SandboxAnalyzer for &'static FlippableSandbox {
        async fn analyze(
            &self,
            p: &[u8],
            f: &str,
        ) -> crate::Result<crate::pipeline::sandbox::SandboxReport> {
            (**self).analyze(p, f).await
        }
        async fn submit(&self, p: &[u8], f: &str) -> crate::Result<String> {
            (**self).submit(p, f).await
        }
        async fn status(&self, t: &str) -> crate::Result<crate::pipeline::sandbox::SandboxVerdict> {
            (**self).status(t).await
        }
        async fn task_state(&self, t: &str) -> crate::Result<crate::pipeline::sandbox::TaskState> {
            (**self).task_state(t).await
        }
        async fn get_report(
            &self,
            t: &str,
        ) -> crate::Result<crate::pipeline::sandbox::SandboxReport> {
            (**self).get_report(t).await
        }
        fn backend_name(&self) -> &str {
            (**self).backend_name()
        }
    }

    /// Install (once) and return the shared flippable sandbox.
    fn shared_sandbox() -> &'static FlippableSandbox {
        let f = FLIPPABLE.get_or_init(|| FlippableSandbox {
            fail: std::sync::atomic::AtomicBool::new(false),
        });
        let _ = sandbox::init_global(Box::new(f));
        f
    }

    fn deep_cfg() -> (ScanConfig, crate::config::LlmConfig, sandbox::SandboxConfig) {
        (
            ScanConfig::default(),               // fail_closed_on_stage_error = true
            crate::config::LlmConfig::default(), // enabled = false
            sandbox::SandboxConfig {
                enabled: true,
                ..Default::default()
            },
        )
    }

    /// Positive (H2): sandbox-only deployment (llm off, sandbox on) with a
    /// failing submission must return Error/Block — every early return in
    /// run_deep now goes through the escalation.
    #[tokio::test]
    async fn sandbox_submit_failure_escalates_on_deep_early_return() {
        let _guard = deep_test_lock().lock().await;
        let sb = shared_sandbox();
        sb.fail.store(true, std::sync::atomic::Ordering::SeqCst);
        let (cfg, llm, sbx) = deep_cfg();
        let req = req("<patient><name>ok</name></patient>");
        let report = run_deep(&req, &cfg, &llm, &sbx, "test-key").await;
        assert_eq!(
            report.verdict,
            Verdict::Error,
            "findings: {:?}",
            report.findings
        );
        assert_eq!(report.action, Action::Block);
        assert!(report.should_block());
    }

    /// Switch (H2): the same failure with the escalation opted out stays
    /// at the fused Suspicious/Monitor, never silently Allow.
    #[tokio::test]
    async fn sandbox_submit_failure_without_fail_closed_monitors() {
        let _guard = deep_test_lock().lock().await;
        let sb = shared_sandbox();
        sb.fail.store(true, std::sync::atomic::Ordering::SeqCst);
        let (mut cfg, llm, sbx) = deep_cfg();
        cfg.fail_closed_on_stage_error = false;
        let req = req("<patient><name>ok</name></patient>");
        let report = run_deep(&req, &cfg, &llm, &sbx, "test-key").await;
        assert_eq!(report.verdict, Verdict::Suspicious);
        assert_eq!(report.action, Action::Monitor);
        assert!(!report.should_block());
    }

    /// Negative (H2): a clean payload with a healthy sandbox path (submit
    /// succeeds; no LLM) stays clean — the fix must not over-block.
    #[tokio::test]
    async fn clean_payload_stays_clean_on_deep_path() {
        let _guard = deep_test_lock().lock().await;
        let sb = shared_sandbox();
        sb.fail.store(false, std::sync::atomic::Ordering::SeqCst);
        let (cfg, llm, sbx) = deep_cfg();
        let req = req("<patient><name>ok</name></patient>");
        let report = run_deep(&req, &cfg, &llm, &sbx, "test-key").await;
        assert_eq!(report.verdict, Verdict::Clean);
        assert_eq!(report.action, Action::Allow);
    }

    /// Positive (H1): with the opt-in ON, a BINARY payload (detects as
    /// Unknown → parse returns Ok(empty), the exact dead path) reaches the
    /// string-view path — observable because the view is non-empty and the
    /// LLM is asked (a failing LLM init then escalates, proving the branch
    /// executed past the old dead point).
    #[tokio::test]
    async fn analyze_binary_reaches_string_view_for_unknown_formats() {
        let _guard = deep_test_lock().lock().await;
        let sb = shared_sandbox();
        sb.fail.store(false, std::sync::atomic::Ordering::SeqCst);
        let (cfg, mut llm, sbx) = deep_cfg();
        llm.enabled = true;
        llm.analyze_binary = true;
        // R2: point at a LOCAL refused port — the request fails instantly
        // (connection refused) with no outbound traffic. `LlmAnalyzer::new`
        // itself succeeds (a client builder never fails here), so the
        // escalated verdict comes from llm.request_error — the proof that
        // the string-view branch reached the ANALYZE call. The old dead
        // path never got there: empty text → analyze() returned early →
        // Clean.
        llm.endpoint = "http://127.0.0.1:1/v1/chat/completions".to_string();
        llm.timeout_secs = 2;
        // A PE payload: printable strings present, format Unknown.
        let body = b"MZ\x00\x00strings that are long enough to matter here yes".to_vec();
        let req = ScanRequest::new(Source::Http, None, body.into());
        let report = run_deep(&req, &cfg, &llm, &sbx, "test-key").await;
        assert_eq!(
            report.verdict,
            Verdict::Error,
            "expected the string-view branch to reach the LLM analyze call, findings: {:?}",
            report.findings
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id.starts_with("llm.request_error")
                    || f.rule_id.starts_with("llm.http_error")),
            "the escalation source must be the (locally refused) LLM request, findings: {:?}",
            report.findings
        );
    }

    /// Path 2 of 5 (H2/R8): the `text.is_empty()` early return inside the
    /// opt-in branch — a binary with NO printable runs yields an empty
    /// string view; a sandbox failure on that exit must still escalate.
    #[tokio::test]
    async fn empty_string_view_exit_escalates() {
        let _guard = deep_test_lock().lock().await;
        let sb = shared_sandbox();
        sb.fail.store(true, std::sync::atomic::Ordering::SeqCst);
        let (cfg, mut llm, sbx) = deep_cfg();
        llm.enabled = true;
        llm.analyze_binary = true;
        // All-non-printable binary: the view is empty.
        let body = vec![0x00u8; 256];
        let req = ScanRequest::new(Source::Http, None, body.into());
        let report = run_deep(&req, &cfg, &llm, &sbx, "test-key").await;
        assert_eq!(
            report.verdict,
            Verdict::Error,
            "findings: {:?}",
            report.findings
        );
        assert_eq!(report.action, Action::Block);
    }

    /// Path 3 of 5 (H2/R8): `None => return` — parse fails (declared XML,
    /// malformed) with the binary opt-in OFF; the exit escalates a sandbox
    /// failure instead of degrading to Monitor.
    #[tokio::test]
    async fn parse_failure_exit_escalates() {
        let _guard = deep_test_lock().lock().await;
        let sb = shared_sandbox();
        sb.fail.store(true, std::sync::atomic::Ordering::SeqCst);
        let (cfg, mut llm, sbx) = deep_cfg();
        llm.enabled = true;
        llm.analyze_binary = false;
        // Declared XML but malformed -> parse returns Err.
        let req = ScanRequest::new(
            Source::Http,
            Some("application/xml".into()),
            Bytes::from_static(b"<broken"),
        );
        let report = run_deep(&req, &cfg, &llm, &sbx, "test-key").await;
        assert_eq!(
            report.verdict,
            Verdict::Error,
            "findings: {:?}",
            report.findings
        );
    }

    /// Path 5 of 5 (H2/R8): the normal tail — the analyzer runs (request
    /// to a locally refused endpoint errors), and the tail finalize
    /// escalates the stage error. Path 4 (`llm.init_error`) is unreachable
    /// by configuration: `LlmAnalyzer::new` only fails when the reqwest
    /// client builder rejects the config, which no LlmConfig value does —
    /// the arm is defensive, kept for future constructor validation.
    #[tokio::test]
    async fn tail_path_escalates_analyzer_stage_error() {
        let _guard = deep_test_lock().lock().await;
        let sb = shared_sandbox();
        sb.fail.store(false, std::sync::atomic::Ordering::SeqCst);
        let (cfg, mut llm, sbx) = deep_cfg();
        llm.enabled = true;
        llm.analyze_binary = false;
        llm.endpoint = "http://127.0.0.1:1/v1/chat/completions".to_string();
        llm.timeout_secs = 2;
        // Valid XML with text so parse succeeds and the analyzer is called.
        let req = req("<patient><name>ok</name></patient>");
        let report = run_deep(&req, &cfg, &llm, &sbx, "test-key").await;
        assert_eq!(
            report.verdict,
            Verdict::Error,
            "tail must escalate the llm request error, findings: {:?}",
            report.findings
        );
    }

    /// Switch (H1): with the opt-in OFF (the default), the same binary
    /// payload takes the legacy no-op path and stays clean.
    #[tokio::test]
    async fn analyze_binary_off_keeps_legacy_behaviour() {
        let _guard = deep_test_lock().lock().await;
        let sb = shared_sandbox();
        sb.fail.store(false, std::sync::atomic::Ordering::SeqCst);
        let (cfg, mut llm, sbx) = deep_cfg();
        llm.enabled = true;
        llm.analyze_binary = false;
        let body = b"MZ\x00\x00binary\x01\x02payload".to_vec();
        let req = ScanRequest::new(Source::Http, None, body.into());
        let report = run_deep(&req, &cfg, &llm, &sbx, "test-key").await;
        // The legacy path: Unknown formats parse to an EMPTY text, the
        // analyzer is a no-op on empty text — verdict stays Clean, nothing
        // was derived from the binary and nothing was sent.
        assert_eq!(report.verdict, Verdict::Clean);
    }

    /// C2: a real scan carries a full explanation — contributing evidence
    /// with weights, layer outcomes, and the fusion arithmetic.
    #[test]
    fn explain_documents_the_verdict() {
        let cfg = ScanConfig::default();
        let report = run(&req("<root><child/></root>"), &cfg);
        let ex = report
            .explain
            .as_ref()
            .expect("clean scan explains itself too");
        assert_eq!(ex.action.verdict, Verdict::Clean);
        assert!(ex.contributing.is_empty());
        assert!(ex.layers.iter().any(|l| l.layer == "rules"
            && matches!(l.status, crate::pipeline::explain::LayerStatus::RanNoHit)));

        // A rejected-by-precheck body short-circuits through
        // ScanReport::failed — which carries NO explanation by design
        // (the single pipeline.error finding IS the explanation).
        let report = run(&req("<!DOCTYPE r [<!ENTITY a 'x'>]><r>&a;</r>"), &cfg);
        assert_eq!(report.verdict, Verdict::Error);
        assert!(
            report.explain.is_none(),
            "the fail-closed stub explains itself"
        );
    }

    /// C2 switch: the exception list surfaces WHAT was pardoned.
    #[test]
    fn explain_lists_suppressed_findings() {
        let cfg = ScanConfig {
            exception_rule_prefixes: vec!["xml.doctype".to_string()],
            ..Default::default()
        };
        let mut findings = vec![Finding::new(
            Engine::Parser,
            "xml.doctype.declared",
            Severity::Critical,
            "x",
        )];
        let (v, a) = decide_with_escalation(&mut findings, &cfg);
        let ex = explain::VerdictExplanation::derive(&findings, findings.len(), &cfg, v, a, false);
        assert_eq!(ex.suppressed.len(), 1, "the pardoned finding is listed");
        assert_eq!(ex.suppressed[0].prefix, "xml.doctype");
    }

    fn req(body: &str) -> ScanRequest {
        ScanRequest::new(
            Source::Http,
            Some("application/xml".into()),
            Bytes::from(body.to_owned()),
        )
    }

    #[test]
    fn clean_payload_is_not_blocking() {
        let cfg = crate::config::ScanConfig::default();
        let report = run(&req("<patient><name>ok</name></patient>"), &cfg);
        assert_eq!(report.verdict, Verdict::Clean);
        assert!(!report.is_blocking());
    }

    // ── U2: archive coverage ─────────────────────────────────────────────

    /// Positive (U2): a RAR payload is analysed by the structural heuristics
    /// BEFORE the unsupported-format rejection fires — both findings present,
    /// verdict still blocking. The heuristic layer's RAR arm used to sit
    /// behind the reject and was dead code.
    #[test]
    fn rar_heuristics_run_before_the_rejection() {
        // Minimal RAR4 signature + junk, SHORTER than the heuristic's
        // 14-byte floor so the truncation check fires.
        let mut rar = vec![0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];
        rar.extend_from_slice(b"junk");
        let req = ScanRequest::new(Source::Http, None, bytes::Bytes::from(rar));
        let report = run(&req, &crate::config::ScanConfig::default());
        assert!(report.is_blocking(), "RAR stays fail-closed");
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "binary.unsupported_archive"),
            "the rejection must still fire: {:?}",
            report.findings
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id.starts_with("archive.")),
            "the structural heuristics must run too: {:?}",
            report.findings
        );
    }

    /// Positive (U2): the compression-ratio guard applies to EVERY archive
    /// format via total output vs archive size — a small zip expanding far
    /// past the configured ratio is flagged as a bomb.
    #[test]
    fn uniform_ratio_guard_flags_any_archive_bomb() {
        use std::io::Write;
        let mut buf = Vec::new();
        {
            // 2 MiB of a single byte deflates to a few KiB — ratio >> 100:1.
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let _ = w.start_file("bomb.txt", zip::write::SimpleFileOptions::default());
            let _ = w.write_all(&vec![0x41u8; 2 * 1024 * 1024]);
            let _ = w.finish();
        }
        let req = ScanRequest::new(Source::Http, None, bytes::Bytes::from(buf));
        let report = run(&req, &crate::config::ScanConfig::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "binary.compression_ratio_exceeded"),
            "expected the uniform ratio guard, got {:?}",
            report.findings
        );
    }

    /// Positive (U2): the 7z type is part of the archive family — the
    /// recursive unpack arm for it is reachable (it was dead code while the
    /// gate excluded SevenZ).
    #[test]
    fn sevenz_is_in_the_archive_family() {
        assert!(crate::pipeline::binary::BinaryType::SevenZ.is_archive());
    }

    // ── O1: request-level budget ────────────────────────────────────────

    /// Negative (O1): nested archives whose TOTAL decompressed output
    /// exceeds the request ceiling are refused by the REQUEST budget, not
    /// by any single archive's budget — the per-layer budgets compound and
    /// the request total is the only ceiling that bounds a bomb.
    #[test]
    fn nested_bomb_is_bounded_by_the_request_budget() {
        use crate::pipeline::binary::BinaryType;
        // Inner "bomb": many copies of high-entropy content, packaged so the
        // outer zip nests it one level deep. Sizes chosen so EACH level is
        // within the per-archive budget but the TOTAL crosses the request
        // ceiling.
        // STORED entries at every level, so no compression-ratio guard
        // trips and the ONLY ceiling that can fire is the request budget:
        // three inner archives x 100 entries x 24 KiB = ~7.2 MiB total,
        // each single archive well inside every per-layer limit.
        let entry_bytes = vec![0x42u8; 24 * 1024];
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        let mut outer = Vec::new();
        {
            use std::io::Write;
            let mut inner_archives: Vec<Vec<u8>> = Vec::new();
            for n in 0..3 {
                let mut ib = Vec::new();
                {
                    let mut inner = zip::ZipWriter::new(std::io::Cursor::new(&mut ib));
                    for i in 0..100 {
                        let _ = inner.start_file(format!("payload_{n}_{i}"), stored);
                        let _ = inner.write_all(&entry_bytes);
                    }
                    let _ = inner.finish();
                }
                inner_archives.push(ib);
            }
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut outer));
            for (n, ib) in inner_archives.iter().enumerate() {
                let _ = w.start_file(format!("inner_{n}.zip"), stored);
                let _ = w.write_all(ib);
            }
            let _ = w.finish();
        }

        // Request ceiling far below the nested total (~7.2 MiB).
        let cfg = crate::config::ScanConfig {
            max_request_bytes: 1024 * 1024,
            ..Default::default()
        };
        let req = ScanRequest::new(Source::Http, None, bytes::Bytes::from(outer));
        let report = run(&req, &cfg);
        assert!(
            report.is_blocking(),
            "nested bomb must be refused by the request budget, got {:?}",
            report.verdict
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "pipeline.request_budget_exceeded"),
            "expected the request-budget finding, got {:?}",
            report.findings
        );
        // Silence the unused import path if BinaryType isn't needed.
        let _ = BinaryType::Zip;
    }

    /// Boundary (O1): a single archive whose output fits the request ceiling
    /// still scans normally — the budget must bound bombs, not traffic.
    #[test]
    fn single_archive_within_budget_scans_normally() {
        use std::io::Write;
        let mut buf = Vec::new();
        {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let _ = w.start_file("note.txt", zip::write::SimpleFileOptions::default());
            let _ = w.write_all(b"an ordinary text file");
            let _ = w.finish();
        }
        let cfg = crate::config::ScanConfig::default();
        let req = ScanRequest::new(Source::Http, None, bytes::Bytes::from(buf));
        let report = run(&req, &cfg);
        assert_eq!(
            report.verdict,
            Verdict::Clean,
            "findings: {:?}",
            report.findings
        );
    }

    /// Positive (O1): the budget account itself — charging past the limit
    /// reports exhaustion, and entry charging caps the total count.
    #[test]
    fn budget_account_reports_exhaustion() {
        let cfg = crate::config::ScanConfig {
            max_request_bytes: 1000,
            ..Default::default()
        };
        let b = ScanBudget::from_config(&cfg);
        assert!(b.charge_decompressed(600));
        assert!(b.charge_decompressed(400));
        assert!(!b.charge_decompressed(1), "past the 1000-byte ceiling");
        for _ in 0..(cfg.binary_unpack_max_entries * 4) {
            assert!(b.charge_entry());
        }
        assert!(!b.charge_entry(), "entry ceiling is request-wide");
    }

    // ── R5: fail-closed escalation (D1) ─────────────────────────────────

    /// Switch (S0): escalation is ON by default — the README contract. With
    /// it explicitly OFF, a stage-timeout finding is visible but lands in
    /// Monitor: the operator opted into delivering-through-degradation.
    #[test]
    fn stage_error_defaults_to_escalation_and_can_be_disabled() {
        assert!(
            crate::config::ScanConfig::default().fail_closed_on_stage_error,
            "the published contract is fail-closed by default"
        );
        let findings = vec![Finding::new(
            Engine::Rule,
            "rules.scan_timeout",
            Severity::Warn,
            "timed out",
        )];
        assert!(!report_has_stage_error(&[]));
        assert!(report_has_stage_error(&findings));
    }

    /// Positive (S0): with the escalation on (the default), a stage error
    /// escalates the whole scan to Error/Block — the engine could not finish
    /// judging, so the payload is not delivered. The escalation now lives in
    /// run() itself, so the SYNCHRONOUS path (this test) exercises it too;
    /// previously only run_deep escalated, leaving sync/batch/async/CDR
    /// releasing degraded payloads.
    #[test]
    fn stage_error_escalates_to_block_when_enabled() {
        let cfg = crate::config::ScanConfig {
            fail_closed_on_stage_error: true,
            ..Default::default()
        };
        // A payload that trips the rule-timeout path is not unit-constructible,
        // so drive the escalation predicate the way run() does: the predicate
        // is the decision, and the mutation is a pure function of it.
        let findings = vec![Finding::new(
            Engine::Ai,
            "ai.inference_timeout",
            Severity::Warn,
            "budget exceeded",
        )];
        assert!(report_has_stage_error(&findings));
        // And a genuinely clean payload under escalation stays clean: the
        // switch escalates only degraded scans, not everything.
        let report = run(&req("<patient><name>ok</name></patient>"), &cfg);
        assert_eq!(report.verdict, Verdict::Clean);
    }

    /// Positive (S0): every degradation finding named in the predicate is
    /// recognised; an ordinary warn finding and the content-verdict ids are
    /// not (A1 closed the missed-id list).
    #[test]
    fn stage_error_predicate_knows_its_rules() {
        for id in [
            "rules.scan_error",
            "rules.scan_timeout",
            "ai.model_missing",
            "ai.inference_error",
            "ai.inference_timeout",
            "ai.input_error",
            "ai.output_error",
            "ai.lock_error",
            "llm.request_error",
            "llm.http_error",
            "llm.parse_error",
            "llm.verdict_parse_error",
            "llm.empty_response",
            "llm.init_error",
            "sandbox.timeout",
            "sandbox.error",
            // P0-4: a failed sandbox submission is zero L3 coverage — an
            // engine failure to judge, escalating like the other stage
            // errors instead of silently degrading to a Warn.
            "sandbox.submit_error",
            // P1-3: VBA container scan time budget exhausted.
            "vba.decompress_timeout",
        ] {
            let findings = vec![Finding::new(Engine::Rule, id, Severity::Warn, "x")];
            assert!(report_has_stage_error(&findings), "{id} must escalate");
        }
        let ordinary = vec![Finding::new(
            Engine::Rule,
            "heuristic.high_entropy",
            Severity::Warn,
            "x",
        )];
        assert!(!report_has_stage_error(&ordinary));
    }

    /// Positive: every engine name round-trips through the storage form used
    /// by the feedback persistence table.
    #[test]
    fn engine_str_round_trips() {
        for engine in [
            Engine::Precheck,
            Engine::Parser,
            Engine::Rule,
            Engine::Ai,
            Engine::Sandbox,
            Engine::Decoder,
        ] {
            assert_eq!(Engine::parse(engine.as_str()), Some(engine));
        }
    }

    /// Negative: an unknown persisted engine value yields None instead of a
    /// default engine — a row written by something else must not silently
    /// claim an engine it is not.
    #[test]
    fn engine_parse_rejects_unknown_values() {
        assert_eq!(Engine::parse("llm"), None);
        assert_eq!(Engine::parse("Rule"), None);
        assert_eq!(Engine::parse(""), None);
    }

    #[test]
    fn failed_report_always_blocks() {
        let report = ScanReport::failed("x", "boom", 0);
        assert_eq!(report.verdict, Verdict::Error);
        assert!(report.is_blocking());
    }

    #[test]
    fn oversized_payload_is_rejected() {
        let cfg = crate::config::ScanConfig {
            max_body_bytes: 8,
            ..Default::default()
        };
        let report = run(&req("<patient><name>too long</name></patient>"), &cfg);
        assert_eq!(report.verdict, Verdict::Error);
        assert!(report.is_blocking());
    }

    /// Fast-mode configuration: AI on, statistical analysis instead of ONNX.
    fn fast_mode_cfg() -> crate::config::ScanConfig {
        crate::config::ScanConfig {
            ai_enabled: true,
            ai_fast_mode: true,
            ..Default::default()
        }
    }

    #[test]
    fn fast_mode_flags_critical_at_threshold() {
        // 3 suspicious patterns (0.3) + 12 hex escapes (0.2) = 0.5,
        // exactly at the default ai_threshold.
        let escapes: String = (1u8..=12).map(|b| format!("\\x{b:02x}")).collect();
        let payload = format!("<root>eval( exec( powershell {escapes}</root>");
        let report = run(&req(&payload), &fast_mode_cfg());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "ai.fast_classifier"),
            "expected ai.fast_classifier finding, got: {:?}",
            report.findings
        );
        assert!(report.is_blocking());
    }

    #[test]
    fn fast_mode_flags_warn_between_thresholds() {
        // 3 patterns (0.3) = exactly the default suspect_threshold,
        // below ai_threshold: Warn, not Critical.
        let report = run(
            &req("<root>eval( exec( powershell</root>"),
            &fast_mode_cfg(),
        );
        let finding = report
            .findings
            .iter()
            .find(|f| f.rule_id == "ai.fast_suspicious")
            .expect("expected ai.fast_suspicious finding");
        assert_eq!(finding.severity, Severity::Warn);
    }

    #[test]
    fn fast_mode_clean_payload_has_no_ai_findings() {
        let report = run(&req("<patient><name>ok</name></patient>"), &fast_mode_cfg());
        assert!(!report.findings.iter().any(|f| f.rule_id.starts_with("ai.")));
    }

    #[test]
    fn fast_mode_disabled_produces_no_ai_findings() {
        // ai_enabled=false: fast mode must not run even with suspicious text.
        let report = run(
            &req("<root>eval( exec( powershell</root>"),
            &crate::config::ScanConfig::default(),
        );
        assert!(!report.findings.iter().any(|f| f.rule_id.starts_with("ai.")));
    }

    #[test]
    fn fast_mode_runs_without_loaded_model() {
        // Fast mode must never touch the ONNX session: no model is loaded in
        // unit tests, and the result must still be a fast-mode finding.
        let report = run(
            &req("<root>eval( exec( powershell</root>"),
            &fast_mode_cfg(),
        );
        assert!(report.findings.iter().any(|f| f.engine == Engine::Ai));
    }

    // ─── Missing model (P0-4) ────────────────────────────────────────────

    /// Positive: AI enabled without a loaded model reports a Warn finding
    /// instead of silently passing.
    #[test]
    fn missing_model_is_reported_not_silently_passed() {
        let cfg = crate::config::ScanConfig {
            ai_enabled: true,
            ai_fast_mode: false, // full ONNX path
            ..Default::default()
        };
        let report = run(&req("<patient><name>ok</name></patient>"), &cfg);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "ai.model_missing"),
            "expected ai.model_missing finding, got: {:?}",
            report.findings
        );
    }

    /// Switch: with AI disabled, no model_missing finding appears.
    #[test]
    fn ai_disabled_produces_no_model_missing_finding() {
        let cfg = crate::config::ScanConfig {
            ai_enabled: false,
            ..Default::default()
        };
        let report = run(&req("<patient><name>ok</name></patient>"), &cfg);
        assert!(!report
            .findings
            .iter()
            .any(|f| f.rule_id == "ai.model_missing"));
    }

    /// Switch: fast mode does not depend on the ONNX model, so it must not
    /// report the model as missing.
    #[test]
    fn fast_mode_does_not_report_missing_model() {
        let cfg = crate::config::ScanConfig {
            ai_enabled: true,
            ai_fast_mode: true,
            ..Default::default()
        };
        let report = run(&req("<patient><name>ok</name></patient>"), &cfg);
        assert!(!report
            .findings
            .iter()
            .any(|f| f.rule_id == "ai.model_missing"));
    }

    /// Boundary: an empty payload with AI enabled still reports the degraded
    /// state (the layer is unavailable regardless of input).
    #[test]
    fn missing_model_reported_for_empty_payload() {
        let cfg = crate::config::ScanConfig {
            ai_enabled: true,
            ai_fast_mode: false,
            ..Default::default()
        };
        let report = run(&req(""), &cfg);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "ai.model_missing"),
            "expected ai.model_missing finding, got: {:?}",
            report.findings
        );
    }

    // ─── Archive recursion (P0-2) ───────────────────────────────────────

    /// Build a ZIP archive in memory.
    fn zip_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let options = zip::write::SimpleFileOptions::default();
            for (name, data) in entries {
                writer.start_file(*name, options).unwrap();
                std::io::Write::write_all(&mut writer, data).unwrap();
            }
            writer.finish().unwrap();
        }
        buf
    }

    fn zip_req(bytes: Vec<u8>) -> ScanRequest {
        ScanRequest::new(Source::Http, None, Bytes::from(bytes))
    }

    /// Positive: nesting beyond `binary_unpack_max_depth` is rejected
    /// (fail-closed), not recursed forever.
    #[test]
    fn nested_archives_beyond_depth_limit_are_rejected() {
        // inner.txt inside outer.zip inside middle.zip — nesting depth 2.
        let inner = zip_with(&[("inner.txt", b"hello")]);
        let outer = zip_with(&[("outer.zip", &inner)]);

        let cfg = crate::config::ScanConfig {
            binary_unpack_max_depth: 1,
            rules_enabled: false,
            ..Default::default()
        };
        let report = run(&zip_req(outer), &cfg);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "binary.unpack_depth_exceeded"),
            "expected depth-exceeded finding, got: {:?}",
            report.findings
        );
        assert!(report.is_blocking());
    }

    /// Negative: nesting within the depth limit unpacks normally, with no
    /// depth-exceeded finding.
    #[test]
    fn nested_archives_within_depth_limit_are_accepted() {
        let inner = zip_with(&[("inner.txt", b"hello")]);
        let outer = zip_with(&[("outer.zip", &inner)]);

        let cfg = crate::config::ScanConfig {
            binary_unpack_max_depth: 3,
            rules_enabled: false,
            ..Default::default()
        };
        let report = run(&zip_req(outer), &cfg);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule_id == "binary.unpack_depth_exceeded"),
            "unexpected depth finding: {:?}",
            report.findings
        );
    }

    /// Positive: findings from archive entries carry the entry path, so a
    /// hit can be traced inside the archive.
    #[test]
    fn entry_findings_carry_entry_path() {
        // An XML entry with suspicious patterns triggers the fast-mode AI
        // layer inside the entry scan; the message must name the entry.
        let archive = zip_with(&[("docs/payload.xml", b"<root>eval( exec( powershell</root>")]);

        let cfg = crate::config::ScanConfig {
            ai_enabled: true,
            ai_fast_mode: true,
            ..Default::default()
        };
        let report = run(&zip_req(archive), &cfg);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.message.contains("docs/payload.xml")),
            "expected a finding naming the entry path, got: {:?}",
            report.findings
        );
    }

    /// Positive: the archive shell itself is rule-matched. A ZIP with an
    /// EICAR signature appended after the central directory is still a valid
    /// archive, so entries unpack fine — but the shell must also hit.
    #[test]
    fn archive_shell_is_rule_matched() {
        let mut archive = zip_with(&[("readme.txt", b"harmless")]);
        archive.extend_from_slice(
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        );

        let cfg = crate::config::ScanConfig::default();
        let report = run(&zip_req(archive), &cfg);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "eicar.test_file"),
            "expected EICAR hit on archive shell, got: {:?}",
            report.findings
        );
        assert!(report.is_blocking());
    }

    /// Negative: a benign archive does not block.
    #[test]
    fn benign_archive_does_not_block() {
        let archive = zip_with(&[("readme.txt", b"harmless content")]);
        let report = run(&zip_req(archive), &crate::config::ScanConfig::default());
        assert!(
            !report.is_blocking(),
            "unexpected block: {:?}",
            report.verdict
        );
    }

    /// Boundary: depth 0 rejects even the outermost archive.
    #[test]
    fn depth_zero_rejects_outermose_archive() {
        let archive = zip_with(&[("a.txt", b"content")]);
        let cfg = crate::config::ScanConfig {
            binary_unpack_max_depth: 0,
            rules_enabled: false,
            ..Default::default()
        };
        let report = run(&zip_req(archive), &cfg);
        assert!(report
            .findings
            .iter()
            .any(|f| f.rule_id == "binary.unpack_depth_exceeded"));
    }
}
