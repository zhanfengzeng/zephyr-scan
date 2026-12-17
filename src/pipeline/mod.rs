//! The scan pipeline: staged analysis of a single payload.
//!
//! Stages run in a fixed order and each may contribute [`Finding`]s:
//!
//! 1. [`precheck`] — size limits, type sniffing, decompression-bomb guards.
//! 2. [`parser`] — structured extraction for XML / HL7 / JSON.
//! 3. [`analyzer`] — AI inference (L2). Stubbed until Phase 3.
//! 4. [`rules`] — signature / YARA-style matching (L1).
//! 5. [`verdict`] — fuse all findings into a single decision.

pub mod analyzer;
pub mod llm;
pub mod parser;
pub mod precheck;
pub mod rules;
pub mod verdict;

use std::time::Instant;

use bytes::Bytes;
use serde::{Deserialize, Serialize};

pub use verdict::{Severity, Verdict};

/// Which front end a request arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Icap,
    Http,
}

/// A single unit of work handed to the pipeline.
#[derive(Debug, Clone)]
pub struct ScanRequest {
    /// Correlation id, propagated into logs and cache keys.
    pub id: String,
    pub source: Source,
    /// Content-Type as declared by the caller, if any.
    pub content_type: Option<String>,
    /// Raw payload.
    pub body: Bytes,
}

impl ScanRequest {
    pub fn new(source: Source, content_type: Option<String>, body: Bytes) -> Self {
        Self {
            id: uuid_v4(),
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    Precheck,
    Parser,
    Rule,
    Ai,
}

/// One concrete observation about the payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub engine: Engine,
    /// Stable identifier, e.g. `xml.xxe.doctype` or `ai.classifier.v1`.
    pub rule_id: String,
    pub severity: Severity,
    /// Human-readable reason. Must never contain payload bytes — see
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

/// The outcome of a full pipeline run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub id: String,
    pub verdict: Verdict,
    /// Aggregate confidence in `0.0..=1.0`.
    pub score: f32,
    pub findings: Vec<Finding>,
    pub elapsed_ms: u64,
    /// True when the result was served from cache rather than recomputed.
    pub cached: bool,
}

impl ScanReport {
    /// Fail-closed helper: anything that is not explicitly clean blocks.
    pub fn is_blocking(&self) -> bool {
        !matches!(self.verdict, Verdict::Clean)
    }

    /// Build the report used when a stage errored. Always blocking.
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
        }
    }
}

/// Runs every stage in order and fuses the result.
///
/// This is the only entry point the servers should call.
pub fn run(req: &ScanRequest, cfg: &crate::config::ScanConfig) -> ScanReport {
    let started = Instant::now();
    let mut findings = Vec::new();

    // Stage 1 — pre-check. A rejection here is terminal.
    if cfg.precheck_enabled {
        if let Err(rejection) = precheck::check(req, cfg) {
            return ScanReport::failed(
                req.id.clone(),
                &rejection.to_string(),
                started.elapsed().as_millis() as u64,
            );
        }
    }

    // Stage 2 — parse. Parse failures are recorded, not fatal: an unparseable
    // payload is itself suspicious but later stages may still match on bytes.
    match parser::parse(req) {
        Ok(parsed) => {
            // Stage 3 — AI analysis (L2). No-op until a model is loaded.
            // Runs before `parsed.findings` is moved out.
            if cfg.ai_enabled {
                findings.extend(analyzer::analyze(&parsed));
            }
            findings.extend(parsed.findings);
        }
        Err(err) => {
            findings.push(Finding::new(
                Engine::Parser,
                "parser.failed",
                Severity::Warn,
                format!("payload could not be parsed: {err}"),
            ));
        }
    }

    // Stage 4 — rule matching (L1). Runs on raw bytes regardless of parse outcome.
    if cfg.rules_enabled {
        findings.extend(rules::match_all(&req.body));
    }

    // Stage 5 — verdict fusion.
    let (verdict, score) = verdict::fuse(&findings, cfg);

    ScanReport {
        id: req.id.clone(),
        verdict,
        score,
        findings,
        elapsed_ms: started.elapsed().as_millis() as u64,
        cached: false,
    }
}

/// Run the pipeline with L3 LLM analysis enabled.
///
/// Runs the fast path (L1 + L2) first, then — if `llm.enabled` — asks the
/// configured LLM to classify the extracted text. The LLM's findings are
/// fused with the rest.
///
/// This is the only entry point that performs network I/O. Callers on the
/// hot path should use [`run`] instead.
pub async fn run_deep(
    req: &ScanRequest,
    cfg: &crate::config::ScanConfig,
    llm_cfg: &crate::config::LlmConfig,
) -> ScanReport {
    let started = Instant::now();
    let mut report = run(req, cfg);

    if !llm_cfg.enabled {
        return report;
    }

    // Re-parse to get the extracted text. The fast path already parsed once,
    // but Parsed is not retained on the report.
    let Ok(parsed) = parser::parse(req) else {
        return report;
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
            let (verdict, score) = verdict::fuse(&report.findings, cfg);
            report.verdict = verdict;
            report.score = score;
            report.elapsed_ms = started.elapsed().as_millis() as u64;
            return report;
        }
    };

    report.findings.extend(analyzer.analyze(&parsed).await);

    let (verdict, score) = verdict::fuse(&report.findings, cfg);
    report.verdict = verdict;
    report.score = score;
    report.elapsed_ms = started.elapsed().as_millis() as u64;
    report
}

/// Minimal unique-id generator. Avoids pulling in `uuid` for a correlation id
/// that only needs to be unique within a process.
fn uuid_v4() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    format!("{nanos:x}-{n:x}")
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
