//! Capability declaration — `GET /api/v1/capabilities` (direction C1).
//!
//! The engine's positioning is transparency over detection-rate, but
//! `/api/v1/status` only exposes switches and counters — nothing answers
//! "what CAN this engine see, and what can it not". This endpoint is that
//! answer, machine-readable, and **generated from the same tables the code
//! dispatches on** (format detection, unpack/reject decisions, stage
//! switches) rather than a hand-written second truth that would drift.
//!
//! Nothing here is a new opinion: every field is derived from the live
//! settings and the detector tables, so a config reload is reflected on
//! the next request.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::pipeline::binary::{self, BinaryType};
use crate::server::AppState;

/// The capability classes a binary format can fall into.
fn binary_capability(kind: &BinaryType, cfg: &crate::config::ScanConfig) -> &'static str {
    if binary::should_reject(kind, cfg).is_some() {
        "reject"
    } else if kind.is_archive() {
        "unpack"
    } else if matches!(
        kind,
        BinaryType::Pdf | BinaryType::Pe | BinaryType::Elf | BinaryType::MachO
    ) {
        "heuristic"
    } else if matches!(kind, BinaryType::Ole | BinaryType::Rtf) {
        "content-scan"
    } else {
        "detect"
    }
}

/// `GET /api/v1/capabilities` — what this engine can and cannot judge,
/// derived from the live configuration.
pub(crate) async fn capabilities(State(state): State<AppState>) -> Response {
    let settings = state.settings();
    let scan = &settings.scan;

    // The format table mirrors binary::detect's dispatch. Every entry is
    // classified by the same decision the pipeline would make.
    let formats = json!({
        // Structured (parsed, heuristics + L2 on extracted text)
        "xml": "structured", "hl7": "structured", "json": "structured",
        // Detected and structurally analysed
        "pe": binary_capability(&BinaryType::Pe, scan),
        "elf": binary_capability(&BinaryType::Elf, scan),
        "macho": binary_capability(&BinaryType::MachO, scan),
        "pdf": binary_capability(&BinaryType::Pdf, scan),
        "ole": binary_capability(&BinaryType::Ole, scan),
        "rtf": binary_capability(&BinaryType::Rtf, scan),
        "zip": binary_capability(&BinaryType::Zip, scan),
        "tar": binary_capability(&BinaryType::Tar, scan),
        "gzip": binary_capability(&BinaryType::Gzip, scan),
        "7z": binary_capability(&BinaryType::SevenZ, scan),
        "rar": binary_capability(&BinaryType::Rar, scan),
        "cab": binary_capability(&BinaryType::Cab, scan),
        "lnk": binary_capability(&BinaryType::Lnk, scan),
        // Email / multipart
        "mime_multipart": if scan.mime_enabled { "expand" } else { "off" },
    });

    // Stage availability, from the live switches.
    let stages = json!({
        "precheck": if scan.precheck_enabled { "on" } else { "off" },
        "parser": "on",
        "rules": if scan.rules_enabled {
            if crate::pipeline::rules::rule_count() > 0 { "loaded" } else { "builtin_fallback" }
        } else { "off" },
        "ioc": if scan.ioc_enabled { "on" } else { "off" },
        "decode": if scan.decode_enabled { "on" } else { "off" },
        "heuristic": if scan.heuristic_enabled { "on" } else { "off" },
        "ai": if !scan.ai_enabled { "off" }
              else if scan.ai_fast_mode { "fast_mode" }
              else if crate::pipeline::analyzer::global().is_some() { "model_loaded" }
              else { "model_missing" },
        "cdr": if settings.cdr.enabled { "on" } else { "off" },
        "llm": if settings.llm.enabled { "on" } else { "off" },
        "sandbox": if settings.sandbox.enabled { "on" } else { "off" },
    });

    // The hard limits an operator needs before sending traffic.
    let limits = json!({
        "max_body_bytes": scan.max_body_bytes,
        "max_nodes": crate::pipeline::parser::MAX_NODES,
        "max_depth": crate::pipeline::parser::MAX_DEPTH,
        "binary_unpack_max_depth": scan.binary_unpack_max_depth,
        "binary_unpack_max_entries": scan.binary_unpack_max_entries,
        "request_deadline_ms": scan.request_deadline_ms,
        "http_max_concurrency": settings.server.max_concurrency,
        "rate_limit_per_min": settings.server.rate_limit_per_min,
    });

    // Egress posture — what this process may talk to, from the live config.
    let egress = json!({
        "llm": if settings.llm.enabled { "enabled" } else { "opt_in" },
        "llm_binary_content": if settings.llm.analyze_binary { "enabled" } else { "opt_in" },
        "sandbox": if settings.sandbox.enabled { "enabled" } else { "opt_in" },
        "siem": if settings.siem.enabled { "configured_endpoint_only" } else { "off" },
        "callback": if settings.async_tasks.callback_enabled { "allowlisted_hosts" } else { "off" },
    });

    (
        StatusCode::OK,
        Json(json!({
            "formats": formats,
            "stages": stages,
            "limits": limits,
            "egress": egress,
        })),
    )
        .into_response()
}
