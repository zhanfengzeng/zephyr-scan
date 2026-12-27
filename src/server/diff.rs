//! Scan diffing (X6): compare two payloads' verdicts side by side.
//!
//! The operator's question: "what changed between these two payloads that
//! made one clean and one malicious?" — a structural diff of the two scan
//! results, field by field.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::pipeline::{self, ScanRequest, Source};
use crate::server::AppState;

#[derive(Debug, Deserialize)]
pub(crate) struct DiffRequest {
    /// First payload (base64-encoded).
    pub payload_a: String,
    /// Second payload (base64-encoded).
    pub payload_b: String,
    /// Content-Type to apply to both (defaults to application/xml).
    #[serde(default = "default_ct")]
    pub content_type: String,
}

fn default_ct() -> String {
    "application/xml".to_string()
}

#[derive(Debug, Serialize)]
pub(crate) struct ScanDiff {
    pub verdict_a: String,
    pub verdict_b: String,
    pub verdict_changed: bool,
    pub score_a: f32,
    pub score_b: f32,
    /// Rules that fired on A but not B.
    pub rules_only_a: Vec<String>,
    /// Rules that fired on B but not A.
    pub rules_only_b: Vec<String>,
    /// Rules that fired on both.
    pub rules_common: Vec<String>,
    /// Size difference.
    pub size_a: usize,
    pub size_b: usize,
}

/// POST /api/v1/scan/diff — scan two payloads and diff the results.
pub(crate) async fn scan_diff(
    State(state): State<AppState>,
    axum::Json(req): axum::Json<DiffRequest>,
) -> Response {
    use base64::Engine;

    let decode =
        |s: &str| -> Option<Vec<u8>> { base64::engine::general_purpose::STANDARD.decode(s).ok() };

    let (Some(bytes_a), Some(bytes_b)) = (decode(&req.payload_a), decode(&req.payload_b)) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "payloads must be valid base64" })),
        )
            .into_response();
    };

    // Bound the total input.
    if bytes_a.len() + bytes_b.len() > state.settings().scan.max_body_bytes {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({ "error": "combined payloads exceed max_body_bytes" })),
        )
            .into_response();
    }

    let cfg = state.settings().scan.clone();
    let ct = req.content_type.clone();
    let a = bytes_a.clone();
    let b = bytes_b.clone();

    let handle = tokio::task::spawn_blocking(move || {
        let req_a = ScanRequest::new(Source::Http, Some(ct.clone()), a.into());
        let req_b = ScanRequest::new(Source::Http, Some(ct), b.into());
        (pipeline::run(&req_a, &cfg), pipeline::run(&req_b, &cfg))
    });

    let (report_a, report_b) = match handle.await {
        Ok(pair) => pair,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "diff scan failed" })),
            )
                .into_response()
        }
    };

    let rules_a: std::collections::HashSet<&str> = report_a
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    let rules_b: std::collections::HashSet<&str> = report_b
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();

    let only_a: Vec<String> = rules_a
        .difference(&rules_b)
        .map(|s| s.to_string())
        .collect();
    let only_b: Vec<String> = rules_b
        .difference(&rules_a)
        .map(|s| s.to_string())
        .collect();
    let common: Vec<String> = rules_a
        .intersection(&rules_b)
        .map(|s| s.to_string())
        .collect();

    let diff = ScanDiff {
        verdict_a: format!("{:?}", report_a.verdict).to_lowercase(),
        verdict_b: format!("{:?}", report_b.verdict).to_lowercase(),
        verdict_changed: report_a.verdict != report_b.verdict,
        score_a: report_a.score,
        score_b: report_b.score,
        rules_only_a: only_a,
        rules_only_b: only_b,
        rules_common: common,
        size_a: bytes_a.len(),
        size_b: bytes_b.len(),
    };

    (
        StatusCode::OK,
        Json(serde_json::to_value(&diff).unwrap_or(json!({}))),
    )
        .into_response()
}
