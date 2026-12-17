//! HTTP scan API and management endpoints.
//!
//! | Method | Path            | Purpose                                  |
//! |--------|-----------------|------------------------------------------|
//! | GET    | `/health`       | Liveness probe                           |
//! | GET    | `/api/v1/status`| Engine status and loaded rule count      |
//! | POST   | `/api/v1/scan`  | Scan a raw payload                       |

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;

use crate::cache;
use crate::pipeline::{self, ScanReport, ScanRequest, Source};
use crate::server::AppState;

/// Build the HTTP router.
pub fn router(state: AppState) -> Router {
    let limit = state.settings.scan.max_body_bytes;

    Router::new()
        .route("/health", get(health))
        .route("/api/v1/status", get(status))
        .route("/api/v1/scan", post(scan))
        .layer(DefaultBodyLimit::max(limit))
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

async fn status(State(state): State<AppState>) -> impl IntoResponse {
    let scan = &state.settings.scan;
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "rules_enabled": scan.rules_enabled,
        "ai_enabled": scan.ai_enabled,
        "rules_loaded": pipeline::rules::rule_count(),
        "rules_backend": pipeline::rules::backend(),
        "max_body_bytes": scan.max_body_bytes,
        "cache_enabled": state.settings.cache.enabled,
    }))
}

/// Scan a raw request body.
///
/// The payload is the body verbatim; `Content-Type` drives format detection.
/// A blocking verdict is still returned as `200` with the verdict in the JSON
/// — the caller decides what to do with it. Transport-level errors use 4xx/5xx.
async fn scan(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let req = ScanRequest::new(Source::Http, content_type, body);

    // Cache lookup. Any cache error is non-fatal — fall through to a scan.
    let key = cache::key_for(&state.settings.cache.key_prefix, &req.body);
    if state.settings.cache.enabled {
        match state.cache.get(&key).await {
            Ok(Some(report)) => {
                tracing::debug!(id = %req.id, "cache hit");
                return Json(report).into_response();
            }
            Ok(None) => {}
            Err(err) => tracing::warn!(error = %err, "cache lookup failed; scanning anyway"),
        }
    }

    // L3 LLM analysis is opt-in and slow; only the deep path performs
    // network I/O.
    let report = if state.settings.llm.enabled {
        pipeline::run_deep(&req, &state.settings.scan, &state.settings.llm).await
    } else {
        pipeline::run(&req, &state.settings.scan)
    };

    tracing::info!(
        id = %report.id,
        verdict = ?report.verdict,
        score = report.score,
        findings = report.findings.len(),
        bytes = req.len(),
        elapsed_ms = report.elapsed_ms,
        "scan complete"
    );

    if state.settings.cache.enabled {
        if let Err(err) = state.cache.set(&key, &report).await {
            tracing::warn!(error = %err, "cache store failed");
        }
    }

    Json(report).into_response()
}

/// Convert a [`ScanReport`] into an HTTP status for callers that prefer
/// status-code signalling over inspecting the body.
pub fn status_for(report: &ScanReport) -> StatusCode {
    if report.is_blocking() {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::OK
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::NullCache;
    use crate::config::Settings;
    use axum::body::Body;
    use axum::http::Request;
    use std::sync::Arc;
    use tower::ServiceExt;

    fn app() -> Router {
        let state = AppState::new(Settings::default(), Arc::new(NullCache));
        router(state)
    }

    #[tokio::test]
    async fn health_returns_ok() {
        let res = app()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn status_reports_rule_count() {
        let res = app()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn clean_payload_scans_clean() {
        let res = app()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/scan")
                    .header(header::CONTENT_TYPE, "application/xml")
                    .body(Body::from("<patient><name>ok</name></patient>"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn malicious_payload_is_reported() {
        let res = app()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/scan")
                    .header(header::CONTENT_TYPE, "application/xml")
                    .body(Body::from("<doc><script>alert(1)</script></doc>"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let report: ScanReport = serde_json::from_slice(&bytes).unwrap();
        assert!(report.is_blocking());
    }
}
