//! HTTP scan API and management endpoints.
//!
//! | Method | Path                    | Purpose                                  |
//! |--------|-------------------------|------------------------------------------|
//! | GET    | `/health`               | Liveness probe                           |
//! | GET    | `/api/v1/status`        | Engine status and loaded rule count      |
//! | POST   | `/api/v1/scan`          | Scan a raw payload                       |
//! | POST   | `/api/v1/rules/reload`  | Hot-reload YARA rules                    |
//! | GET    | `/api/v1/report/summary`| Scan summary stats (requires enable)     |
//! | GET    | `/api/v1/report/recent` | Recent scan records (requires enable)    |
//! | GET    | `/api/v1/report/trend`  | Trend data (requires enable)             |

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::cache;
use crate::pipeline::{self, ScanReport, ScanRequest, Source};
use crate::report;
use crate::server::AppState;

use futures::StreamExt;

/// Build the HTTP router.
pub fn router(state: AppState) -> Router {
    let limit = state.settings.scan.max_body_bytes;
    let acl_cfg = state.settings.acl.clone();

    let mut router = Router::new()
        .route("/health", get(health))
        .route("/api/v1/status", get(status))
        .route("/api/v1/scan", post(scan))
        .route("/api/v1/rules/reload", post(rules_reload));

    // Report API — only registered when report.api_enabled = true.
    if state.settings.report.api_enabled {
        router = router
            .route("/api/v1/report/summary", get(report_summary))
            .route("/api/v1/report/recent", get(report_recent))
            .route("/api/v1/report/trend", get(report_trend));
    }

    router
        .layer(DefaultBodyLimit::max(limit))
        .layer(axum::middleware::from_fn_with_state(
            acl_cfg,
            acl_middleware,
        ))
        .with_state(state)
}

/// ACL middleware — checks IP allowlist/denylist and API key.
async fn acl_middleware(
    axum::extract::State(acl_cfg): axum::extract::State<crate::config::AclConfig>,
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Response {
    use crate::acl;

    // Skip ACL for /health if not required.
    let path = req.uri().path();
    if path == "/health" && !acl_cfg.require_key_for_health {
        return next.run(req).await;
    }

    // Check API key.
    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let token = auth_header.and_then(|h| acl::extract_bearer_token(h));

    match acl::check_api_key(token, &acl_cfg) {
        acl::AclDecision::Deny => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "invalid or missing API key" })),
            )
                .into_response();
        }
        acl::AclDecision::Allow => {}
    }

    // Check IP from X-Forwarded-For or peer address.
    let ip_str = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .and_then(|s| acl::extract_ip(s.trim()));

    if let Some(ip) = ip_str {
        match acl::check_ip(ip, &acl_cfg) {
            acl::AclDecision::Deny => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "IP address not allowed" })),
                )
                    .into_response();
            }
            acl::AclDecision::Allow => {}
        }
    }

    next.run(req).await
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

/// Scan the raw request body.
///
/// Supports streaming reception: callers may use `Transfer-Encoding: chunked`
/// or `Content-Length`; the server handles both transparently.
///
/// Streaming behavior (controlled by `scan.stream_early_verdict`):
/// - `true` (default): attempt an early verdict once `stream_window_kb`
///   of data has arrived; on a hit, return immediately without waiting
///   for the complete file.
/// - `false`: always wait for the complete file.
///
/// Blocking verdicts are still returned with `200`; the verdict is in the JSON.
async fn scan(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let cfg = &state.settings.scan;

    // Streaming read: scan as data arrives.
    let (body_bytes, early_report) = read_body_streaming(body, cfg).await;

    // Early verdict hit — return directly without processing the full file.
    if let Some(report) = early_report {
        tracing::info!(
            id = %report.id,
            verdict = ?report.verdict,
            score = report.score,
            findings = report.findings.len(),
            bytes = body_bytes.len(),
            "HTTP streaming early verdict hit"
        );
        return Json(report).into_response();
    }

    let req = ScanRequest::new(Source::Http, content_type, Bytes::from(body_bytes));

    // Cache lookup. Any cache error is non-fatal — fall back to scanning.
    let key = cache::key_for(&state.settings.cache.key_prefix, &req.body);
    let payload_hash = cache::hash_payload(&req.body);
    if state.cache.is_enabled() {
        if let Some(mut report) = state.cache.get(&key, &payload_hash).await {
            tracing::debug!(id = %req.id, "cache hit");
            report.cached = true;
            return Json(report).into_response();
        }
    }

    // L3 LLM analysis is optional and slow; only the deep path does network I/O.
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
        "scan completed"
    );

    if state.cache.is_enabled() {
        let entry = cache::CachedEntry::new(payload_hash, report.clone());
        state.cache.set(&key, &entry).await;
    }

    Json(report).into_response()
}

/// Read the request body in streaming fashion, supporting early verdicts.
///
/// Scans as data arrives: attempts an early verdict once `stream_window_kb`
/// of data has been received. On a hit, returns immediately (without
/// reading the rest); on a miss, continues receiving the full file.
///
/// Returns `(full_payload, early_verdict)`. When an early verdict hits,
/// the payload may be incomplete.
async fn read_body_streaming(
    body: axum::body::Body,
    cfg: &crate::config::ScanConfig,
) -> (Vec<u8>, Option<ScanReport>) {
    use http_body_util::BodyExt;

    let window_size = cfg.stream_window_kb * 1024;
    let max_bytes = cfg.max_body_bytes;

    // Collector: scan as data arrives.
    let mut buf = Vec::new();
    let mut stream = body.into_data_stream();

    while let Some(chunk_result) = stream.next().await {
        let chunk = match chunk_result {
            Ok(c) => c,
            Err(_) => break,
        };

        buf.extend_from_slice(&chunk);

        // Size limit
        if buf.len() > max_bytes {
            break;
        }

        // Early verdict: attempt once enough data has arrived.
        if cfg.stream_early_verdict && buf.len() >= window_size && !buf.is_empty() {
            let req = ScanRequest::new(Source::Http, None, Bytes::copy_from_slice(&buf));
            let report = pipeline::run(&req, cfg);
            if report.is_blocking() {
                return (buf, Some(report));
            }
        }
    }

    (buf, None)
}

/// Convert a [`ScanReport`] to an HTTP status code, for callers that
/// prefer a status-code signal over inspecting the response body.
pub fn status_for(report: &ScanReport) -> StatusCode {
    if report.is_blocking() {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::OK
    }
}

/// Hot-reload YARA rules.
///
/// Recompiles rules from `scan.rules_dir` and `scan.signatures_dir`.
/// On compilation failure the old engine is preserved unchanged —
/// an update must never weaken existing protection.
async fn rules_reload(State(state): State<AppState>) -> impl IntoResponse {
    let mut dirs: Vec<&std::path::Path> = vec![state.settings.scan.rules_dir.as_path()];

    if let Some(sig_dir) = &state.settings.scan.signatures_dir {
        dirs.push(sig_dir.as_path());
    }

    match pipeline::rules::reload_global_dirs(&dirs) {
        Ok(count) => {
            tracing::info!(rules = count, dirs = ?dirs, "rule engine hot-reloaded");
            (
                StatusCode::OK,
                Json(json!({ "status": "ok", "rules_loaded": count })),
            )
        }
        Err(err) => {
            tracing::error!(error = %err, dirs = ?dirs, "rule reload failed, keeping old engine");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": err.to_string() })),
            )
        }
    }
}

// ─── Report API ───────────────────────────────────────────────────────

/// Report query parameters.
#[derive(Deserialize)]
struct ReportQuery {
    /// Start time (ISO 8601).
    #[serde(default)]
    from: Option<String>,
    /// End time (ISO 8601).
    #[serde(default)]
    to: Option<String>,
    /// Maximum number of records to return.
    #[serde(default)]
    limit: Option<usize>,
}

/// Default time range: last 24 hours.
fn default_time_range(from: &Option<String>, to: &Option<String>) -> (String, String) {
    let now = chrono::Utc::now();
    let default_from = (now - chrono::Duration::hours(24)).to_rfc3339();
    let default_to = now.to_rfc3339();
    (
        from.clone().unwrap_or(default_from),
        to.clone().unwrap_or(default_to),
    )
}

/// Open the report database.
async fn open_report_store(state: &AppState) -> Result<report::store::ReportStore, StatusCode> {
    let persistence = state
        .settings
        .cache
        .persistence
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;

    report::store::ReportStore::connect(&persistence.url)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

/// Scan summary statistics.
async fn report_summary(
    State(state): State<AppState>,
    Query(query): Query<ReportQuery>,
) -> Response {
    let (from, to) = default_time_range(&query.from, &query.to);

    let store = match open_report_store(&state).await {
        Ok(s) => s,
        Err(status) => {
            return (
                status,
                Json(json!({ "error": "report database unavailable" })),
            )
                .into_response();
        }
    };

    match store.summary(&from, &to).await {
        Ok(summary) => Json(summary).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "report query failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response()
        }
    }
}

/// Recent scan records.
async fn report_recent(
    State(state): State<AppState>,
    Query(query): Query<ReportQuery>,
) -> Response {
    let limit = query.limit.unwrap_or(20);

    let store = match open_report_store(&state).await {
        Ok(s) => s,
        Err(status) => {
            return (
                status,
                Json(json!({ "error": "report database unavailable" })),
            )
                .into_response();
        }
    };

    match store.recent_scans(limit).await {
        Ok(records) => Json(records).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "report query failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response()
        }
    }
}

/// Trend data (hourly).
async fn report_trend(State(state): State<AppState>, Query(query): Query<ReportQuery>) -> Response {
    let (from, to) = default_time_range(&query.from, &query.to);

    let store = match open_report_store(&state).await {
        Ok(s) => s,
        Err(status) => {
            return (
                status,
                Json(json!({ "error": "report database unavailable" })),
            )
                .into_response();
        }
    };

    match store.hourly_trend(&from, &to).await {
        Ok(points) => Json(points).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "report query failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::CacheManager;
    use crate::config::Settings;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn app() -> Router {
        let state = AppState::new(Settings::default(), CacheManager::disabled());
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

    #[tokio::test]
    async fn rules_reload_returns_ok() {
        let res = app()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/rules/reload")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }
}
