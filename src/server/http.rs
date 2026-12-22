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
        .route("/api/v1/rules/reload", post(rules_reload))
        .route("/api/v1/rules/rollback", post(rules_rollback))
        .route("/api/v1/rules/redo", post(rules_redo));

    // Report API — only registered when report.api_enabled = true.
    if state.settings.report.api_enabled {
        router = router
            .route("/api/v1/report/summary", get(report_summary))
            .route("/api/v1/report/recent", get(report_recent))
            .route("/api/v1/report/trend", get(report_trend));
    }

    // Concurrency limit + per-request deadline. `server.max_concurrency`
    // caps in-flight scans (excess requests wait for a permit); a request
    // exceeding `scan.request_deadline_ms` is aborted with 408.
    let max_concurrency = state.settings.server.max_concurrency.max(1);
    let deadline = std::time::Duration::from_millis(state.settings.scan.request_deadline_ms);
    router
        .layer(tower::limit::ConcurrencyLimitLayer::new(max_concurrency))
        .layer(axum::middleware::from_fn(
            move |req: axum::http::Request<axum::body::Body>, next: axum::middleware::Next| {
                request_deadline(req, next, deadline)
            },
        ))
        .layer(DefaultBodyLimit::max(limit))
        .layer(axum::middleware::from_fn_with_state(
            acl_cfg,
            acl_middleware,
        ))
        .with_state(state)
}

/// Per-request deadline — aborts slow handlers with 408.
async fn request_deadline(
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
    deadline: std::time::Duration,
) -> Response {
    match tokio::time::timeout(deadline, next.run(req)).await {
        Ok(response) => response,
        Err(_) => {
            tracing::warn!(
                deadline_ms = deadline.as_millis(),
                "request exceeded deadline, aborting"
            );
            (
                StatusCode::REQUEST_TIMEOUT,
                Json(json!({ "error": "request deadline exceeded" })),
            )
                .into_response()
        }
    }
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
        "ai_model_version": pipeline::analyzer::MODEL_VERSION,
        "ai_model_loaded": pipeline::analyzer::global().is_some(),
        "ai_fast_mode": scan.ai_fast_mode,
        "rules_loaded": pipeline::rules::rule_count(),
        "rules_backend": pipeline::rules::backend(),
        "rules_version": pipeline::rules::global_version(),
        "rules_history": pipeline::rules::history_len(),
        "ioc_enabled": scan.ioc_enabled,
        "ioc_loaded": pipeline::ioc::loaded_count(),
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

    // Streaming read: scan as data arrives. A limit breach or stream error
    // is a hard reject — scanning a truncated prefix would be fail-open.
    let (body_bytes, early_report) =
        match read_body_streaming(body, cfg, content_type.as_deref()).await {
            StreamOutcome::Complete(bytes) => (bytes, None),
            StreamOutcome::EarlyVerdict(bytes, report) => (bytes, Some(report)),
            StreamOutcome::TooLarge => {
                tracing::warn!("HTTP payload rejected: exceeds max_body_bytes");
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(json!({
                        "error": "payload exceeds max_body_bytes",
                        "verdict": "error",
                    })),
                )
                    .into_response();
            }
            StreamOutcome::ReadError(err) => {
                tracing::warn!(error = %err, "HTTP body stream error, rejecting");
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": "request body could not be read",
                        "verdict": "error",
                    })),
                )
                    .into_response();
            }
        };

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
        state
            .record_scan(
                &report,
                Source::Http,
                content_type.as_deref(),
                body_bytes.len(),
                false,
                &cache::hash_payload(&body_bytes),
            )
            .await;
        return Json(report).into_response();
    }

    let req = ScanRequest::new(Source::Http, content_type.clone(), Bytes::from(body_bytes));

    // Cache lookup. Any cache error is non-fatal — fall back to scanning.
    let key = cache::key_for(&state.settings.cache.key_prefix, &req.body);
    let payload_hash = cache::hash_payload(&req.body);
    if state.cache.is_enabled() {
        if let Some(mut report) = state.cache.get(&key, &payload_hash).await {
            tracing::debug!(id = %req.id, "cache hit");
            report.cached = true;
            state
                .record_scan(
                    &report,
                    Source::Http,
                    content_type.as_deref(),
                    req.len(),
                    true,
                    &payload_hash,
                )
                .await;
            return Json(report).into_response();
        }
    }

    // L3 analysis (LLM + sandbox) is optional and slow; only the deep path does network I/O.
    let report = if state.settings.llm.enabled || state.settings.sandbox.enabled {
        pipeline::run_deep(
            &req,
            &state.settings.scan,
            &state.settings.llm,
            &state.settings.sandbox,
            &key,
        )
        .await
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
        let entry = cache::CachedEntry::new(payload_hash.clone(), report.clone());
        state.cache.set(&key, &entry).await;
    }

    state
        .record_scan(
            &report,
            Source::Http,
            content_type.as_deref(),
            req.len(),
            false,
            &payload_hash,
        )
        .await;

    Json(report).into_response()
}

/// Outcome of a streaming body read.
///
/// Truncated content is never scanned: a limit breach or stream error is an
/// explicit reject (fail-closed), not a silent scan of the received prefix.
#[derive(Debug)]
enum StreamOutcome {
    /// Full body received.
    Complete(Vec<u8>),
    /// Early verdict hit; the payload may be incomplete.
    EarlyVerdict(Vec<u8>, ScanReport),
    /// Body exceeded `max_body_bytes`.
    TooLarge,
    /// The stream itself failed.
    ReadError(String),
}

/// Read the request body in streaming fashion, supporting early verdicts.
///
/// Scans as data arrives: attempts an early verdict once `stream_window_kb`
/// of data has been received. On a hit, returns immediately (without
/// reading the rest); on a miss, continues receiving the full file.
async fn read_body_streaming(
    body: axum::body::Body,
    cfg: &crate::config::ScanConfig,
    content_type: Option<&str>,
) -> StreamOutcome {
    use http_body_util::BodyExt;

    let window_size = cfg.stream_window_kb * 1024;
    let max_bytes = cfg.max_body_bytes;

    // Collector: scan as data arrives.
    let mut buf = Vec::new();
    let mut stream = body.into_data_stream();

    while let Some(chunk_result) = stream.next().await {
        let chunk = match chunk_result {
            Ok(c) => c,
            Err(err) => return StreamOutcome::ReadError(err.to_string()),
        };

        buf.extend_from_slice(&chunk);

        // Size limit — hard reject, never scan a truncated prefix.
        if buf.len() > max_bytes {
            return StreamOutcome::TooLarge;
        }

        // Early verdict: attempt once enough data has arrived. The declared
        // content type is threaded through so precheck's type-sniff guard
        // applies on this path too.
        if cfg.stream_early_verdict && buf.len() >= window_size && !buf.is_empty() {
            let req = ScanRequest::new(
                Source::Http,
                content_type.map(str::to_owned),
                Bytes::copy_from_slice(&buf),
            );
            let report = pipeline::run(&req, cfg);
            if report.should_block() {
                return StreamOutcome::EarlyVerdict(buf, report);
            }
        }
    }

    StreamOutcome::Complete(buf)
}

/// Convert a [`ScanReport`] to an HTTP status code, for callers that
/// prefer a status-code signal over inspecting the response body.
pub fn status_for(report: &ScanReport) -> StatusCode {
    if report.should_block() {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::OK
    }
}

/// Hot-reload YARA rules.
///
/// Recompiles rules from `scan.rules_dir`.
/// On compilation failure the old engine is preserved unchanged —
/// an update must never weaken existing protection.
async fn rules_reload(State(state): State<AppState>) -> impl IntoResponse {
    let dir = state.settings.scan.rules_dir.clone();

    match pipeline::rules::reload_global(&dir) {
        Ok(count) => {
            tracing::info!(rules = count, dir = %dir.display(), "rule engine hot-reloaded");
            (
                StatusCode::OK,
                Json(json!({ "status": "ok", "rules_loaded": count })),
            )
        }
        Err(err) => {
            tracing::error!(error = %err, dir = %dir.display(), "rule reload failed, keeping old engine");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": err.to_string() })),
            )
        }
    }
}

/// Roll back to the most recently replaced rule engine.
///
/// Restores the prior rule set atomically — a bad rule update can be reverted
/// without a restart. Returns the restored rule-set version.
async fn rules_rollback() -> impl IntoResponse {
    match pipeline::rules::rollback_global() {
        Ok(version) => {
            let count = pipeline::rules::rule_count();
            tracing::info!(version = %version, rules = count, "rule engine rolled back");
            (
                StatusCode::OK,
                Json(json!({ "status": "ok", "rules_version": version, "rules_loaded": count })),
            )
        }
        Err(err) => {
            tracing::warn!(error = %err, "rule rollback failed");
            (
                StatusCode::CONFLICT,
                Json(json!({ "status": "error", "message": err.to_string() })),
            )
        }
    }
}

/// Re-apply the most recently rolled-back rule engine.
async fn rules_redo() -> impl IntoResponse {
    match pipeline::rules::redo_global() {
        Ok(version) => {
            let count = pipeline::rules::rule_count();
            tracing::info!(version = %version, rules = count, "rule engine redone");
            (
                StatusCode::OK,
                Json(json!({ "status": "ok", "rules_version": version, "rules_loaded": count })),
            )
        }
        Err(err) => {
            tracing::warn!(error = %err, "rule redo failed");
            (
                StatusCode::CONFLICT,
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

    /// Positive: the status endpoint reports the AI model version and
    /// whether a model is loaded.
    #[tokio::test]
    async fn status_reports_ai_model_state() {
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

        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(
            json["ai_model_version"].is_string(),
            "expected ai_model_version, got: {json}"
        );
        // No model is loaded in unit tests.
        assert_eq!(json["ai_model_loaded"], json!(false));
        assert_eq!(json["ai_enabled"], json!(false));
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

    /// Build a scan request for the concurrency tests.
    fn scan_request(body: Body) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/api/v1/scan")
            .header(header::CONTENT_TYPE, "application/xml")
            .body(body)
            .unwrap()
    }

    /// A body that emits `chunks` empty frames slowly before completing.
    /// Used to hold a concurrency permit deterministically.
    struct SlowBody {
        remaining: usize,
        interval: std::time::Duration,
    }

    impl SlowBody {
        fn new(chunks: usize) -> Self {
            Self {
                remaining: chunks,
                interval: std::time::Duration::from_millis(40),
            }
        }
    }

    impl hyper::body::Body for SlowBody {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            if self.remaining == 0 {
                return std::task::Poll::Ready(None);
            }
            self.remaining -= 1;
            let waker = cx.waker().clone();
            let interval = self.interval;
            tokio::spawn(async move {
                tokio::time::sleep(interval).await;
                waker.wake();
            });
            std::task::Poll::Pending
        }
    }

    /// Positive: `max_concurrency` is applied. With a cap of 1, a second
    /// concurrent request cannot start scanning until the first releases the
    /// permit — observable as the second request being delayed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrency_limit_is_applied() {
        let settings = Settings {
            server: crate::config::ServerConfig {
                max_concurrency: 1,
                ..Default::default()
            },
            scan: crate::config::ScanConfig {
                // Long deadline so the permit holder is not aborted early.
                request_deadline_ms: 60_000,
                stream_early_verdict: false,
                ..Default::default()
            },
            ..Settings::default()
        };
        let app = router(AppState::new(settings, CacheManager::disabled()));

        // First request holds the only permit: its body read never completes.
        let first = tokio::spawn({
            let app = app.clone();
            async move {
                let res = app
                    .oneshot(scan_request(Body::new(SlowBody::new(200))))
                    .await
                    .unwrap();
                res.status()
            }
        });

        // Let the first request acquire the permit.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            !first.is_finished(),
            "first request should still be in flight"
        );

        // The second request must not complete while the first holds the
        // permit. It waits for a permit (bounded limit), so bound the wait.
        let started = std::time::Instant::now();
        let second = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            app.oneshot(scan_request(Body::from("<a/>"))),
        )
        .await;
        let waited = started.elapsed();

        // It either timed out (still waiting) or completed after a delay.
        match second {
            Err(_) => assert!(
                waited >= std::time::Duration::from_millis(250),
                "request should have been held by the concurrency limit"
            ),
            Ok(res) => {
                let res = res.unwrap();
                assert_eq!(res.status(), StatusCode::OK);
                assert!(
                    waited >= std::time::Duration::from_millis(50),
                    "second request completed without waiting for a permit: {waited:?}"
                );
            }
        }

        first.abort();
    }
    /// Switch: with the deadline disabled (0), requests are never aborted.
    #[tokio::test]
    async fn deadline_disabled_never_aborts() {
        let settings = Settings {
            scan: crate::config::ScanConfig {
                request_deadline_ms: 0,
                ..Default::default()
            },
            ..Settings::default()
        };
        let app = router(AppState::new(settings, CacheManager::disabled()));
        let res = app.oneshot(scan_request(Body::from("<a/>"))).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    /// Boundary: a normal request under the default deadline succeeds.
    #[tokio::test]
    async fn request_within_deadline_succeeds() {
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

    /// Regression (P0-1, truncated stream): a body larger than `max_body_bytes`
    /// is rejected with 413 — the truncated prefix is never scanned, so an
    /// attacker cannot smuggle a payload past the size limit by relying on
    /// partial scanning.
    #[tokio::test]
    async fn oversized_body_is_rejected_not_truncated() {
        let settings = Settings {
            scan: crate::config::ScanConfig {
                max_body_bytes: 16,
                ..Default::default()
            },
            ..Settings::default()
        };
        let app = router(AppState::new(settings, CacheManager::disabled()));
        let big = "A".repeat(1024);
        let res = app.oneshot(scan_request(Body::from(big))).await.unwrap();
        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    /// Regression (P0-1): a body stream that fails mid-read is rejected with
    /// 400 — again, never scanned as a truncated prefix.
    #[tokio::test]
    async fn stream_read_error_is_rejected() {
        // A stream that yields one good frame then an I/O error.
        let body = Body::from_stream(futures::stream::iter(vec![
            Ok::<_, std::io::Error>(Bytes::from_static(b"partial-data")),
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "connection reset by peer",
            )),
        ]));

        let settings = Settings {
            scan: crate::config::ScanConfig {
                max_body_bytes: 1024 * 1024,
                ..Default::default()
            },
            ..Settings::default()
        };
        let app = router(AppState::new(settings, CacheManager::disabled()));
        let res = app.oneshot(scan_request(body)).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    /// Unit-level regression on the streaming reader itself: an oversize body
    /// yields `TooLarge` (not a truncated `Complete`).
    #[tokio::test]
    async fn read_body_streaming_returns_too_large() {
        let cfg = crate::config::ScanConfig {
            max_body_bytes: 8,
            ..Default::default()
        };
        let outcome = read_body_streaming(Body::from("0123456789"), &cfg, None).await;
        assert!(matches!(outcome, StreamOutcome::TooLarge));
    }

    /// Unit-level regression: a failing stream yields `ReadError`.
    #[tokio::test]
    async fn read_body_streaming_returns_read_error() {
        let cfg = crate::config::ScanConfig::default();
        let body = Body::from_stream(futures::stream::iter(vec![Err::<Bytes, _>(
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe"),
        )]));
        let outcome = read_body_streaming(body, &cfg, None).await;
        assert!(matches!(outcome, StreamOutcome::ReadError(_)));
    }
}
