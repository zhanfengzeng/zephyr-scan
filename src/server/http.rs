//! HTTP 扫描 API 和管理端点。
//!
//! | 方法 | 路径                    | 用途                                  |
//! |--------|-------------------------|------------------------------------------|
//! | GET    | `/health`               | 存活探针                           |
//! | GET    | `/api/v1/status`        | 引擎状态和已加载规则数      |
//! | POST   | `/api/v1/scan`          | 扫描原始载荷                       |
//! | POST   | `/api/v1/rules/reload`  | 热重载 YARA 规则            |
//! | GET    | `/api/v1/report/summary`| 扫描汇总统计（需启用）   |
//! | GET    | `/api/v1/report/recent` | 最近扫描记录（需启用）   |
//! | GET    | `/api/v1/report/trend`  | 趋势数据（需启用）        |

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

/// 构建 HTTP 路由器。
pub fn router(state: AppState) -> Router {
    let limit = state.settings.scan.max_body_bytes;

    let mut router = Router::new()
        .route("/health", get(health))
        .route("/api/v1/status", get(status))
        .route("/api/v1/scan", post(scan))
        .route("/api/v1/rules/reload", post(rules_reload));

    // 报表 API —— 仅在 report.api_enabled = true 时注册。
    if state.settings.report.api_enabled {
        router = router
            .route("/api/v1/report/summary", get(report_summary))
            .route("/api/v1/report/recent", get(report_recent))
            .route("/api/v1/report/trend", get(report_trend));
    }

    router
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

/// 扫描原始请求体。
///
/// 支持流式接收：调用方可用 `Transfer-Encoding: chunked` 或
/// `Content-Length`，服务端透明处理。
///
/// 流式行为（由 `scan.stream_early_verdict` 控制）：
/// - `true`（默认）：收到 `stream_window_kb` 数据后尝试早期判定，
///   命中即返回，不等待完整文件。
/// - `false`：始终等待完整文件。
///
/// 拦截判定仍以 `200` 返回，判定在 JSON 中。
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

    // 流式读取：边收边判定。
    let (body_bytes, early_report) = read_body_streaming(body, cfg).await;

    // 早期判定命中 —— 直接返回，不处理完整文件。
    if let Some(report) = early_report {
        tracing::info!(
            id = %report.id,
            verdict = ?report.verdict,
            score = report.score,
            findings = report.findings.len(),
            bytes = body_bytes.len(),
            "HTTP 流式早期判定命中"
        );
        return Json(report).into_response();
    }

    let req = ScanRequest::new(Source::Http, content_type, Bytes::from(body_bytes));

    // 缓存查找。任何缓存错误都不致命 —— 回退到扫描。
    let key = cache::key_for(&state.settings.cache.key_prefix, &req.body);
    let payload_hash = cache::hash_payload(&req.body);
    if state.cache.is_enabled() {
        if let Some(mut report) = state.cache.get(&key, &payload_hash).await {
            tracing::debug!(id = %req.id, "缓存命中");
            report.cached = true;
            return Json(report).into_response();
        }
    }

    // L3 LLM 分析可选且慢；只有深度路径执行网络 I/O。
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
        "扫描完成"
    );

    if state.cache.is_enabled() {
        let entry = cache::CachedEntry::new(payload_hash, report.clone());
        state.cache.set(&key, &entry).await;
    }

    Json(report).into_response()
}

/// 流式读取请求体，支持早期判定。
///
/// 边收边扫：收到 `stream_window_kb` 数据后尝试早期判定。
/// 命中即返回（不读完剩余）；未命中则继续接收完整文件。
///
/// 返回 `(完整载荷, 早期判定结果)`。早期判定命中时，载荷可能不完整。
async fn read_body_streaming(
    body: axum::body::Body,
    cfg: &crate::config::ScanConfig,
) -> (Vec<u8>, Option<ScanReport>) {
    use http_body_util::BodyExt;

    let window_size = cfg.stream_window_kb * 1024;
    let max_bytes = cfg.max_body_bytes;

    // 收集器：边收边扫。
    let mut buf = Vec::new();
    let mut stream = body.into_data_stream();

    while let Some(chunk_result) = stream.next().await {
        let chunk = match chunk_result {
            Ok(c) => c,
            Err(_) => break,
        };

        buf.extend_from_slice(&chunk);

        // 大小限制
        if buf.len() > max_bytes {
            break;
        }

        // 早期判定：收到足够数据后尝试。
        if cfg.stream_early_verdict && buf.len() >= window_size && !buf.is_empty() {
            let req = ScanRequest::new(
                Source::Http,
                None,
                Bytes::copy_from_slice(&buf),
            );
            let report = pipeline::run(&req, cfg);
            if report.is_blocking() {
                return (buf, Some(report));
            }
        }
    }

    (buf, None)
}

/// 将 [`ScanReport`] 转换为 HTTP 状态码，供偏好状态码信号
/// 而非检查响应体的调用方使用。
pub fn status_for(report: &ScanReport) -> StatusCode {
    if report.is_blocking() {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::OK
    }
}

/// 热重载 YARA 规则。
///
/// 从 `scan.rules_dir` 重新编译规则。编译失败时保留旧引擎不变 ——
/// 更新绝不能削弱现有防护。
async fn rules_reload(State(state): State<AppState>) -> impl IntoResponse {
    let dir = state.settings.scan.rules_dir.clone();
    match pipeline::rules::reload_global(&dir) {
        Ok(count) => {
            tracing::info!(rules = count, dir = %dir.display(), "规则引擎已热重载");
            (
                StatusCode::OK,
                Json(json!({ "status": "ok", "rules_loaded": count })),
            )
        }
        Err(err) => {
            tracing::error!(error = %err, dir = %dir.display(), "规则重载失败，保留旧引擎");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "status": "error", "message": err.to_string() })),
            )
        }
    }
}

// ─── 报表 API ─────────────────────────────────────────────────────────

/// 报表查询参数。
#[derive(Deserialize)]
struct ReportQuery {
    /// 起始时间（ISO 8601）。
    #[serde(default)]
    from: Option<String>,
    /// 结束时间（ISO 8601）。
    #[serde(default)]
    to: Option<String>,
    /// 返回记录数上限。
    #[serde(default)]
    limit: Option<usize>,
}

/// 默认时间范围：最近 24 小时。
fn default_time_range(from: &Option<String>, to: &Option<String>) -> (String, String) {
    let now = chrono::Utc::now();
    let default_from = (now - chrono::Duration::hours(24)).to_rfc3339();
    let default_to = now.to_rfc3339();
    (
        from.clone().unwrap_or(default_from),
        to.clone().unwrap_or(default_to),
    )
}

/// 打开报表数据库。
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

/// 扫描汇总统计。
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
                Json(json!({ "error": "报表数据库不可用" })),
            )
                .into_response();
        }
    };

    match store.summary(&from, &to).await {
        Ok(summary) => Json(summary).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "报表查询失败");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response()
        }
    }
}

/// 最近扫描记录。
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
                Json(json!({ "error": "报表数据库不可用" })),
            )
                .into_response();
        }
    };

    match store.recent_scans(limit).await {
        Ok(records) => Json(records).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "报表查询失败");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response()
        }
    }
}

/// 趋势数据（按小时）。
async fn report_trend(
    State(state): State<AppState>,
    Query(query): Query<ReportQuery>,
) -> Response {
    let (from, to) = default_time_range(&query.from, &query.to);

    let store = match open_report_store(&state).await {
        Ok(s) => s,
        Err(status) => {
            return (
                status,
                Json(json!({ "error": "报表数据库不可用" })),
            )
                .into_response();
        }
    };

    match store.hourly_trend(&from, &to).await {
        Ok(points) => Json(points).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "报表查询失败");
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
