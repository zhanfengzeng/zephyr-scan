//! The async/batch scan API.

use super::*;

/// Submit a payload for asynchronous scanning.
///
/// Returns `202 Accepted` with the task id; poll `GET /api/v1/scan/async/{id}`
/// for the result. Identical payloads are not re-scanned (cache dedup).
pub(crate) async fn scan_async(
    State(state): State<AppState>,
    extensions: axum::http::Extensions,
    Json(req): Json<crate::server::tasks::AsyncScanRequest>,
) -> impl IntoResponse {
    // Reject an empty body up front.
    if req.body_b64.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "body_b64 is required" })),
        )
            .into_response();
    }

    // Capture the tenant-scoped policy at submit time, so the background task
    // scans under the submitting tenant's policy rather than the global one.
    let settings = state.settings();
    let (cfg, tenant) = effective_scan_cfg(&settings, &extensions);
    let cfg = std::sync::Arc::new(cfg);
    // Callbacks are a channel the operator must open: refuse the submission
    // with a clear error rather than accepting and silently skipping.
    if req.callback_url.is_some() && !settings.async_tasks.callback_enabled {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "callback_url is not permitted: async_tasks.callback_enabled is false"
            })),
        )
            .into_response();
    }
    let id = crate::server::tasks::submit(&state.task_store, &state, &cfg, &tenant, req).await;
    tracing::debug!(task_id = %id, tenant = %tenant, "async scan submitted");

    (
        StatusCode::ACCEPTED,
        Json(json!({ "task_id": id, "status": "pending" })),
    )
        .into_response()
}

/// Query an asynchronous scan task's status and result.
pub(crate) async fn scan_async_status(
    State(state): State<AppState>,
    extensions: axum::http::Extensions,
    Path(id): Path<String>,
) -> impl IntoResponse {
    // A task answers only to its owning tenant; a mismatch is reported the
    // same as an unknown id so the endpoint cannot be used to probe which
    // task ids exist.
    let tenant = tenant_from(&extensions).label().to_string();
    match state.task_store.get_for_tenant(&id, &tenant).await {
        Some(task) => (StatusCode::OK, Json(task)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "task not found", "task_id": id })),
        )
            .into_response(),
    }
}

/// Scan a batch of payloads, returning one result per item in request order.
///
/// Each item is scanned independently (with cache dedup); a malformed item
/// yields an error for that slot without failing the whole batch.
pub(crate) async fn scan_batch(
    State(state): State<AppState>,
    extensions: axum::http::Extensions,
    Json(req): Json<crate::server::tasks::BatchScanRequest>,
) -> impl IntoResponse {
    if req.items.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "items must not be empty" })),
        )
            .into_response();
    }
    if req.items.len() > crate::server::tasks::MAX_BATCH_ITEMS {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({
                "error": "batch too large",
                "max_items": crate::server::tasks::MAX_BATCH_ITEMS
            })),
        )
            .into_response();
    }

    // Each item is scanned under the submitting tenant's policy.
    let settings = state.settings();
    let (cfg, tenant) = effective_scan_cfg(&settings, &extensions);
    let results = crate::server::tasks::scan_batch(&state, &cfg, &tenant, &req.items).await;
    (
        StatusCode::OK,
        Json(json!({ "results": results, "tenant": tenant })),
    )
        .into_response()
}
