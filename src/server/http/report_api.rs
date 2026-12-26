//! Report statistics endpoints (tenant-scoped).

use super::*;

/// Report query parameters.
#[derive(Deserialize)]
pub(crate) struct ReportQuery {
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
pub(crate) fn default_time_range(from: &Option<String>, to: &Option<String>) -> (String, String) {
    let now = chrono::Utc::now();
    let default_from = (now - chrono::Duration::hours(24)).to_rfc3339();
    let default_to = now.to_rfc3339();
    (
        from.clone().unwrap_or(default_from),
        to.clone().unwrap_or(default_to),
    )
}

/// Scan summary statistics.
pub(crate) async fn report_summary(
    State(state): State<AppState>,
    extensions: axum::http::Extensions,
    Query(query): Query<ReportQuery>,
) -> Response {
    // P1-4: reports are tenant-scoped. A key bound to a tenant sees only
    // its own records; history written before the tenant column existed
    // reads as `default`.
    let tenant = tenant_from(&extensions)
        .id
        .clone()
        .unwrap_or_else(|| "default".to_string());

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

    match store.summary(&from, &to, &tenant).await {
        Ok(summary) => Json(summary).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "report query failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                // No internal error strings to callers (P3-6): a DB error message
                // can quote DSNs or schema detail; the log keeps the detail.
                Json(json!({ "error": "report query failed" })),
            )
                .into_response()
        }
    }
}

/// Recent scan records.
pub(crate) async fn report_recent(
    State(state): State<AppState>,
    extensions: axum::http::Extensions,
    Query(query): Query<ReportQuery>,
) -> Response {
    // P1-4: reports are tenant-scoped. A key bound to a tenant sees only
    // its own records; history written before the tenant column existed
    // reads as `default`.
    let tenant = tenant_from(&extensions)
        .id
        .clone()
        .unwrap_or_else(|| "default".to_string());

    // Clamp like every other listing endpoint (P1-8): an unbounded ?limit
    // used to be pushed straight into SQL LIMIT and could pull the whole
    // table.
    let limit = query.limit.unwrap_or(20).min(500);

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

    match store.recent_scans(limit, &tenant).await {
        Ok(records) => Json(records).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "report query failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                // No internal error strings to callers (P3-6): a DB error message
                // can quote DSNs or schema detail; the log keeps the detail.
                Json(json!({ "error": "report query failed" })),
            )
                .into_response()
        }
    }
}

/// Trend data (hourly).
pub(crate) async fn report_trend(
    State(state): State<AppState>,
    extensions: axum::http::Extensions,
    Query(query): Query<ReportQuery>,
) -> Response {
    // P1-4: reports are tenant-scoped. A key bound to a tenant sees only
    // its own records; history written before the tenant column existed
    // reads as `default`.
    let tenant = tenant_from(&extensions)
        .id
        .clone()
        .unwrap_or_else(|| "default".to_string());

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

    match store.hourly_trend(&from, &to, &tenant).await {
        Ok(points) => Json(points).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "report query failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                // No internal error strings to callers (P3-6): a DB error message
                // can quote DSNs or schema detail; the log keeps the detail.
                Json(json!({ "error": "report query failed" })),
            )
                .into_response()
        }
    }
}
