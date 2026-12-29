//! Report statistics endpoints (tenant-scoped).

use super::*;

// ─── Coverage trend (H1/二2) ──────────────────────────────────────────

/// Per-family coverage trend over recent scans.
#[derive(Debug, serde::Serialize)]
pub(crate) struct CoverageTrend {
    pub family: String,
    pub applicable: u64,
    pub examined: u64,
    pub hits: u64,
    pub examination_rate: f64,
    pub hit_rate: f64,
    pub unexamined_rate: f64,
}

/// GET /api/v1/coverage/trend — per-family coverage over recent scans.
/// The negative-information core: "are our blind spots shrinking".
pub(crate) async fn coverage_trend(
    State(state): State<AppState>,
    extensions: axum::http::Extensions,
) -> Response {
    let tenant = tenant_label(&extensions);

    let store = match open_report_store(&state).await {
        Ok(s) => s,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "report store unavailable" })),
            )
                .into_response()
        }
    };

    let records = match store.recent_scans(500, &tenant).await {
        Ok(r) => r,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "coverage query failed" })),
            )
                .into_response()
        }
    };

    let mut families: std::collections::BTreeMap<String, (u64, u64, u64)> =
        std::collections::BTreeMap::new();
    for rec in &records {
        if let Some(explain_json) = &rec.explain {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(explain_json) {
                if let Some(cov) = v.get("coverage_compact").and_then(|c| c.as_array()) {
                    for entry in cov {
                        if let Some(s) = entry.as_str() {
                            if let Some((fam, _)) = s.split_once(':') {
                                let slot = families.entry(fam.to_string()).or_insert((0, 0, 0));
                                slot.0 += 1;
                                if !s.contains("not_applicable") {
                                    slot.1 += 1;
                                }
                                if s.contains(":hit") {
                                    slot.2 += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let trends: Vec<CoverageTrend> = families
        .into_iter()
        .map(|(family, (a, e, h))| CoverageTrend {
            family,
            applicable: a,
            examined: e,
            hits: h,
            examination_rate: if a > 0 { e as f64 / a as f64 } else { 0.0 },
            hit_rate: if e > 0 { h as f64 / e as f64 } else { 0.0 },
            unexamined_rate: if a > 0 {
                1.0 - (e as f64 / a as f64)
            } else {
                0.0
            },
        })
        .collect();

    (
        StatusCode::OK,
        Json(json!({ "tenant": tenant, "scans": records.len(), "families": trends })),
    )
        .into_response()
}

/// GET /api/v1/correlation?ioc=rule.prefix&hours=24 — W4: cross-payload
/// IOC/rule correlation over recent scans. The operational query behind
/// allow-with-expiry: "has this indicator appeared before, and how often?"
pub(crate) async fn correlation_check(
    State(state): State<AppState>,
    extensions: axum::http::Extensions,
    Query(q): Query<CorrelationQuery>,
) -> Response {
    // The caller's tenant, resolved by `access_middleware`.
    //
    // This used to pass the literal "default" to `recent_scans`, so a key bound
    // to a specific tenant could not see its own correlation data — and saw the
    // default tenant's scan ids and verdicts instead. Both halves were wrong: a
    // correctness defect and a cross-tenant metadata exposure. The other report
    // handlers in this file all read the real tenant; these two did not,
    // because each handler worked out the tenant for itself.
    let tenant = tenant_label(&extensions);

    let store = match open_report_store(&state).await {
        Ok(s) => s,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "report store unavailable" })),
            )
                .into_response()
        }
    };
    let prefixes: Vec<&str> = q.ioc.split(',').map(|s| s.trim()).collect();
    let hours = q.hours.unwrap_or(24).min(720);

    // W4: pull recent records and filter in Rust — the rule_ids column is
    // comma-separated, so a substring match catches prefixed ids.
    let records = match store.recent_scans(500, &tenant).await {
        Ok(r) => r,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "correlation query failed" })),
            )
                .into_response()
        }
    };
    let cutoff = chrono::Utc::now() - chrono::Duration::hours(hours as i64);
    let hits: Vec<serde_json::Value> = records
        .iter()
        .filter(|rec| {
            // Parse the timestamp; skip records outside the window.
            let ts = chrono::DateTime::parse_from_rfc3339(&rec.timestamp)
                .map(|t| t.with_timezone(&chrono::Utc))
                .unwrap_or(chrono::Utc::now());
            ts >= cutoff && prefixes.iter().any(|p| rec.rule_ids.contains(p))
        })
        .map(|rec| {
            json!({
                "scan_id": rec.id,
                "verdict": rec.verdict,
                "timestamp": rec.timestamp,
            })
        })
        .collect();
    let n = hits.len();
    (
        StatusCode::OK,
        Json(json!({
            "ioc": q.ioc,
            "hours": hours,
            "matches": n,
            "escalation_recommended": n >= 3,
            "recent": hits,
        })),
    )
        .into_response()
}

#[derive(Debug, serde::Deserialize)]
pub(crate) struct CorrelationQuery {
    pub ioc: String,
    #[serde(default)]
    pub hours: Option<u64>,
}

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
    let tenant = tenant_label(&extensions);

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
    let tenant = tenant_label(&extensions);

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
    let tenant = tenant_label(&extensions);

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
