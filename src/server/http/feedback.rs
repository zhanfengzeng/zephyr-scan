//! FP/FN feedback endpoints.

use super::*;

/// Query recorded feedback counters and recent records.
///
/// With `scan.feedback_persistence` the answer comes from the database
/// (restart-surviving totals); otherwise from the bounded in-memory ring.
#[derive(Deserialize)]
pub(crate) struct FeedbackQuery {
    #[serde(default)]
    limit: Option<usize>,
}

/// Submit operator feedback on a scan (false positive / false negative).
///
/// Closes the detection-quality loop: labeled outcomes are recorded for review
/// and rule/model tuning. Never carries payload bytes. Returns `403` when
/// `scan.feedback_enabled` is false — the switch is honoured before anything
/// is stored, so a disabled deployment retains nothing.
///
/// With `scan.feedback_persistence` the record is **also** written to the
/// report database (`feedback_records`, reusing `cache.persistence`) so
/// labels survive a restart. A failed durable write is reported to the
/// caller (`503`) rather than silently dropped: an operator told "accepted"
/// must be able to trust that the label is durably recorded. The in-memory
/// ring is still updated first, so even a subsequent database outage never
/// loses the label entirely.
pub(crate) async fn feedback_submit(
    State(state): State<AppState>,
    Json(req): Json<pipeline::feedback::FeedbackRequest>,
) -> impl IntoResponse {
    if !state.settings().scan.feedback_enabled {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "feedback is disabled by configuration" })),
        )
            .into_response();
    }
    if req.scan_id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "scan_id is required" })),
        )
            .into_response();
    }
    let rec = pipeline::feedback::record(req);

    if state.settings().scan.feedback_persistence {
        match open_report_store(&state).await {
            Ok(store) => match store.insert_feedback(&rec).await {
                Ok(()) => {}
                Err(e) => {
                    tracing::error!(target: "audit", event = "feedback.persist_error", error = %e);
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({
                            "error": "feedback persistence is enabled but the write failed",
                            // L1 (development-stage-findings): no internal
                            // error detail to callers; the log has it.
                            "detail": "feedback persistence failed",
                        })),
                    )
                        .into_response();
                }
            },
            Err(status) => {
                return (
                    status,
                    Json(json!({
                        "error": "feedback persistence is enabled but no report database is configured",
                    })),
                )
                    .into_response();
            }
        }
    }

    (StatusCode::ACCEPTED, Json(rec)).into_response()
}

pub(crate) async fn feedback_summary(
    State(state): State<AppState>,
    Query(q): Query<FeedbackQuery>,
) -> impl IntoResponse {
    let limit = q.limit.unwrap_or(50).min(500);

    if state.settings().scan.feedback_persistence {
        return match open_report_store(&state).await {
            Ok(store) => match (
                store.feedback_counts().await,
                store.recent_feedback(limit).await,
            ) {
                (Ok((fp, fn_)), Ok(recent)) => (
                    StatusCode::OK,
                    Json(pipeline::feedback::FeedbackSummary {
                        false_positives: fp,
                        false_negatives: fn_,
                        recent,
                        // DB-backed path: attribution from the in-process
                        // ring (covers this process's labels; the DB rows
                        // feed the export script for cross-restart views).
                        attribution: pipeline::feedback::attribution(),
                    }),
                )
                    .into_response(),
                (Err(e), _) | (_, Err(e)) => {
                    tracing::error!(target: "audit", event = "feedback.read_error", error = %e);
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({ "error": "feedback store unavailable" })),
                    )
                        .into_response()
                }
            },
            Err(status) => (
                status,
                Json(json!({ "error": "no report database configured" })),
            )
                .into_response(),
        };
    }

    (StatusCode::OK, Json(pipeline::feedback::summary(limit))).into_response()
}
