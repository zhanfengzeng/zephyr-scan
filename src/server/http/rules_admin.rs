//! Rule engine management endpoints (reload/rollback/redo).

use super::*;

/// Hot-reload YARA rules.
///
/// Recompiles rules from `scan.rules_dir`.
/// On compilation failure the old engine is preserved unchanged —
/// an update must never weaken existing protection.
/// GET /api/v1/rules/reputation (V1 四3): the rule reputation ranking.
pub(crate) async fn rules_reputation() -> impl IntoResponse {
    let ranking = crate::pipeline::rules::reputation();
    axum::Json(serde_json::json!({
        "total_tracked": ranking.len(),
        "ranking": ranking,
    }))
}

pub(crate) async fn rules_reload(State(state): State<AppState>) -> impl IntoResponse {
    let dir = state.settings().scan.rules_dir.clone();
    let ioc_dir = state.settings().scan.ioc_dir.clone();

    match pipeline::rules::reload_global(&dir, &ioc_dir) {
        Ok(count) => {
            // P2-5: replacing the fleet's rule set is a security-relevant
            // management action — it belongs in the audit stream, not only
            // the operational log.
            tracing::info!(target: "audit", event = "rules.reload", rules = count, dir = %dir.display());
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
                // L1: fixed message — the error detail (paths, causes) stays in
                // the log, not the response.
                Json(json!({ "status": "error", "message": "operation failed; see server log" })),
            )
        }
    }
}

/// Roll back to the most recently replaced rule engine.
///
/// Restores the prior rule set atomically — a bad rule update can be reverted
/// without a restart. Returns the restored rule-set version.
pub(crate) async fn rules_rollback() -> impl IntoResponse {
    match pipeline::rules::rollback_global() {
        Ok(version) => {
            let count = pipeline::rules::rule_count();
            tracing::info!(target: "audit", event = "rules.rollback", version = %version, rules = count);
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
                // L1: fixed message — the error detail (paths, causes) stays in
                // the log, not the response.
                Json(json!({ "status": "error", "message": "operation failed; see server log" })),
            )
        }
    }
}

/// Re-apply the most recently rolled-back rule engine.
pub(crate) async fn rules_redo() -> impl IntoResponse {
    match pipeline::rules::redo_global() {
        Ok(version) => {
            let count = pipeline::rules::rule_count();
            tracing::info!(target: "audit", event = "rules.redo", version = %version, rules = count);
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
                // L1: fixed message — the error detail (paths, causes) stays in
                // the log, not the response.
                Json(json!({ "status": "error", "message": "operation failed; see server log" })),
            )
        }
    }
}

// ─── Report API ───────────────────────────────────────────────────────
