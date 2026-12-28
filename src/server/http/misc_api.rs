//! Probes and status: /health, /ready, /metrics, /api/v1/status.

use super::*;

pub(crate) async fn health() -> impl IntoResponse {
    // Liveness only. This answers "the process is alive" and deliberately
    // keeps answering yes while draining — restarting a draining instance
    // would turn a clean rolling upgrade into dropped requests.
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "lifecycle": crate::util::lifecycle::global().state().as_str(),
        })),
    )
}

/// Decide readiness from the lifecycle state and the rule-corpus condition.
///
/// Split out from the handler so the decision can be tested exhaustively
/// without touching the process-global lifecycle, which parallel tests share.
///
/// Running on the built-in rule set is a legitimate configuration, so the rule
/// corpus only affects readiness when `readiness_require_rules` is set.
pub(crate) fn readiness_decision(
    lc_state: crate::util::lifecycle::LifecycleState,
    rules_loaded: bool,
    require_rules: bool,
) -> (bool, &'static str) {
    use crate::util::lifecycle::LifecycleState;

    if require_rules && !rules_loaded {
        return (false, "rule corpus not loaded");
    }
    match lc_state {
        LifecycleState::Ready => (true, "ready"),
        LifecycleState::Starting => (false, "still starting"),
        LifecycleState::Draining => (false, "draining for shutdown"),
        LifecycleState::Stopped => (false, "stopped"),
    }
}

/// Readiness probe — should this instance receive traffic?
///
/// Returns `200` only in the `ready` state and `503` while starting, draining
/// or stopped, so a load balancer removes the instance during a rolling
/// upgrade while it is still serving its in-flight requests.
///
/// Kept separate from `/health` on purpose: conflating the two is what makes
/// orchestrators route traffic to a terminating pod.
pub(crate) async fn ready(State(state): State<AppState>) -> impl IntoResponse {
    let lifecycle = crate::util::lifecycle::global();
    let lc_state = lifecycle.state();
    let rules_loaded = pipeline::rules::backend() == "yara-x";

    let (is_ready, reason) = readiness_decision(
        lc_state,
        rules_loaded,
        state.settings().server.readiness_require_rules,
    );

    let status = if is_ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (
        status,
        Json(json!({
            "ready": is_ready,
            "lifecycle": lc_state.as_str(),
            "reason": reason,
            "in_flight": lifecycle.in_flight(),
            "rules_loaded": rules_loaded,
        })),
    )
}

/// Prometheus metrics endpoint (text exposition format).
///
/// Exposes scan counts by verdict/action, cache hits, and a latency histogram.
/// Intended to be scraped by Prometheus (or any compatible collector).
pub(crate) async fn metrics() -> impl IntoResponse {
    let mut body = crate::util::metrics::global().render_prometheus();
    body.push_str(&crate::util::metrics::render_export_and_slo());
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}

pub(crate) async fn status(State(state): State<AppState>) -> impl IntoResponse {
    let settings = state.settings();
    let scan = &settings.scan;
    // X3: webhook alert status.
    let alerts = crate::server::alerts::current();

    let (reloads_applied, reloads_rejected) = crate::util::lifecycle::global().reload_counts();
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "policy_version": scan.policy_version,
        "policy_generation": crate::cache::policy_generation(),
        "rules_enabled": scan.rules_enabled,
        "ai_enabled": scan.ai_enabled,
        "ai_model_version": pipeline::analyzer::MODEL_VERSION,
        "ai_model_loaded": pipeline::analyzer::global().is_some(),
        "ai_fast_mode": scan.ai_fast_mode,
        "rules_loaded": pipeline::rules::rule_count(),
        // H3: effective trusted rule count — the subset with full blocking
        // authority (curated + distributed), vs the total loaded.
        "rules_effective_trusted": {
            "trusted": pipeline::rules::effective_trusted_count().0,
            "total": pipeline::rules::effective_trusted_count().1,
            "observe_only": pipeline::rules::effective_trusted_count().1
                - pipeline::rules::effective_trusted_count().0,
        },
        "rules_backend": pipeline::rules::backend(),
        "rules_version": pipeline::rules::global_version(),
        // D1: per-source manifest — counts and a content digest per trust
        // tier, so an operator can see not just "rules changed" but WHICH
        // trust tier changed and by how much.
        "rules_tiers": pipeline::rules::global_tier_manifest()
            .into_iter()
            .map(|(tier, count, digest)| json!({
                "tier": tier.as_str(),
                "rules": count,
                "digest": digest,
            }))
            .collect::<Vec<_>>(),
        "rules_history": pipeline::rules::history_len(),
        "ioc_enabled": scan.ioc_enabled,
        "ioc_loaded": pipeline::ioc::loaded_count(),
        "max_body_bytes": scan.max_body_bytes,
        "cache_enabled": settings.cache.enabled,
        "cdr_enabled": settings.cdr.enabled,
        // Config hot-reload. The two counters are separate so that "nothing has
        // changed" and "your edit was refused" are distinguishable without
        // reading logs — a rejected policy edit is otherwise invisible from
        // outside, and an operator has no way to tell whether the threshold
        // they just set is in force.
        "config_reload_enabled": settings.reload.enabled,
        "alerts_enabled": alerts.enabled,
        "alerts_url_configured": !alerts.url.is_empty(),
        "config_reloads_applied": reloads_applied,
        "config_reloads_rejected": reloads_rejected,
        // Where async task state lives. `shared: false` means task ids are only
        // valid in THIS process — correct for a single instance, and the thing
        // that silently breaks behind a load balancer with more than one
        // replica, where a poll lands on a replica that never issued the id and
        // answers 404 for a task that exists. Reported so an operator can check
        // a running deployment rather than infer it.
        "task_store": state.task_store.backend_name(),
        "task_store_shared": state.task_store.is_shared(),
        "task_store_write_errors": state.task_store.stats().0,
        "task_store_read_errors": state.task_store.stats().1,
        "task_retention_secs": settings.async_tasks.retention_secs,
    }))
}
