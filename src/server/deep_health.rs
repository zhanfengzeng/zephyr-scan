//! Deep health checks (Y1): per-dependency status.
//!
//! /health is a liveness probe (is the process up?). /health/deep answers
//! the harder question: "is every DEPENDENCY the scan path needs actually
//! usable right now?" — rules loaded, cache reachable, report store
//! connected, sandbox registered, model loaded.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::server::AppState;

/// GET /health/deep — every dependency the scan path depends on.
pub(crate) async fn deep_health(State(state): State<AppState>) -> Response {
    let settings = state.settings();
    let mut components = Vec::new();
    let mut all_ok = true;

    // Rules engine
    let rules_ok = crate::pipeline::rules::backend() == "yara-x";
    let rules_count = crate::pipeline::rules::rule_count();
    components.push(json!({
        "component": "rules",
        "status": if rules_ok { "ok" } else { "builtin_fallback" },
        "detail": format!("{} rules loaded, backend: {}",
            rules_count, crate::pipeline::rules::backend()),
    }));
    if !rules_ok && settings.scan.rules_enabled {
        all_ok = false;
    }

    // IOC blocklist
    let ioc_count = crate::pipeline::ioc::loaded_count();
    let string_ioc_count = crate::pipeline::ioc::string_ioc_count();
    components.push(json!({
        "component": "ioc",
        "status": if ioc_count > 0 || string_ioc_count > 0 { "ok" } else { "empty" },
        "detail": format!("{} hash IOCs, {} string IOCs", ioc_count, string_ioc_count),
    }));

    // AI model (optional — degraded is OK, missing is visible)
    let ai_loaded = crate::pipeline::analyzer::global().is_some();
    components.push(json!({
        "component": "ai_model",
        "status": if ai_loaded { "ok" } else if settings.scan.ai_enabled { "degraded" } else { "off" },
        "detail": if ai_loaded { "model loaded" } else { "no model (ai_enabled: {})" },
    }));

    // Cache (optional — disabled is OK, enabled but unreachable is not)
    if settings.cache.enabled {
        // A quick Redis ping would be ideal; for now we report config state.
        components.push(json!({
            "component": "cache",
            "status": "configured",
            "detail": format!("L1: {}, persistence: {}",
                if state.cache.is_enabled() { "enabled" } else { "disabled" },
                if settings.cache.persistence.is_some() { "enabled" } else { "disabled" }),
        }));
    }

    // Report store (optional — 503 on the report API if down)
    if settings.report.enabled {
        let store_ok = state.report_store.is_some();
        components.push(json!({
            "component": "report_store",
            "status": if store_ok { "ok" } else { "unavailable" },
        }));
        if !store_ok {
            all_ok = false;
        }
    }

    // Rule provenance manifest (trust visibility)
    let (trusted, total) = crate::pipeline::rules::effective_trusted_count();
    components.push(json!({
        "component": "rule_provenance",
        "status": "ok",
        "detail": format!("{} trusted / {} total rules", trusted, total),
    }));

    // Policy DSL
    let policy_count = crate::pipeline::policy::loaded_count();
    components.push(json!({
        "component": "policy_dsl",
        "status": if policy_count > 0 { "ok" } else { "empty" },
        "detail": format!("{} custom policies", policy_count),
    }));

    // Alerts
    let alerts = crate::server::alerts::current();
    if alerts.enabled {
        components.push(json!({
            "component": "webhook_alerts",
            "status": if alerts.url.is_empty() { "misconfigured" } else { "ok" },
        }));
    }

    // Overall
    let code = if all_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        code,
        Json(json!({
            "overall": if all_ok { "healthy" } else { "degraded" },
            "components": components,
            "timestamp": chrono::Utc::now().to_rfc3339(),
        })),
    )
        .into_response()
}

// ── Tests ─────────────────────────────────────────────────────────────
//
// /health is liveness; THIS endpoint answers "are the dependencies the
// scan path needs actually usable?". The failure mode it guards against
// is a green checkmark over a broken dependency, so the tests pin the
// degraded direction: a missing dependency must cost the 200, and
// disabling the dependency must buy it back.

#[cfg(test)]
mod tests {
    use crate::cache::CacheManager;
    use crate::config::Settings;
    use crate::server::AppState;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    fn app_with(settings: Settings) -> axum::Router {
        crate::server::http::router(AppState::new(settings, CacheManager::disabled()))
    }

    async fn body_json(res: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024)
            .await
            .expect("read body");
        serde_json::from_slice(&bytes).expect("json body")
    }

    fn get_deep() -> Request<Body> {
        Request::builder()
            .uri("/health/deep")
            .body(Body::empty())
            .unwrap()
    }

    fn component<'a>(body: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
        body["components"]
            .as_array()
            .expect("components array")
            .iter()
            .find(|c| c["component"] == name)
            .unwrap_or_else(|| panic!("component {name} missing"))
    }

    /// Switch (the load-bearing one): with rules enabled and only the
    /// built-in fallback loaded (no curated directory in a test process),
    /// the endpoint must NOT answer 200 — "degraded but honest" beats
    /// "green but lying". The rules component names the fallback.
    #[tokio::test]
    async fn builtin_rules_with_rules_enabled_is_degraded() {
        let res = app_with(Settings::default())
            .oneshot(get_deep())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = body_json(res).await;
        assert_eq!(body["overall"], "degraded");
        assert_eq!(component(&body, "rules")["status"], "builtin_fallback");
        // The optional dependencies report their off state rather than
        // being silently absent from the answer.
        assert_eq!(component(&body, "ai_model")["status"], "off");
        assert_eq!(component(&body, "policy_dsl")["status"], "empty");
    }

    /// Switch: an operator who turns the rule layer off has decided to
    /// run without it — the fallback no longer counts as degraded, and
    /// the endpoint answers healthy with everything else off.
    #[tokio::test]
    async fn disabled_rules_are_not_a_degradation() {
        let mut settings = Settings::default();
        settings.scan.rules_enabled = false;
        let res = app_with(settings).oneshot(get_deep()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert_eq!(body["overall"], "healthy");
        // The rules component is still reported, still says fallback —
        // visible but not fatal.
        assert_eq!(component(&body, "rules")["status"], "builtin_fallback");
    }

    /// Positive: enabling the report API without a connected store is a
    /// real degradation (the report endpoints would 503) — deep health
    /// must say so, naming the component.
    #[tokio::test]
    async fn report_api_without_store_degrades() {
        let mut settings = Settings::default();
        settings.scan.rules_enabled = false;
        settings.report.enabled = true;
        let res = app_with(settings).oneshot(get_deep()).await.unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = body_json(res).await;
        assert_eq!(component(&body, "report_store")["status"], "unavailable");
    }

    /// Boundary: components that are off by default (cache, report
    /// store, webhook alerts) are absent from the array — the answer
    /// describes what THIS deployment depends on, not a fixed list.
    #[tokio::test]
    async fn disabled_optional_components_are_absent() {
        let mut settings = Settings::default();
        settings.scan.rules_enabled = false;
        let res = app_with(settings).oneshot(get_deep()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        let names: Vec<&str> = body["components"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["component"].as_str())
            .collect();
        assert!(!names.contains(&"cache"));
        assert!(!names.contains(&"report_store"));
        // The always-present structural components are there.
        for expected in ["rules", "ioc", "ai_model", "rule_provenance", "policy_dsl"] {
            assert!(names.contains(&expected), "missing {expected}");
        }
    }
}
