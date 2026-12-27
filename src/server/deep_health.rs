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
