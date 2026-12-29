//! HTTP scan API and management endpoints.
//!
//! Full route table is the `router()` below (source of truth); the
//! families: probes (`/health`, `/ready`), metrics (`/metrics`), status
//! (`/api/v1/status`), scan (`/api/v1/scan`), async+batch
//! (`/api/v1/scan/async[/{id}]`, `/api/v1/scan/batch`), CDR
//! (`/api/v1/scan/cdr`), feedback (`/api/v1/feedback`), OpenAPI
//! (`/api/v1/openapi.json`), rules admin (`/api/v1/rules/{reload,rollback,
//! redo}`), and the report API (`/api/v1/report/{summary,recent,trend}`,
//! registered only when `report.api_enabled`).

// The monolith split (P3-1): each endpoint family lives in its own file,
// all sharing the module root's imports via `use super::*`. Nothing moved
// behaviour — this is layout only. Tests kept verbatim in tests.rs.
mod feedback;
mod misc_api;
mod openapi;
mod report_api;
mod rules_admin;
mod scan;
mod tasks_api;

#[cfg(test)]
mod tests;

// Re-export so route registration (below) and the tests keep their paths.
pub(crate) use crate::server::capabilities::capabilities as capabilities_handler;
pub(crate) use crate::server::deep_health::*;

pub(crate) use crate::server::diff::scan_diff as scan_diff_pub;
pub(crate) use crate::server::ops::*;
pub(crate) use crate::server::ops::{key_generate, quarantine_list_handler as quarantine_list};
pub(crate) use feedback::*;
pub(crate) use misc_api::*;
pub(crate) use openapi::*;
pub(crate) use report_api::*;
pub(crate) use rules_admin::*;
pub(crate) use scan::*;
pub(crate) use tasks_api::*;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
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
    let limit = state.settings().scan.max_body_bytes;

    let mut router = Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/api/v1/status", get(status))
        .route("/api/v1/capabilities", get(capabilities_handler))
        .route("/metrics", get(metrics))
        .route("/api/v1/scan", post(scan))
        .route("/api/v1/scan/async", post(scan_async))
        .route("/api/v1/scan/async/{id}", get(scan_async_status))
        .route("/api/v1/scan/batch", post(scan_batch))
        .route("/api/v1/scan/cdr", post(scan_cdr))
        .route(
            "/api/v1/feedback",
            post(feedback_submit).get(feedback_summary),
        )
        .route("/api/v1/openapi.json", get(openapi))
        .route("/api/v1/rules/reload", post(rules_reload))
        .route("/api/v1/rules/reputation", get(rules_reputation))
        .route("/api/v1/rules/rollback", post(rules_rollback))
        .route("/api/v1/rules/redo", post(rules_redo));

    // Report API — only registered when report.api_enabled = true. These are the
    // endpoints that QUERY the report database, so gating them on the switch
    // that exposes that database is what the setting says it does.
    if state.settings().report.api_enabled {
        router = router
            .route("/api/v1/report/summary", get(report_summary))
            .route("/api/v1/report/recent", get(report_recent))
            .route("/api/v1/report/trend", get(report_trend))
            .route("/api/v1/coverage/trend", get(coverage_trend))
            .route("/api/v1/correlation", get(correlation_check));
    }

    // Operational endpoints — ALWAYS registered.
    //
    // These used to sit inside the `report.api_enabled` block above, and that
    // was a real defect rather than a design choice. `report.api_enabled`
    // defaults to **false**, so on a fresh clone — and in every deployment that
    // has not enabled reporting — all fourteen of these answered `404`:
    //
    //   GET  /health/deep            the deep health probe itself
    //   GET  /api/v1/config/drift    config drift detection
    //   GET  /api/v1/rules/lint      rule linting
    //   POST /api/v1/scan/diff       scan diffing
    //   GET  /api/v1/alerts/status   alerting state
    //   GET  /api/v1/audit/verify    audit-chain verification
    //   GET  /api/v1/quarantine/list quarantine listing
    //   POST /api/v1/keys/generate   API key generation
    //   POST /api/v1/rules/test      rule testing against a sample
    //
    // None of them reads the report database, and the setting that gated them
    // is documented as "Expose reporting HTTP API" — nothing about health,
    // linting or key generation. So an operator who read `docs/api.md` and
    // configured alerting had no alerting endpoint, and `/health/deep` — the
    // endpoint a load balancer is told to probe — was missing entirely.
    //
    // Whether each feature is ENABLED remains its own config's business: they
    // answer with their own "disabled" shape (404/503/200 as documented) rather
    // than vanishing from the router. An endpoint that disappears cannot tell
    // an operator that it is off; it can only tell them they typed the URL
    // wrong.
    router = router
        .route("/api/v1/rules/test", post(rules_test))
        .route("/api/v1/config/drift", get(config_drift))
        .route("/api/v1/alerts/status", get(alerts_status))
        .route("/api/v1/scan/diff", post(scan_diff_pub))
        // Replay reads a stored scan, so it needs the report store — but when
        // there isn't one it must SAY SO with a 503, not disappear. The
        // documented contract is that an operator gets a visible refusal, and
        // `scan_replay_without_report_store_is_503` asserts exactly that.
        .route("/api/v1/scan/replay/{id}", post(scan_replay))
        .route("/health/deep", get(deep_health))
        .route("/api/v1/rules/lint", get(rules_lint))
        .route("/api/v1/audit/verify", get(audit_verify))
        .route("/api/v1/quarantine/list", get(quarantine_list))
        .route("/api/v1/keys/generate", post(key_generate));

    // Concurrency limit + per-request deadline. `server.max_concurrency`
    // caps in-flight scans (excess requests wait for a permit); a request
    // exceeding `scan.request_deadline_ms` is aborted with 408. A deadline
    // of 0 DISABLES the budget (documented semantics — wiring it straight
    // into `from_millis` used to abort every request immediately).
    let max_concurrency = state.settings().server.max_concurrency.max(1);
    let deadline_ms = state.settings().scan.request_deadline_ms;
    let mut router = router
        .layer(axum::middleware::from_fn(track_in_flight))
        .layer(tower::limit::ConcurrencyLimitLayer::new(max_concurrency));
    if deadline_ms > 0 {
        let deadline = std::time::Duration::from_millis(deadline_ms);
        router = router.layer(axum::middleware::from_fn(
            move |req: axum::http::Request<axum::body::Body>, next: axum::middleware::Next| {
                request_deadline(req, next, deadline)
            },
        ));
    }
    router
        // A hard ceiling frozen at startup (P0-3 note): the per-policy
        // `max_body_bytes` is enforced LIVE by the scan handlers while
        // streaming (and by the ICAP reader), so a config reload can tighten
        // the limit immediately and loosen it up to this ceiling. Anything
        // above the ceiling needs a restart — the fail-closed direction.
        .layer(DefaultBodyLimit::max(limit))
        .layer(axum::middleware::from_fn_with_state(
            // P0-3: the middleware reads the live settings per request via
            // `state.settings()`; passing a Settings snapshot here froze the
            // ACL/RBAC/tenancy state at startup, so a revoked key kept
            // working until restart.
            state.clone(),
            access_middleware,
        ))
        .with_state(state)
}

/// Count in-flight requests so a drain can report its own progress.
///
/// The guard is held across the whole request and released on drop — including
/// when a handler panics or the request is cancelled — so the counter cannot
/// leak and stall a shutdown waiting for work that has already finished.
async fn track_in_flight(
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Response {
    let lifecycle = crate::util::lifecycle::global();
    let _guard = lifecycle.enter();
    next.run(req).await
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

/// Access middleware — ACL (IP + API key), RBAC (role permissions) and
/// tenant resolution, applied in that order.
///
/// The resolved tenant is placed in the request extensions so handlers can
/// apply the tenant's policy overrides without re-parsing headers.
///
/// Takes `AppState` (not a `Settings` snapshot) and reads the live settings
/// on EVERY request (P0-3): a key revoked by a config reload must stop
/// working on the next request, not after a restart. The ICAP frontend has
/// always read per connection; the two frontends now behave the same.
async fn access_middleware(
    axum::extract::State(state): axum::extract::State<crate::server::AppState>,
    mut req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Response {
    use crate::{acl, rbac, tenant};

    let settings = state.settings();
    let acl_cfg = &settings.acl;
    let rbac_cfg = &settings.rbac;
    let tenancy_cfg = &settings.tenancy;

    let path = req.uri().path().to_string();
    let method = req.method().to_string();

    // Skip access checks for the liveness probe unless explicitly protected,
    // so an orchestrator can health-check without holding a key.
    // Both probes are unauthenticated by default: a load balancer and a
    // Kubernetes kubelet hold no API key.
    let is_probe = path == "/health" || path == "/ready";
    if is_probe && !acl_cfg.require_key_for_health && !rbac_cfg.enabled {
        return next.run(req).await;
    }

    // ── 1. ACL: API key (legacy shared key) ─────────────────────────────
    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let token = auth_header.and_then(|h| acl::extract_bearer_token(h));

    match acl::check_api_key(token, acl_cfg) {
        acl::AclDecision::Deny => {
            // P2-5: authentication failures are audit events (no key
            // material, only the fact and the route).
            tracing::warn!(target: "audit", event = "auth.api_key_rejected", method = %method, path = %path);
            crate::util::audit_chain::audit("auth.api_key_rejected");
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "invalid or missing API key" })),
            )
                .into_response();
        }
        acl::AclDecision::Allow => {}
    }

    // ── 2. ACL: IP allow/deny lists ─────────────────────────────────────
    // P0-2: the SOCKET peer address is what gets judged; X-Forwarded-For is
    // consulted only when the peer is a configured trusted proxy (see
    // `acl::resolve_client_ip`). The old code read the header verbatim and
    // SKIPPED the whole check when it was absent — a request without the
    // header bypassed both lists, and a forged one could satisfy an
    // allowlist. No peer address at all (a caller that did not enable
    // ConnectInfo) is fail-closed while the ACL is on.
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0.ip());
    let xff = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok());

    let client_ip = match peer {
        Some(peer) => Some(acl::resolve_client_ip(peer, xff, acl_cfg)),
        None if acl_cfg.enabled => {
            tracing::warn!(
                path = %path,
                "no peer address on request while ACL is enabled; refusing (fail-closed)"
            );
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "IP address not allowed" })),
            )
                .into_response();
        }
        None => None,
    };

    if let Some(ip) = client_ip {
        match acl::check_ip(ip, acl_cfg) {
            acl::AclDecision::Deny => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "IP address not allowed" })),
                )
                    .into_response();
            }
            acl::AclDecision::Allow => {}
        }

        // Per-IP rate limit (P1-1), read from the live settings. Judged on
        // the same resolved client IP the ACL uses.
        let limit = settings.server.rate_limit_per_min;
        if limit > 0 && !crate::server::ratelimit::global().allow(ip, limit) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({ "error": "rate limit exceeded" })),
            )
                .into_response();
        }
    }

    // ── 3. RBAC: identify the caller and check the route's permission ───
    let auth = rbac::authenticate(token, rbac_cfg);
    let required = rbac::required_permission(&method, &path);

    // The liveness probe requires no permission, so it must also not be
    // rejected for lacking a key — otherwise turning RBAC on would break every
    // orchestrator health check. `acl.require_key_for_health` still forces a
    // key when a deployment wants the probe protected.
    let health_exempt = is_probe && !acl_cfg.require_key_for_health && required.is_none();

    if rbac_cfg.enabled && !health_exempt {
        if auth == rbac::Authenticated::Denied {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "invalid or missing API key" })),
            )
                .into_response();
        }

        let role = rbac::role_of(auth);
        if let Some(required) = required {
            if !rbac::role_allows(role, required) {
                tracing::warn!(
                    role = role.as_str(),
                    permission = required.as_str(),
                    path = %path,
                    "RBAC denied request"
                );
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": "role is not permitted to perform this action",
                        "role": role.as_str(),
                        "required_permission": required.as_str(),
                    })),
                )
                    .into_response();
            }
        }
    }

    // ── 4. Tenant resolution ────────────────────────────────────────────
    // The key binding is trusted; the header is only consulted when
    // `trust_tenant_header` is explicitly enabled.
    let key_tenant = rbac::tenant_of(auth);
    let header_value = req
        .headers()
        .get(tenancy_cfg.header.as_str())
        .and_then(|v| v.to_str().ok());

    let resolved = tenant::resolve(key_tenant, header_value, tenancy_cfg);

    // A request that resolves to no tenant is refused when the deployment
    // requires one, rather than being silently served under the default. The
    // liveness probe is exempt for the same reason it is exempt from RBAC:
    // an orchestrator health check carries no tenant.
    if tenancy_cfg.enabled && tenancy_cfg.require_tenant && resolved.id.is_none() && !health_exempt
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "a tenant could not be resolved for this request" })),
        )
            .into_response();
    }

    // Tenant kill switch: a tenant configured off is refused outright.
    let policy = tenant::policy_for(&resolved, tenancy_cfg);
    if tenancy_cfg.enabled && !policy.is_enabled() {
        tracing::warn!(tenant = %resolved.label(), "request for a disabled tenant");
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "tenant is disabled" })),
        )
            .into_response();
    }

    req.extensions_mut().insert(resolved);

    next.run(req).await
}

/// Extract the tenant resolved by [`access_middleware`], falling back to the
/// default policy when the middleware did not run (e.g. in unit tests).
fn tenant_from(extensions: &axum::http::Extensions) -> crate::tenant::ResolvedTenant {
    extensions
        .get::<crate::tenant::ResolvedTenant>()
        .cloned()
        .unwrap_or(crate::tenant::ResolvedTenant {
            id: None,
            source: crate::tenant::TenantSource::Default,
        })
}

/// The tenant label for this request, as a string.
///
/// The single place a handler should get the tenant from. `access_middleware`
/// has already resolved it — from the API key binding, or a trusted header, or
/// the default — so handlers must read that answer rather than work it out
/// again.
///
/// They did work it out again, and two of them got it wrong:
/// `correlation_check` and `scan_replay` both passed the literal `"default"` to
/// the report store, so a key bound to a specific tenant could not see its own
/// records and could read the default tenant's. A single helper is what makes
/// that class of mistake unavailable rather than merely discouraged.
pub(crate) fn tenant_label(extensions: &axum::http::Extensions) -> String {
    tenant_from(extensions)
        .id
        .unwrap_or_else(|| "default".to_string())
}

/// The scan configuration in force for this request.
///
/// When tenancy is off this is just a clone of the global configuration. When
/// it is on, the tenant's overrides are applied to a **copy**, so one tenant's
/// thresholds, actions and exceptions never affect another's request and the
/// global configuration is never mutated.
fn effective_scan_cfg(
    settings: &crate::config::Settings,
    extensions: &axum::http::Extensions,
) -> (crate::config::ScanConfig, String) {
    let resolved = tenant_from(extensions);
    let label = resolved.label().to_string();
    if !settings.tenancy.enabled {
        return (settings.scan.clone(), label);
    }
    let policy = crate::tenant::policy_for(&resolved, &settings.tenancy);
    (
        crate::tenant::effective_scan_config(&settings.scan, policy),
        label,
    )
}

/// Whether this request's tenant may use CDR.
fn cdr_allowed(settings: &crate::config::Settings, extensions: &axum::http::Extensions) -> bool {
    let resolved = tenant_from(extensions);
    let policy = crate::tenant::policy_for(&resolved, &settings.tenancy);
    crate::tenant::cdr_permitted(settings.cdr.enabled, policy)
}

/// Open the report database.
pub(crate) async fn open_report_store(
    state: &AppState,
) -> Result<std::sync::Arc<report::store::ReportStore>, StatusCode> {
    // The shared, startup-connected pool (P1-8). The old helper opened a
    // NEW sqlx pool and re-ran the schema DDL on every /api/v1/report/* and
    // /api/v1/feedback request — high latency, connection churn, while the
    // already-connected store on AppState sat unused.
    state
        .report_store
        .clone()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
}
