//! HTTP scan API and management endpoints.
//!
//! | Method | Path                    | Purpose                                  |
//! |--------|-------------------------|------------------------------------------|
//! | GET    | `/health`               | Liveness probe                           |
//! | GET    | `/api/v1/status`        | Engine status and loaded rule count      |
//! | POST   | `/api/v1/scan`          | Scan a raw payload                       |
//! | POST   | `/api/v1/rules/reload`  | Hot-reload YARA rules                    |
//! | GET    | `/api/v1/report/summary`| Scan summary stats (requires enable)     |
//! | GET    | `/api/v1/report/recent` | Recent scan records (requires enable)    |
//! | GET    | `/api/v1/report/trend`  | Trend data (requires enable)             |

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
        .route("/api/v1/rules/rollback", post(rules_rollback))
        .route("/api/v1/rules/redo", post(rules_redo));

    // Report API — only registered when report.api_enabled = true.
    if state.settings().report.api_enabled {
        router = router
            .route("/api/v1/report/summary", get(report_summary))
            .route("/api/v1/report/recent", get(report_recent))
            .route("/api/v1/report/trend", get(report_trend));
    }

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

async fn health() -> impl IntoResponse {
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
fn readiness_decision(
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
async fn ready(State(state): State<AppState>) -> impl IntoResponse {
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

/// Prometheus metrics endpoint (text exposition format).
///
/// Exposes scan counts by verdict/action, cache hits, and a latency histogram.
/// Intended to be scraped by Prometheus (or any compatible collector).
async fn metrics() -> impl IntoResponse {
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

async fn status(State(state): State<AppState>) -> impl IntoResponse {
    let settings = state.settings();
    let scan = &settings.scan;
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
        "rules_backend": pipeline::rules::backend(),
        "rules_version": pipeline::rules::global_version(),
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
        "config_reloads_applied": reloads_applied,
        "config_reloads_rejected": reloads_rejected,
    }))
}

/// Scan the raw request body.
///
/// Supports streaming reception: callers may use `Transfer-Encoding: chunked`
/// or `Content-Length`; the server handles both transparently.
///
/// Streaming behavior (controlled by `scan.stream_early_verdict`):
/// - `true` (default): attempt an early verdict once `stream_window_kb`
///   of data has arrived; on a hit, return immediately without waiting
///   for the complete file.
/// - `false`: always wait for the complete file.
///
/// Blocking verdicts are still returned with `200`; the verdict is in the JSON.
/// The uncached scan path, factored out of `scan` for singleflight (P1-6):
/// this runs while the per-key gate is held, so exactly one caller per key
/// executes it; the result is written to the cache before the gate drops.
///
/// L3 analysis (LLM + sandbox) is optional and slow; only the deep path does
/// network I/O. The deep path runs under the SAME tenant-scoped snapshot as
/// the fast path: passing the global config here would silently drop this
/// tenant's block_threshold / shadow_mode / exception_rule_prefixes /
/// max_body_bytes overrides exactly when L3 is on.
#[allow(clippy::too_many_arguments)]
async fn scan_uncached(
    state: &AppState,
    req: &ScanRequest,
    cfg: &crate::config::ScanConfig,
    key: &str,
    payload_hash: &str,
    tenant: &str,
) -> ScanReport {
    let report = if state.settings().llm.enabled || state.settings().sandbox.enabled {
        pipeline::run_deep(
            req,
            cfg,
            &state.settings().llm,
            &state.settings().sandbox,
            key,
        )
        .await
    } else {
        // CPU-bound scan on the blocking pool (P1-2), not the async worker.
        pipeline::run_blocking(req.clone(), cfg.clone()).await
    };

    if state.cache.is_enabled() {
        let entry = cache::CachedEntry::new(payload_hash.to_owned(), report.clone());
        state.cache.set(key, &entry).await;
    }
    let _ = tenant; // recorded by the caller, which owns the ScanContext
    report
}

async fn scan(
    State(state): State<AppState>,
    extensions: axum::http::Extensions,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    // Tenant-scoped policy: a copy of the global config with this tenant's
    // overrides applied. Never mutates the global settings.
    //
    // One snapshot for the whole request: config reload can swap the settings
    // underneath us, and a request that read `scan` from the old configuration
    // and `cdr` from the new one would be evaluated against a policy that
    // never existed.
    let settings = state.settings();
    let (cfg, tenant) = effective_scan_cfg(&settings, &extensions);
    let cfg = &cfg;

    // Streaming read: scan as data arrives. A limit breach or stream error
    // is a hard reject — scanning a truncated prefix would be fail-open.
    let (body_bytes, early_report) =
        match read_body_streaming(body, cfg, content_type.as_deref()).await {
            StreamOutcome::Complete(bytes) => (bytes, None),
            StreamOutcome::EarlyVerdict(bytes, report) => (bytes, Some(report)),
            StreamOutcome::TooLarge => {
                tracing::warn!("HTTP payload rejected: exceeds max_body_bytes");
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(json!({
                        "error": "payload exceeds max_body_bytes",
                        "verdict": "error",
                    })),
                )
                    .into_response();
            }
            StreamOutcome::ReadError(err) => {
                tracing::warn!(error = %err, "HTTP body stream error, rejecting");
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": "request body could not be read",
                        "verdict": "error",
                    })),
                )
                    .into_response();
            }
        };

    // Early verdict hit — return directly without processing the full file.
    if let Some(report) = early_report {
        tracing::info!(
            id = %report.id,
            verdict = ?report.verdict,
            score = report.score,
            findings = report.findings.len(),
            bytes = body_bytes.len(),
            "HTTP streaming early verdict hit"
        );
        state
            .record_scan(
                &report,
                crate::server::ScanContext {
                    source: Source::Http,
                    content_type: content_type.as_deref(),
                    body_size: body_bytes.len(),
                    cache_hit: false,
                    payload_hash: &cache::hash_payload(&body_bytes),
                    tenant: &tenant,
                    client_ip: None,
                },
            )
            .await;
        return Json(report).into_response();
    }

    let req = ScanRequest::new(Source::Http, content_type.clone(), Bytes::from(body_bytes));

    // Cache lookup. Any cache error is non-fatal — fall back to scanning.
    // The key is scoped to the tenant, because a verdict depends on the
    // policy it was computed under — two tenants must never share one.
    let key = cache::key_for_tenant(&state.settings().cache.key_prefix, &tenant, &req.body);
    // SHA-256 of the payload feeds the cache (tamper check) and the audit
    // record — with the cache disabled it is pure cost (~35 ms per 10 MiB),
    // so compute it only when at least one consumer is active.
    let payload_hash = if state.cache.is_enabled() || state.settings().report.enabled {
        cache::hash_payload(&req.body)
    } else {
        String::new()
    };
    if state.cache.is_enabled() {
        if let Some(mut report) = state.cache.get(&key, &payload_hash).await {
            tracing::debug!(id = %req.id, "cache hit");
            report.cached = true;
            state
                .record_scan(
                    &report,
                    crate::server::ScanContext {
                        source: Source::Http,
                        content_type: content_type.as_deref(),
                        body_size: req.len(),
                        cache_hit: true,
                        payload_hash: &payload_hash,
                        tenant: &tenant,
                        client_ip: None,
                    },
                )
                .await;
            return Json(report).into_response();
        }
    }

    // Singleflight (P1-6): concurrent misses on one key queue here; the
    // first scans and populates the cache, the rest wake and take the
    // fresh entry instead of stampeding the engine. The gate (when active)
    // is held across scan + cache-write inside scan_uncached.
    // Bound to a name so it lives to the end of this block — dropping it
    // early would open the gate mid-scan.
    let _gate = state.cache.singleflight_gate(&key).await;
    // Double-check: the gate holder may have populated the cache while we
    // waited.
    let second = if state.cache.is_enabled() {
        state.cache.get(&key, &payload_hash).await
    } else {
        None
    };
    let report = match second {
        Some(mut hit) => {
            hit.cached = true;
            hit
        }
        None => scan_uncached(&state, &req, cfg, &key, &payload_hash, &tenant).await,
    };

    tracing::info!(
        id = %report.id,
        verdict = ?report.verdict,
        score = report.score,
        findings = report.findings.len(),
        bytes = req.len(),
        elapsed_ms = report.elapsed_ms,
        "scan completed"
    );

    state
        .record_scan(
            &report,
            crate::server::ScanContext {
                source: Source::Http,
                content_type: content_type.as_deref(),
                body_size: req.len(),
                cache_hit: false,
                payload_hash: &payload_hash,
                tenant: &tenant,
                client_ip: None,
            },
        )
        .await;

    Json(report).into_response()
}

// ─── Async task API & batch (P1-5) ────────────────────────────────────

/// Submit a payload for asynchronous scanning.
///
/// Returns `202 Accepted` with the task id; poll `GET /api/v1/scan/async/{id}`
/// for the result. Identical payloads are not re-scanned (cache dedup).
async fn scan_async(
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
async fn scan_async_status(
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
async fn scan_batch(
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
async fn feedback_submit(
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
                            "detail": format!("{e}"),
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

/// Query recorded feedback counters and recent records.
///
/// With `scan.feedback_persistence` the answer comes from the database
/// (restart-surviving totals); otherwise from the bounded in-memory ring.
#[derive(Deserialize)]
struct FeedbackQuery {
    #[serde(default)]
    limit: Option<usize>,
}

async fn feedback_summary(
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

/// Scan a payload and, where possible, return a **reconstructed** copy that has
/// been disarmed and then verified by a full re-scan (CDR — content disarm and
/// reconstruction).
///
/// The response always carries the scan report for the *original* payload. The
/// `cdr` object reports whether a rebuilt copy is deliverable:
///
/// - `deliverable: true` — `sanitized_b64` holds the reconstructed bytes,
///   which re-scanned clean and may be forwarded to the recipient.
/// - `deliverable: false` — no copy is offered. `reason` says why, and the
///   caller must keep its original block/quarantine decision. This covers an
///   unsupported format, a reconstruction failure, and — importantly — a
///   rebuilt payload whose re-scan was *not* clean.
///
/// Returns `403` when `cdr.enabled` is false. CDR never turns a blocking
/// verdict into a `200` with deliverable bytes unless the rebuilt payload is
/// proven clean.
async fn scan_cdr(
    State(state): State<AppState>,
    extensions: axum::http::Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let settings = state.settings();
    let cdr_cfg = &settings.cdr;
    let (scan_cfg, tenant) = effective_scan_cfg(&settings, &extensions);
    let scan_cfg = &scan_cfg;

    // CDR must be enabled globally AND permitted for this tenant — a tenant
    // can narrow CDR, never widen it.
    if !cdr_allowed(&settings, &extensions) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "CDR is disabled by configuration",
                "deliverable": false,
                "reason": pipeline::cdr::DeclineReason::Disabled.as_str(),
            })),
        )
            .into_response();
    }

    if body.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "empty payload", "deliverable": false })),
        )
            .into_response();
    }

    // The tenant's size limit applies on the CDR channel too (P1-4): this
    // endpoint used to accept anything under the global body limit.
    if body.len() > scan_cfg.max_body_bytes {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({
                "error": "payload exceeds this tenant's max_body_bytes",
                "deliverable": false,
            })),
        )
            .into_response();
    }

    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let req = ScanRequest::new(Source::Http, content_type.clone(), body.clone());
    // CPU-bound scan on the blocking pool (P1-2).
    let report = pipeline::run_blocking(req.clone(), scan_cfg.clone()).await;

    // CDR scans are real scans: they belong in metrics, reports, SIEM and SLO
    // like every other channel (they were previously invisible there).
    let payload_hash = crate::cache::hash_payload(&body);
    state
        .record_scan(
            &report,
            crate::server::ScanContext {
                source: Source::Http,
                content_type: content_type.as_deref(),
                body_size: body.len(),
                cache_hit: false,
                payload_hash: &payload_hash,
                tenant: &tenant,
                client_ip: None,
            },
        )
        .await;

    // Reconstruction is CPU-bound (archive rebuilds plus a full re-scan), so it
    // runs on the blocking pool rather than stalling the async worker.
    let cdr_req = req.clone();
    let scan_cfg_owned = scan_cfg.clone();
    let cdr_cfg_owned = cdr_cfg.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        pipeline::cdr::reconstruct(&cdr_req, &scan_cfg_owned, &cdr_cfg_owned)
    })
    .await;

    let outcome = match outcome {
        Ok(o) => o,
        Err(err) => {
            // Fail-closed: a failed reconstruction task yields no deliverable
            // copy, and the original report still carries the blocking verdict.
            tracing::error!(error = %err, "CDR task failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": "CDR reconstruction failed",
                    "deliverable": false,
                    "reason": pipeline::cdr::DeclineReason::Malformed.as_str(),
                    "report": report,
                })),
            )
                .into_response();
        }
    };

    let summary = outcome.summary();
    let mut payload = json!({
        "report": report,
        "tenant": tenant,
        "deliverable": summary.deliverable,
        "reason": summary.reason.map(|r| r.as_str()),
        "removals": summary.removals,
        "original_len": summary.original_len,
        "sanitized_len": summary.sanitized_len,
        "rescan_verdict": summary.rescan_verdict,
    });

    if let Some(bytes) = outcome.bytes() {
        payload["sanitized_b64"] = json!(pipeline::decode::base64_encode(bytes));
    }

    // The verdict is always reported honestly; CDR changes what may be
    // delivered, never what was found.
    (StatusCode::OK, Json(payload)).into_response()
}

/// OpenAPI 3.0 description of the scan API.
async fn openapi() -> impl IntoResponse {
    (StatusCode::OK, Json(openapi_spec())).into_response()
}

/// The OpenAPI 3.0 specification document.
fn openapi_spec() -> serde_json::Value {
    json!({
        "openapi": "3.0.3",
        "info": {
            "title": "ZephyrScan Scan API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Content security scanning engine (HTTP + async tasks)."
        },
        "paths": {
            "/health": { "get": { "summary": "Liveness probe", "responses": { "200": { "description": "OK" } } } },
            "/ready": { "get": { "summary": "Readiness probe (draining / rules gate)", "responses": { "200": { "description": "Ready" }, "503": { "description": "Not ready" } } } },
            "/metrics": { "get": { "summary": "Prometheus metrics", "responses": { "200": { "description": "Text exposition" } } } },
            "/api/v1/status": { "get": { "summary": "Engine status", "responses": { "200": { "description": "OK" } } } },
            "/api/v1/scan": {
                "post": {
                    "summary": "Scan a raw payload (inline result)",
                    "requestBody": { "content": { "*/*": {} } },
                    "responses": {
                        "200": { "description": "Scan report", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ScanReport" } } } },
                        "400": { "description": "Body stream read error" },
                        "413": { "description": "Payload exceeds max_body_bytes" }
                    }
                }
            },
            "/api/v1/scan/async": {
                "post": {
                    "summary": "Submit a payload for asynchronous scanning",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/AsyncScanRequest" } } }
                    },
                    "responses": {
                        "202": { "description": "Task accepted", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/TaskAccepted" } } } },
                        "400": { "description": "Missing body_b64" }
                    }
                }
            },
            "/api/v1/scan/async/{id}": {
                "get": {
                    "summary": "Query async task status and result",
                    "parameters": [ { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } } ],
                    "responses": {
                        "200": { "description": "Task status", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Task" } } } },
                        "404": { "description": "Unknown task" }
                    }
                }
            },
            "/api/v1/scan/batch": {
                "post": {
                    "summary": "Scan a batch of payloads",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/BatchScanRequest" } } }
                    },
                    "responses": {
                        "200": { "description": "Per-item results" },
                        "400": { "description": "Empty batch" },
                        "413": { "description": "Batch too large" }
                    }
                }
            },
            "/api/v1/scan/cdr": {
                "post": {
                    "summary": "Scan a payload and return a disarmed, re-scanned copy (CDR)",
                    "requestBody": { "content": { "*/*": {} } },
                    "responses": {
                        "200": { "description": "Original report plus CDR outcome; deliverable only when the rebuilt payload re-scanned clean", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/CdrResponse" } } } },
                        "400": { "description": "Empty payload" },
                        "403": { "description": "CDR disabled by configuration" }
                    }
                }
            },
            "/api/v1/feedback": {
                "post": {
                    "summary": "Label a scan outcome as false positive or false negative",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/FeedbackRequest" } } }
                    },
                    "responses": {
                        "202": { "description": "Feedback recorded", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/FeedbackRecord" } } } },
                        "400": { "description": "Missing scan_id or invalid body" },
                        "403": { "description": "Feedback disabled by configuration" }
                    }
                },
                "get": {
                    "summary": "Feedback counters and recent records",
                    "parameters": [ { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 0, "maximum": 500, "default": 50 } } ],
                    "responses": {
                        "200": { "description": "Feedback summary", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/FeedbackSummary" } } } }
                    }
                }
            },
            "/api/v1/rules/reload": { "post": { "summary": "Hot-reload YARA rules", "responses": { "200": { "description": "OK" } } } },
            "/api/v1/rules/rollback": { "post": { "summary": "Roll back to the previous rule set", "responses": { "200": { "description": "OK" }, "409": { "description": "Nothing to roll back" } } } },
            "/api/v1/rules/redo": { "post": { "summary": "Re-apply a rolled-back rule set", "responses": { "200": { "description": "OK" }, "409": { "description": "Nothing to redo" } } } },
            "/api/v1/report/summary": { "get": { "summary": "Scan summary statistics (report.api_enabled)", "responses": { "200": { "description": "OK" }, "503": { "description": "No report store configured" } } } },
            "/api/v1/report/recent": { "get": { "summary": "Recent scan records (report.api_enabled)", "responses": { "200": { "description": "OK" }, "503": { "description": "No report store configured" } } } },
            "/api/v1/report/trend": { "get": { "summary": "Hourly trend data (report.api_enabled)", "responses": { "200": { "description": "OK" }, "503": { "description": "No report store configured" } } } },
            "/api/v1/openapi.json": { "get": { "summary": "This document", "responses": { "200": { "description": "OK" } } } }
        },
        "security": [ { "bearerAuth": [] } ],
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "API key from acl.toml (server.api_enabled); returned 401 otherwise"
                }
            },
            "schemas": {
                "AsyncScanRequest": {
                    "type": "object",
                    "required": ["body_b64"],
                    "properties": {
                        "body_b64": { "type": "string", "description": "Base64-encoded payload" },
                        "content_type": { "type": "string" },
                        "callback_url": { "type": "string", "description": "Optional result callback" }
                    }
                },
                "BatchScanRequest": {
                    "type": "object",
                    "required": ["items"],
                    "properties": {
                        "items": { "type": "array", "items": { "$ref": "#/components/schemas/BatchItem" } }
                    }
                },
                "BatchItem": {
                    "type": "object",
                    "properties": {
                        "body_b64": { "type": "string" },
                        "content_type": { "type": "string" }
                    }
                },
                "TaskAccepted": {
                    "type": "object",
                    "properties": { "task_id": { "type": "string" }, "status": { "type": "string" } }
                },
                "Task": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "status": { "type": "string", "enum": ["pending", "running", "completed", "failed"] },
                        "report": { "$ref": "#/components/schemas/ScanReport" },
                        "error": { "type": "string" }
                    }
                },
                "CdrResponse": {
                    "type": "object",
                    "properties": {
                        "report": { "$ref": "#/components/schemas/ScanReport" },
                        "deliverable": { "type": "boolean", "description": "True only when the rebuilt payload re-scanned clean" },
                        "reason": { "type": "string", "enum": ["disabled", "unsupported_type", "too_large", "malformed", "limit_exceeded", "rescan_not_clean", "output_too_large"] },
                        "removals": { "type": "array", "items": { "$ref": "#/components/schemas/Removal" } },
                        "original_len": { "type": "integer" },
                        "sanitized_len": { "type": "integer" },
                        "rescan_verdict": { "type": "string", "enum": ["clean", "suspicious", "malicious", "error"] },
                        "sanitized_b64": { "type": "string", "description": "Base64 of the rebuilt payload; present only when deliverable" }
                    }
                },
                "Removal": {
                    "type": "object",
                    "properties": {
                        "kind": { "type": "string", "enum": ["script", "event_handler", "external_entity", "stylesheet", "pdf_keyword", "archive_entry", "conditional_comment"] },
                        "location": { "type": "string", "description": "Construct name or archive entry path; never payload bytes" },
                        "offset": { "type": "integer" },
                        "count": { "type": "integer" }
                    }
                },
                "FeedbackRequest": {
                    "type": "object",
                    "required": ["scan_id", "label"],
                    "properties": {
                        "scan_id": { "type": "string", "description": "Scan report id being labeled" },
                        "label": { "type": "string", "enum": ["false_positive", "false_negative"] },
                        "note": { "type": "string", "description": "Optional operator note; must not contain payload data" },
                        "engine": { "type": "string", "description": "Engine that produced the disputed finding" }
                    }
                },
                "FeedbackRecord": {
                    "type": "object",
                    "properties": {
                        "scan_id": { "type": "string" },
                        "label": { "type": "string", "enum": ["false_positive", "false_negative"] },
                        "note": { "type": "string" },
                        "engine": { "type": "string" },
                        "created_at": { "type": "string", "format": "date-time" }
                    }
                },
                "FeedbackSummary": {
                    "type": "object",
                    "properties": {
                        "false_positives": { "type": "integer", "format": "int64" },
                        "false_negatives": { "type": "integer", "format": "int64" },
                        "recent": { "type": "array", "items": { "$ref": "#/components/schemas/FeedbackRecord" } }
                    }
                },
                "ScanReport": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "verdict": { "type": "string", "enum": ["clean", "suspicious", "malicious", "error"] },
                        "score": { "type": "number" },
                        "findings": { "type": "array", "items": { "type": "object" } },
                        "action": { "type": "string", "enum": ["allow", "monitor", "quarantine", "block"] },
                        "shadowed": { "type": "boolean" },
                        "cached": { "type": "boolean" }
                    }
                }
            }
        }
    })
}

/// Outcome of a streaming body read.
///
/// Truncated content is never scanned: a limit breach or stream error is an
/// explicit reject (fail-closed), not a silent scan of the received prefix.
#[derive(Debug)]
enum StreamOutcome {
    /// Full body received.
    Complete(Vec<u8>),
    /// Early verdict hit; the payload may be incomplete.
    EarlyVerdict(Vec<u8>, ScanReport),
    /// Body exceeded `max_body_bytes`.
    TooLarge,
    /// The stream itself failed.
    ReadError(String),
}

/// Read the request body in streaming fashion, supporting early verdicts.
///
/// Scans as data arrives: attempts an early verdict once `stream_window_kb`
/// of data has been received. On a hit, returns immediately (without
/// reading the rest); on a miss, continues receiving the full file.
async fn read_body_streaming(
    body: axum::body::Body,
    cfg: &crate::config::ScanConfig,
    content_type: Option<&str>,
) -> StreamOutcome {
    let window_size = cfg.stream_window_kb * 1024;
    let max_bytes = cfg.max_body_bytes;

    // Collector: scan as data arrives.
    let mut buf = Vec::new();
    let mut stream = body.into_data_stream();
    // Whether the early verdict has fired. "Early" means EARLY: one
    // attempt when the first window fills, catching malicious headers and
    // fast threats without waiting for the body. Re-attempting per window
    // re-scanned the growing buffer — O(n²/window): a 10 MiB upload cost
    // ~1.9 s instead of ~0.2 s (measured). Anything the one attempt misses
    // is caught by the authoritative final scan.
    let mut early_attempted = false;

    while let Some(chunk_result) = stream.next().await {
        let chunk = match chunk_result {
            Ok(c) => c,
            Err(err) => return StreamOutcome::ReadError(err.to_string()),
        };

        buf.extend_from_slice(&chunk);

        // Size limit — hard reject, never scan a truncated prefix.
        if buf.len() > max_bytes {
            return StreamOutcome::TooLarge;
        }

        // Early verdict: one attempt, when the first window fills. The
        // declared content type is threaded through so precheck's type-sniff
        // guard applies on this path too.
        if !early_attempted
            && cfg.stream_early_verdict
            && should_attempt_early(buf.len(), window_size)
        {
            early_attempted = true;
            // Scan the HEAD of the arrived buffer, not all of it: a body
            // that arrived in one piece would otherwise pay a second full
            // scan here. The cap keeps the attempt O(cap); the final scan
            // remains authoritative over every byte.
            let cap = cfg.stream_early_max_bytes.min(buf.len());
            let req = ScanRequest::new(
                Source::Http,
                content_type.map(str::to_owned),
                Bytes::copy_from_slice(&buf[..cap]),
            );
            // CPU-bound scan on the blocking pool (P1-2).
            let report = pipeline::run_blocking(req, cfg.clone()).await;
            if report.should_block() {
                return StreamOutcome::EarlyVerdict(buf, report);
            }
        }
    }

    StreamOutcome::Complete(buf)
}

/// Whether the (single) early-verdict attempt is due: the buffer has
/// reached the window size.
fn should_attempt_early(current_len: usize, window_size: usize) -> bool {
    current_len >= window_size
}

/// Convert a [`ScanReport`] to an HTTP status code, for callers that
/// prefer a status-code signal over inspecting the response body.
pub fn status_for(report: &ScanReport) -> StatusCode {
    if report.should_block() {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::OK
    }
}

/// Hot-reload YARA rules.
///
/// Recompiles rules from `scan.rules_dir`.
/// On compilation failure the old engine is preserved unchanged —
/// an update must never weaken existing protection.
async fn rules_reload(State(state): State<AppState>) -> impl IntoResponse {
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
                Json(json!({ "status": "error", "message": err.to_string() })),
            )
        }
    }
}

/// Roll back to the most recently replaced rule engine.
///
/// Restores the prior rule set atomically — a bad rule update can be reverted
/// without a restart. Returns the restored rule-set version.
async fn rules_rollback() -> impl IntoResponse {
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
                Json(json!({ "status": "error", "message": err.to_string() })),
            )
        }
    }
}

/// Re-apply the most recently rolled-back rule engine.
async fn rules_redo() -> impl IntoResponse {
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
                Json(json!({ "status": "error", "message": err.to_string() })),
            )
        }
    }
}

// ─── Report API ───────────────────────────────────────────────────────

/// Report query parameters.
#[derive(Deserialize)]
struct ReportQuery {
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
fn default_time_range(from: &Option<String>, to: &Option<String>) -> (String, String) {
    let now = chrono::Utc::now();
    let default_from = (now - chrono::Duration::hours(24)).to_rfc3339();
    let default_to = now.to_rfc3339();
    (
        from.clone().unwrap_or(default_from),
        to.clone().unwrap_or(default_to),
    )
}

/// Open the report database.
async fn open_report_store(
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

/// Scan summary statistics.
async fn report_summary(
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
                Json(json!({ "error": err.to_string() })),
            )
                .into_response()
        }
    }
}

/// Recent scan records.
async fn report_recent(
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
                Json(json!({ "error": err.to_string() })),
            )
                .into_response()
        }
    }
}

/// Trend data (hourly).
async fn report_trend(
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

    /// Build a router from modified settings, for switch-off tests.
    fn app_with(settings: Settings) -> Router {
        router(AppState::new(settings, CacheManager::disabled()))
    }

    /// Build a GET request whose socket peer address is `ip` — what
    /// `into_make_service_with_connect_info` stamps in production and what
    /// the ACL actually judges (P0-2).
    fn get_with_peer(uri: &str, ip: &str) -> Request<Body> {
        let mut req = Request::builder().uri(uri).body(Body::empty()).unwrap();
        let addr: std::net::SocketAddr = format!("{ip}:40000").parse().unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(addr));
        req
    }

    /// Positive (P0-2): a peer inside the denylist is rejected with NO
    /// X-Forwarded-For present — the old code skipped the whole check when
    /// the header was absent.
    #[tokio::test]
    async fn denied_peer_ip_is_rejected_without_xff() {
        let mut settings = Settings::default();
        settings.acl.enabled = true;
        settings.acl.deny_ips = vec!["203.0.113.0/24".to_string()];
        let res = app_with(settings)
            .oneshot(get_with_peer("/metrics", "203.0.113.9"))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    /// Negative (P0-2): a peer outside the denylist (and inside the
    /// allowlist when one is set) is allowed — the fix must not over-block.
    #[tokio::test]
    async fn allowed_peer_ip_passes() {
        let mut settings = Settings::default();
        settings.acl.enabled = true;
        settings.acl.deny_ips = vec!["203.0.113.0/24".to_string()];
        settings.acl.allow_ips = vec!["10.0.0.0/8".to_string()];
        let res = app_with(settings)
            .oneshot(get_with_peer("/metrics", "10.0.0.7"))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    /// Negative (P0-2): a spoofed X-Forwarded-For cannot satisfy an
    /// allowlist — with no trusted proxies configured the header is never
    /// consulted, so a peer outside the list stays outside.
    #[tokio::test]
    async fn spoofed_xff_cannot_satisfy_allowlist() {
        let mut settings = Settings::default();
        settings.acl.enabled = true;
        settings.acl.allow_ips = vec!["10.0.0.0/8".to_string()];
        let req = Request::builder()
            .uri("/metrics")
            .header("x-forwarded-for", "10.0.0.1")
            .body(Body::empty())
            .unwrap();
        // Peer 203.0.113.9 is outside the allowlist; the forged header used
        // to be enough to pass. It must not be now.
        let res = app_with(settings)
            .oneshot({
                let mut req = req;
                let addr: std::net::SocketAddr = "203.0.113.9:40000".parse().unwrap();
                req.extensions_mut()
                    .insert(axum::extract::ConnectInfo(addr));
                req
            })
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    /// Positive (P0-2): behind a configured trusted proxy the forwarded
    /// chain IS honoured — deployments behind a reverse proxy keep working.
    #[tokio::test]
    async fn trusted_proxy_xff_is_honored() {
        let mut settings = Settings::default();
        settings.acl.enabled = true;
        settings.acl.allow_ips = vec!["10.0.0.0/8".to_string()];
        settings.acl.trusted_proxies = vec!["127.0.0.1/32".to_string()];
        let req = Request::builder()
            .uri("/metrics")
            .header("x-forwarded-for", "10.0.0.7")
            .body(Body::empty())
            .unwrap();
        let res = app_with(settings)
            .oneshot({
                let mut req = req;
                let addr: std::net::SocketAddr = "127.0.0.1:40000".parse().unwrap();
                req.extensions_mut()
                    .insert(axum::extract::ConnectInfo(addr));
                req
            })
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    /// Boundary (P0-2): a request carrying no peer information while the ACL
    /// is on is refused — fail-closed, not "skip the check".
    #[tokio::test]
    async fn no_peer_fails_closed_when_acl_on() {
        let mut settings = Settings::default();
        settings.acl.enabled = true;
        settings.acl.deny_ips = vec!["203.0.113.0/24".to_string()];
        let res = app_with(settings)
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    /// Switch (P0-2): with the ACL off, a request without peer info passes
    /// (test harnesses and in-process callers).
    #[tokio::test]
    async fn no_peer_passes_when_acl_off() {
        let res = app()
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    /// Positive (P0-3): a settings swap (what a config reload does) changes
    /// the authentication decision on the very next request — the old
    /// middleware held a startup snapshot, so a revoked key kept working
    /// until restart.
    #[tokio::test]
    async fn revoked_key_fails_after_settings_swap() {
        let state = AppState::new(Settings::default(), CacheManager::disabled());
        let with_key = |key: &str| Settings {
            acl: crate::config::AclConfig {
                enabled: true,
                api_key: key.to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        state.replace_settings(std::sync::Arc::new(with_key("old-key")));
        let app = router(state.clone());

        let auth = |key: &str| {
            let mut req = Request::builder()
                .uri("/metrics")
                .header("authorization", format!("Bearer {key}"))
                .body(Body::empty())
                .unwrap();
            // The ACL is on, so the fail-closed peer rule applies — give
            // the in-process request a peer address like production has.
            let addr: std::net::SocketAddr = "127.0.0.1:40000".parse().unwrap();
            req.extensions_mut()
                .insert(axum::extract::ConnectInfo(addr));
            req
        };

        let res = app.clone().oneshot(auth("old-key")).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "old key works before swap");

        // The reload: swap in settings that no longer accept the old key.
        state.replace_settings(std::sync::Arc::new(with_key("new-key")));

        let res = app.oneshot(auth("old-key")).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::UNAUTHORIZED,
            "revoked key must fail on the NEXT request, not after a restart"
        );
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

    /// Positive: the /metrics endpoint serves Prometheus text format.
    #[tokio::test]
    async fn metrics_endpoint_serves_prometheus() {
        let res = app()
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(text.contains("zephyrscan_scans_total"), "got: {text}");
        assert!(
            text.contains("zephyrscan_verdict_total{verdict=\"clean\"}"),
            "got: {text}"
        );
        // SIEM export and SLO alert counters are appended to the same document.
        assert!(
            text.contains("zephyrscan_siem_events_total{outcome=\"dropped\"}"),
            "got: {text}"
        );
        assert!(
            text.contains("zephyrscan_slo_alerts_total{objective=\"latency\"}"),
            "got: {text}"
        );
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

    /// Positive: the status endpoint reports the AI model version and
    /// whether a model is loaded.
    #[tokio::test]
    async fn status_reports_ai_model_state() {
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

        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(
            json["ai_model_version"].is_string(),
            "expected ai_model_version, got: {json}"
        );
        // No model is loaded in unit tests.
        assert_eq!(json["ai_model_loaded"], json!(false));
        assert_eq!(json["ai_enabled"], json!(false));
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

    // ── Async task API & batch (P1-5) ───────────────────────────────────

    fn json_request(uri: &str, body: serde_json::Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    async fn json_body(res: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// Positive: submitting an async task returns 202 with a task id, and
    /// polling eventually yields a completed report.
    #[tokio::test]
    async fn async_scan_submit_then_poll_completes() {
        let app = app();
        let submit = app
            .clone()
            .oneshot(json_request(
                "/api/v1/scan/async",
                json!({ "body_b64": base64_of("<patient><name>ok</name></patient>") }),
            ))
            .await
            .unwrap();
        assert_eq!(submit.status(), StatusCode::ACCEPTED);
        let accepted = json_body(submit).await;
        let task_id = accepted["task_id"].as_str().unwrap().to_string();

        // Poll until the task completes (bounded).
        let mut done = false;
        for _ in 0..50 {
            let status = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/v1/scan/async/{task_id}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(status.status(), StatusCode::OK);
            let task = json_body(status).await;
            if task["status"] == "completed" {
                assert!(
                    task["report"].is_object(),
                    "completed task should carry a report"
                );
                done = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(done, "async task should complete");
    }

    /// Negative: polling an unknown task id yields 404.
    #[tokio::test]
    async fn async_scan_unknown_task_is_404() {
        let res = app()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/scan/async/does-not-exist")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    /// Negative (R2): a task belongs to its tenant. Polling another tenant's
    /// task id yields the same 404 as an unknown id — the endpoint cannot be
    /// used to probe which task ids exist across tenants.
    #[tokio::test]
    async fn async_task_is_invisible_to_other_tenants() {
        let app = app_with(tenancy_settings(true));
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/scan/async")
            .header("x-zephyr-tenant", "shadowed")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "body_b64": base64_of("<patient><name>ok</name></patient>") }).to_string(),
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        let task_id = json_body(res).await["task_id"]
            .as_str()
            .unwrap()
            .to_string();

        // Poll WITHOUT the tenant header (default tenant) → 404, not 200.
        let res = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/scan/async/{task_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::NOT_FOUND,
            "another tenant's task must be indistinguishable from unknown"
        );
    }

    /// Switch (R2): callbacks are off by default; a submission carrying a
    /// callback_url is refused with a clear error instead of accepted with a
    /// silently dropped callback.
    #[tokio::test]
    async fn callback_url_is_refused_when_channel_is_off() {
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/scan/async")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "body_b64": base64_of("<patient><name>ok</name></patient>"),
                    "callback_url": "https://collector.example.com/hook"
                })
                .to_string(),
            ))
            .unwrap();
        let res = app().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let body = json_body(res).await;
        assert!(body["error"].as_str().unwrap().contains("callback"));
    }

    /// Boundary: an async submit with an empty body is rejected with 400.
    #[tokio::test]
    async fn async_scan_empty_body_is_400() {
        let res = app()
            .oneshot(json_request(
                "/api/v1/scan/async",
                json!({ "body_b64": "" }),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    /// Positive: a batch returns one result per item, in order.
    #[tokio::test]
    async fn batch_scan_returns_per_item_results() {
        let res = app()
            .oneshot(json_request(
                "/api/v1/scan/batch",
                json!({
                    "items": [
                        { "body_b64": base64_of("<patient><name>ok</name></patient>") },
                        { "body_b64": base64_of("<doc><script>alert(1)</script></doc>") }
                    ]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = json_body(res).await;
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["index"], 0);
        assert_eq!(results[1]["index"], 1);
        // The clean item has a report; the script item is blocking.
        assert!(results[0]["result"]["report"].is_object());
        assert_eq!(results[1]["result"]["report"]["verdict"], "malicious");
    }

    /// Boundary: an empty batch is rejected with 400.
    #[tokio::test]
    async fn batch_scan_empty_is_400() {
        let res = app()
            .oneshot(json_request("/api/v1/scan/batch", json!({ "items": [] })))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    /// Positive: the OpenAPI spec endpoint returns a valid document.
    #[tokio::test]
    async fn openapi_spec_is_served() {
        let res = app()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/openapi.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let spec = json_body(res).await;
        assert_eq!(spec["openapi"], "3.0.3");
        assert!(spec["paths"]["/api/v1/scan/async"].is_object());
        assert!(spec["paths"]["/api/v1/feedback"]["post"].is_object());
        assert!(spec["paths"]["/api/v1/feedback"]["get"].is_object());
        assert!(spec["components"]["schemas"]["FeedbackSummary"].is_object());
    }

    // ── Feedback loop (P2-4) ────────────────────────────────────────────

    /// Positive: submitting feedback returns 202 with the stored record.
    #[tokio::test]
    async fn feedback_submit_returns_accepted() {
        let res = app()
            .oneshot(json_request(
                "/api/v1/feedback",
                json!({ "scan_id": "fb-1", "label": "false_positive", "note": "benign" }),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        let rec = json_body(res).await;
        assert_eq!(rec["scan_id"], "fb-1");
        assert_eq!(rec["label"], "false_positive");
    }

    /// Negative: feedback without a scan_id is rejected with 400.
    #[tokio::test]
    async fn feedback_missing_scan_id_is_400() {
        let res = app()
            .oneshot(json_request(
                "/api/v1/feedback",
                json!({ "scan_id": "", "label": "false_negative" }),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    /// Positive (bug hunt): the early verdict fires ONCE, when the window
    /// first fills. The old code re-ran the full pipeline on every chunk
    /// once the window filled — and an intermediate per-window variant
    /// still re-scanned the growing buffer per window (O(n²/window), a
    /// measured 1.9 s for a 10 MiB upload). One attempt is the documented
    /// semantics ("attempt once enough data has arrived"); the final scan
    /// stays authoritative.
    #[test]
    fn early_verdict_attempts_once() {
        let w = 64 * 1024;
        // Before the window: not due.
        assert!(!should_attempt_early(w - 1, w));
        // Window filled: due — and the caller marks it attempted, so this
        // is the only time.
        assert!(should_attempt_early(w, w));
        assert!(should_attempt_early(10 * w, w));
    }

    /// Positive (O6): the early-verdict path threads the DECLARED content
    /// type into its scan request — precheck's type consistency check
    /// applies on the streaming path exactly as on the buffered one. An
    /// application/xml declaration over a non-XML body that crosses the
    /// early window must not sail through untyped.
    #[tokio::test]
    async fn early_verdict_scan_carries_the_declared_content_type() {
        use axum::body::Body;

        let mut settings = Settings::default();
        settings.scan.stream_early_verdict = true;
        settings.scan.stream_window_kb = 0; // early attempt from the first chunk
                                            // Type-sniff ON (default): declared xml vs binary sniffed content
                                            // must be rejected by precheck on the early path.
        let app = app_with(settings);

        // A payload that sniffs as a binary (PNG magic) but is declared XML.
        let mut payload = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        payload.extend(std::iter::repeat(b'x').take(4096));

        let stream = futures::stream::iter(vec![Ok::<_, std::io::Error>(bytes::Bytes::from(
            payload.clone(),
        ))]);
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/scan")
            .header(header::CONTENT_TYPE, "application/xml")
            .body(Body::from_stream(stream))
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = json_body(res).await;
        // Whatever the verdict, the scan must have SEEN the declared type:
        // the type-mismatch rejection (precheck) surfaces as an error
        // verdict when it fires — not as an untyped clean pass.
        assert!(
            body["verdict"] != "clean" || !body["findings"].is_array(),
            "declared-type mismatch must not produce an untyped clean scan: {body}"
        );
    }

    /// Positive: the feedback summary endpoint returns counters and records.
    #[tokio::test]
    async fn feedback_summary_returns_counters() {
        let res = app()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/feedback?limit=5")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = json_body(res).await;
        assert!(body["false_positives"].is_u64());
        assert!(body["false_negatives"].is_u64());
        assert!(body["recent"].is_array());
    }

    /// Switch: with `feedback_enabled = false` the endpoint refuses
    /// submissions with 403 instead of recording them.
    #[tokio::test]
    async fn feedback_disabled_is_rejected_with_403() {
        let mut settings = Settings::default();
        settings.scan.feedback_enabled = false;
        let res = app_with(settings)
            .oneshot(json_request(
                "/api/v1/feedback",
                json!({ "scan_id": "fb-disabled", "label": "false_positive" }),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let body = json_body(res).await;
        assert!(body["error"].is_string());
    }

    /// Boundary: an out-of-range summary limit is clamped rather than
    /// rejected — the endpoint still answers 200.
    #[tokio::test]
    async fn feedback_summary_clamps_large_limit() {
        let res = app()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/feedback?limit=999999")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = json_body(res).await;
        assert!(body["recent"].as_array().unwrap().len() <= 500);
    }

    // ── Feedback persistence (P0-4) ────────────────────────────────────

    /// Switch: `feedback_persistence` without a configured report database
    /// is a visible 503, not a silent drop — the caller asked for durable
    /// storage and must not be told "accepted" when none is possible.
    #[tokio::test]
    async fn feedback_persistence_without_database_is_503() {
        let mut settings = Settings::default();
        settings.scan.feedback_persistence = true;
        let res = app_with(settings)
            .oneshot(json_request(
                "/api/v1/feedback",
                json!({ "scan_id": "fb-persist-nodb", "label": "false_positive" }),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = json_body(res).await;
        assert!(body["error"].is_string());
    }

    /// Switch: the summary endpoint also reports the missing database when
    /// persistence is enabled, rather than answering from the memory ring it
    /// is no longer authoritative.
    #[tokio::test]
    async fn feedback_persistence_summary_without_database_is_503() {
        let mut settings = Settings::default();
        settings.scan.feedback_persistence = true;
        let res = app_with(settings)
            .oneshot(
                Request::builder()
                    .uri("/api/v1/feedback")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// Switch precedence: `feedback_enabled = false` wins over persistence —
    /// a deployment that must retain nothing keeps retaining nothing.
    #[tokio::test]
    async fn feedback_disabled_wins_over_persistence() {
        let mut settings = Settings::default();
        settings.scan.feedback_enabled = false;
        settings.scan.feedback_persistence = true;
        let res = app_with(settings)
            .oneshot(json_request(
                "/api/v1/feedback",
                json!({ "scan_id": "fb-off", "label": "false_positive" }),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    /// Switch: persistence off (the default) keeps the memory-ring behaviour —
    /// submissions are accepted without any database.
    #[tokio::test]
    async fn feedback_memory_mode_needs_no_database() {
        let settings = Settings::default();
        assert!(!settings.scan.feedback_persistence);
        let res = app_with(settings)
            .oneshot(json_request(
                "/api/v1/feedback",
                json!({ "scan_id": "fb-memory", "label": "false_negative" }),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
    }

    // ── CDR (P2-1) ───────────────────────────────────────────────────────

    /// Settings with CDR switched on, for the deliverable-path tests.
    fn cdr_settings() -> Settings {
        let mut settings = Settings::default();
        settings.cdr.enabled = true;
        settings
    }

    /// POST a raw body to a path with the given content type.
    fn raw_request(uri: &str, content_type: &str, body: &[u8]) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body.to_vec()))
            .unwrap()
    }

    /// Request carrying a bearer API key and an optional tenant header.
    fn authed_request(
        method: &str,
        uri: &str,
        api_key: Option<&str>,
        tenant: Option<&str>,
        body: &[u8],
    ) -> Request<Body> {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/xml");
        if let Some(k) = api_key {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {k}"));
        }
        if let Some(t) = tenant {
            builder = builder.header("x-zephyr-tenant", t);
        }
        builder.body(Body::from(body.to_vec())).unwrap()
    }

    /// Positive: a payload with an embedded script is disarmed and the
    /// reconstructed copy is returned, verified by a clean re-scan.
    #[tokio::test]
    async fn cdr_disarms_markup_and_returns_rebuilt_payload() {
        let res = app_with(cdr_settings())
            .oneshot(raw_request(
                "/api/v1/scan/cdr",
                "application/xml",
                b"<patient><name>x</name><script>alert(1)</script></patient>",
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = json_body(res).await;
        assert_eq!(body["deliverable"], true, "body: {body}");
        let b64 = body["sanitized_b64"].as_str().expect("sanitized_b64");
        let rebuilt = pipeline::decode::base64_decode(b64.as_bytes()).unwrap();
        let text = String::from_utf8_lossy(&rebuilt);
        assert!(!text.contains("<script"), "script survived: {text}");
        assert!(text.contains("<name>x</name>"), "benign content lost");
        assert_eq!(body["rescan_verdict"], "clean");
        assert!(!body["removals"].as_array().unwrap().is_empty());
    }

    /// Negative: a payload whose threat survives reconstruction is not
    /// delivered, and the original blocking verdict is still reported.
    #[tokio::test]
    async fn cdr_does_not_deliver_when_threat_survives() {
        let res = app_with(cdr_settings())
            .oneshot(raw_request(
                "/api/v1/scan/cdr",
                "application/xml",
                b"<root>X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*</root>",
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = json_body(res).await;
        assert_eq!(body["deliverable"], false, "body: {body}");
        assert_eq!(body["reason"], "rescan_not_clean");
        assert!(body["sanitized_b64"].is_null(), "must not hand back bytes");
        // The original verdict is reported honestly, not laundered by CDR.
        assert_eq!(body["report"]["verdict"], "malicious");
    }

    /// Switch: with CDR disabled the endpoint refuses with 403 and never
    /// produces bytes.
    #[tokio::test]
    async fn cdr_disabled_is_rejected_with_403() {
        let res = app()
            .oneshot(raw_request(
                "/api/v1/scan/cdr",
                "application/xml",
                b"<root>ok</root>",
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let body = json_body(res).await;
        assert_eq!(body["deliverable"], false);
        assert_eq!(body["reason"], "disabled");
    }

    /// Boundary: an empty payload is rejected with 400.
    #[tokio::test]
    async fn cdr_empty_payload_is_400() {
        let res = app_with(cdr_settings())
            .oneshot(raw_request("/api/v1/scan/cdr", "application/xml", b""))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    /// Negative: a format with no safe reconstruction is declined, not
    /// returned corrupted.
    #[tokio::test]
    async fn cdr_unsupported_type_is_declined() {
        // HL7 carries no active content and has no CDR strategy.
        let res = app_with(cdr_settings())
            .oneshot(raw_request(
                "/api/v1/scan/cdr",
                "x-application/hl7-v2+er7",
                b"MSH|^~\\&|A|B|C|D|20240101||ADT^A01|1|P|2.3",
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = json_body(res).await;
        assert_eq!(body["deliverable"], false, "body: {body}");
        assert!(body["sanitized_b64"].is_null());
    }

    /// Base64-encode a string (test helper, delegates to the pipeline encoder).
    fn base64_of(s: &str) -> String {
        pipeline::decode::base64_encode(s.as_bytes())
    }

    // ── Readiness and rolling upgrade (P2-5) ─────────────────────────────

    use crate::util::lifecycle::LifecycleState;

    /// Positive: a ready instance is ready, whatever the rule corpus says when
    /// the corpus requirement is off (the default).
    #[test]
    fn ready_state_is_ready() {
        assert_eq!(
            readiness_decision(LifecycleState::Ready, true, false),
            (true, "ready")
        );
        assert_eq!(
            readiness_decision(LifecycleState::Ready, false, false),
            (true, "ready"),
            "the built-in rule set is a legitimate configuration"
        );
    }

    /// Positive: every non-ready state reports not ready, with a reason an
    /// operator can act on.
    #[test]
    fn non_ready_states_are_not_ready() {
        assert_eq!(
            readiness_decision(LifecycleState::Starting, true, false),
            (false, "still starting")
        );
        assert_eq!(
            readiness_decision(LifecycleState::Draining, true, false),
            (false, "draining for shutdown")
        );
        assert_eq!(
            readiness_decision(LifecycleState::Stopped, true, false),
            (false, "stopped")
        );
    }

    /// Switch: with readiness_require_rules on, a ready instance without a
    /// loaded corpus reports not ready.
    #[test]
    fn require_rules_gates_readiness() {
        assert_eq!(
            readiness_decision(LifecycleState::Ready, false, true),
            (false, "rule corpus not loaded")
        );
        assert_eq!(
            readiness_decision(LifecycleState::Ready, true, true),
            (true, "ready"),
            "a loaded corpus satisfies the requirement"
        );
    }

    /// Boundary: the corpus reason takes precedence over the lifecycle reason
    /// when the requirement is set, so the most actionable cause is reported.
    #[test]
    fn corpus_reason_takes_precedence() {
        let (ready, reason) = readiness_decision(LifecycleState::Draining, false, true);
        assert!(!ready);
        assert_eq!(reason, "rule corpus not loaded");
    }

    /// Positive: /ready answers with a well-formed body and a status that
    /// agrees with it. The global lifecycle is shared with other tests, so
    /// this asserts shape and internal consistency rather than a fixed state.
    #[tokio::test]
    async fn ready_endpoint_is_well_formed_and_consistent() {
        let res = app()
            .oneshot(
                Request::builder()
                    .uri("/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let body = json_body(res).await;

        let ready = body["ready"].as_bool().expect("ready must be a boolean");
        assert!(body["lifecycle"].is_string());
        assert!(body["reason"].is_string());
        assert!(body["in_flight"].is_u64());
        assert!(body["rules_loaded"].is_boolean());

        // The status code and the body must never disagree — a load balancer
        // reads the code, an operator reads the body.
        if ready {
            assert_eq!(status, StatusCode::OK);
        } else {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        }
    }

    /// Boundary: /health keeps answering 200 regardless of lifecycle, because
    /// restarting a draining instance would make a rolling upgrade worse.
    #[tokio::test]
    async fn health_is_always_ok_even_when_not_ready() {
        let ready_res = app()
            .oneshot(
                Request::builder()
                    .uri("/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let ready_status = ready_res.status();

        let health_res = app()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            health_res.status(),
            StatusCode::OK,
            "liveness must not follow readiness"
        );
        let body = json_body(health_res).await;
        assert!(body["lifecycle"].is_string());
        // Only meaningful when the two actually differ, which is the point.
        let _ = ready_status;
    }

    /// Boundary: /ready is reachable without an API key even with RBAC on —
    /// a load balancer holds no key, so a protected readiness probe would be
    /// useless.
    #[tokio::test]
    async fn ready_probe_is_exempt_from_rbac() {
        let res = app_with(rbac_settings())
            .oneshot(
                Request::builder()
                    .uri("/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(
            res.status(),
            StatusCode::UNAUTHORIZED,
            "the readiness probe must not require an API key"
        );
    }

    /// Boundary: /ready also survives require_tenant, for the same reason.
    #[tokio::test]
    async fn ready_probe_is_exempt_from_require_tenant() {
        let mut settings = tenancy_settings(false);
        settings.tenancy.require_tenant = true;
        settings.rbac.enabled = true;
        let res = app_with(settings)
            .oneshot(
                Request::builder()
                    .uri("/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(res.status(), StatusCode::FORBIDDEN);
    }

    // ── RBAC (P2-5) ──────────────────────────────────────────────────────

    /// Settings with RBAC on and one key per role.
    fn rbac_settings() -> Settings {
        use crate::rbac::{ApiKeyEntry, Role};
        let mut settings = Settings::default();
        settings.rbac.enabled = true;
        settings.rbac.keys = vec![
            ApiKeyEntry {
                key: "k-admin".into(),
                role: Role::Admin,
                tenant: None,
                note: String::new(),
            },
            ApiKeyEntry {
                key: "k-scanner".into(),
                role: Role::Scanner,
                tenant: Some("acme".into()),
                note: String::new(),
            },
            ApiKeyEntry {
                key: "k-readonly".into(),
                role: Role::ReadOnly,
                tenant: None,
                note: String::new(),
            },
        ];
        settings
    }

    /// Positive: a scanner key may submit a scan.
    #[tokio::test]
    async fn rbac_scanner_key_can_scan() {
        let res = app_with(rbac_settings())
            .oneshot(authed_request(
                "POST",
                "/api/v1/scan",
                Some("k-scanner"),
                None,
                b"<patient><name>ok</name></patient>",
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    /// Negative: a scanner key may not mutate the rule set — 403, not a
    /// silent success. This is the escalation the role split exists to stop.
    #[tokio::test]
    async fn rbac_scanner_key_cannot_reload_rules() {
        let res = app_with(rbac_settings())
            .oneshot(authed_request(
                "POST",
                "/api/v1/rules/reload",
                Some("k-scanner"),
                None,
                b"",
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let body = json_body(res).await;
        assert_eq!(body["role"], "scanner");
        assert_eq!(body["required_permission"], "manage_rules");
    }

    /// Positive: an admin key may reload rules.
    #[tokio::test]
    async fn rbac_admin_key_can_reload_rules() {
        let res = app_with(rbac_settings())
            .oneshot(authed_request(
                "POST",
                "/api/v1/rules/reload",
                Some("k-admin"),
                None,
                b"",
            ))
            .await
            .unwrap();
        assert_ne!(
            res.status(),
            StatusCode::FORBIDDEN,
            "admin must not be blocked by RBAC"
        );
    }

    /// Negative: a read-only key cannot submit a scan.
    #[tokio::test]
    async fn rbac_readonly_key_cannot_scan() {
        let res = app_with(rbac_settings())
            .oneshot(authed_request(
                "POST",
                "/api/v1/scan",
                Some("k-readonly"),
                None,
                b"<root>ok</root>",
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    /// Negative: an unknown key is rejected as unauthenticated (401), not
    /// merely forbidden.
    #[tokio::test]
    async fn rbac_unknown_key_is_unauthorized() {
        let res = app_with(rbac_settings())
            .oneshot(authed_request(
                "POST",
                "/api/v1/scan",
                Some("not-a-real-key"),
                None,
                b"<root>ok</root>",
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    /// Negative: a missing key is rejected when RBAC is on.
    #[tokio::test]
    async fn rbac_missing_key_is_unauthorized() {
        let res = app_with(rbac_settings())
            .oneshot(authed_request(
                "POST",
                "/api/v1/scan",
                None,
                None,
                b"<root>ok</root>",
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    /// Switch: with RBAC disabled (the default), behaviour is unchanged and
    /// an unauthenticated scan succeeds.
    #[tokio::test]
    async fn rbac_disabled_allows_everything() {
        let res = app()
            .oneshot(authed_request(
                "POST",
                "/api/v1/scan",
                None,
                None,
                b"<patient><name>ok</name></patient>",
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    /// Boundary: the liveness probe stays reachable without a key even when
    /// RBAC is on, so orchestrators can health-check.
    #[tokio::test]
    async fn rbac_health_stays_open() {
        let res = app_with(rbac_settings())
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

    /// Boundary: the liveness probe also survives `require_tenant`, since an
    /// orchestrator health check carries neither a key nor a tenant.
    #[tokio::test]
    async fn health_stays_open_when_tenant_is_required() {
        let mut settings = tenancy_settings(false);
        settings.tenancy.require_tenant = true;
        settings.rbac.enabled = true;
        let res = app_with(settings)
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

    // ── Tenant isolation (P2-5) ─────────────────────────────────────────

    /// Settings with tenancy on: tenant `shadowed` runs in shadow mode,
    /// everyone else uses the global policy.
    fn tenancy_settings(trust_header: bool) -> Settings {
        use crate::tenant::{TenantConfig, TenantPolicy};
        let mut settings = Settings::default();
        let mut tenants = std::collections::HashMap::new();
        tenants.insert(
            "shadowed".to_string(),
            TenantPolicy {
                shadow_mode: Some(true),
                ..Default::default()
            },
        );
        tenants.insert(
            "off".to_string(),
            TenantPolicy {
                enabled: Some(false),
                ..Default::default()
            },
        );
        settings.tenancy = TenantConfig {
            enabled: true,
            trust_tenant_header: trust_header,
            tenants,
            ..Default::default()
        };
        settings
    }

    /// The EICAR string, used as a reliably-malicious payload.
    fn eicar_body() -> &'static [u8] {
        b"<root>X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*</root>"
    }

    /// Tenancy settings with L3 enabled, so scans take the deep path
    /// (`run_deep`). The LLM endpoint points at the discard port: connection
    /// refused, immediately — the LLM layer degrades to a warn finding
    /// without hanging the test.
    fn tenancy_settings_with_deep_path() -> Settings {
        let mut settings = tenancy_settings(true);
        settings.llm.enabled = true;
        settings.llm.endpoint = "http://127.0.0.1:9/v1/chat/completions".to_string();
        settings.llm.timeout_secs = 2;
        // Isolate TENANT semantics from fail-closed: the dead LLM endpoint is
        // a stage error, and the (default-on) escalation would block every
        // scan regardless of tenant — a different contract, pinned by its
        // own test below.
        settings.scan.fail_closed_on_stage_error = false;
        settings
    }

    /// Positive (R1): the tenant's shadow-mode override applies on the DEEP
    /// path too. This is the exact bypass the fix closes: run_deep used to
    /// receive the global scan config, so enabling L3 silently dropped every
    /// tenant override (block_threshold, shadow_mode, exceptions, limits).
    #[tokio::test]
    async fn tenant_override_survives_the_deep_path() {
        let res = app_with(tenancy_settings_with_deep_path())
            .oneshot(authed_request(
                "POST",
                "/api/v1/scan",
                None,
                Some("shadowed"),
                eicar_body(),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = json_body(res).await;
        assert_eq!(body["verdict"], "malicious");
        assert_eq!(
            body["action"], "monitor",
            "tenant shadow mode must apply on the L3 path"
        );
        assert_eq!(body["shadowed"], true);
    }

    /// Positive (S0): stage-error escalation is an ENGINE FACT, not a policy
    /// rehearsal — with L3 enabled but unreachable and the escalation on
    /// (the default), even a shadow-mode tenant gets Error/Block. The
    /// payload was not fully judged; shadow mode rehearses policy outcomes,
    /// not engine outages.
    #[tokio::test]
    async fn stage_error_escalates_even_for_shadowed_tenant() {
        let mut settings = tenancy_settings(true);
        settings.llm.enabled = true;
        settings.llm.endpoint = "http://127.0.0.1:9/v1/chat/completions".to_string();
        settings.llm.timeout_secs = 2;
        // fail_closed_on_stage_error stays at its default: true.
        let res = app_with(settings)
            .oneshot(authed_request(
                "POST",
                "/api/v1/scan",
                None,
                Some("shadowed"),
                eicar_body(),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = json_body(res).await;
        assert_eq!(body["verdict"], "error", "body: {body}");
        assert_eq!(body["action"], "block");
        assert_eq!(body["shadowed"], false);
    }

    /// Negative (R1): with the deep path active, a tenant WITHOUT overrides
    /// still gets the global block — the fix must not invert into "deep path
    /// always shadows".
    #[tokio::test]
    async fn other_tenant_blocks_on_the_deep_path() {
        let res = app_with(tenancy_settings_with_deep_path())
            .oneshot(authed_request(
                "POST",
                "/api/v1/scan",
                None,
                Some("someone-else"),
                eicar_body(),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = json_body(res).await;
        assert_eq!(body["action"], "block");
        assert_eq!(body["shadowed"], false);
    }

    /// Switch (R1): with L3 off (the default), the fast path keeps its
    /// existing tenant behaviour — the fix only changes which config the
    /// deep path receives.
    #[tokio::test]
    async fn fast_path_tenant_behaviour_is_unchanged() {
        let res = app_with(tenancy_settings(true))
            .oneshot(authed_request(
                "POST",
                "/api/v1/scan",
                None,
                Some("shadowed"),
                eicar_body(),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = json_body(res).await;
        assert_eq!(body["action"], "monitor");
        assert_eq!(body["shadowed"], true);
    }

    /// Positive: a tenant's shadow_mode override changes the action for that
    /// tenant only — the threat is recorded but not enforced.
    #[tokio::test]
    async fn tenant_policy_override_changes_action() {
        let res = app_with(tenancy_settings(true))
            .oneshot(authed_request(
                "POST",
                "/api/v1/scan",
                None,
                Some("shadowed"),
                eicar_body(),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = json_body(res).await;
        assert_eq!(body["verdict"], "malicious");
        assert_eq!(body["action"], "monitor", "tenant shadow mode must apply");
        assert_eq!(body["shadowed"], true);
    }

    /// Positive: the same payload for a tenant without the override blocks
    /// normally — one tenant's policy does not leak into another's.
    #[tokio::test]
    async fn other_tenant_keeps_global_policy() {
        let res = app_with(tenancy_settings(true))
            .oneshot(authed_request(
                "POST",
                "/api/v1/scan",
                None,
                Some("someone-else"),
                eicar_body(),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = json_body(res).await;
        assert_eq!(body["action"], "block", "default policy must still block");
        assert_eq!(body["shadowed"], false);
    }

    /// Negative: with trust_tenant_header off (the default), a caller cannot
    /// select a tenant — and therefore cannot pick the most permissive policy.
    #[tokio::test]
    async fn untrusted_tenant_header_is_ignored() {
        let res = app_with(tenancy_settings(false))
            .oneshot(authed_request(
                "POST",
                "/api/v1/scan",
                None,
                Some("shadowed"),
                eicar_body(),
            ))
            .await
            .unwrap();
        let body = json_body(res).await;
        assert_eq!(
            body["action"], "block",
            "an untrusted header must not grant the shadowed tenant's policy"
        );
    }

    /// Boundary: a tenant switched off is refused outright with 403.
    #[tokio::test]
    async fn disabled_tenant_is_refused() {
        let res = app_with(tenancy_settings(true))
            .oneshot(authed_request(
                "POST",
                "/api/v1/scan",
                None,
                Some("off"),
                b"<root>ok</root>",
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    /// Boundary: with require_tenant set, a request that resolves to no
    /// tenant is refused rather than silently served under the default.
    #[tokio::test]
    async fn require_tenant_rejects_unresolved_requests() {
        let mut settings = tenancy_settings(false);
        settings.tenancy.require_tenant = true;
        let res = app_with(settings)
            .oneshot(authed_request(
                "POST",
                "/api/v1/scan",
                None,
                None,
                b"<root>ok</root>",
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    /// Switch: with tenancy disabled (the default), the tenant header has no
    /// effect and the global policy applies.
    #[tokio::test]
    async fn tenancy_disabled_ignores_header() {
        let res = app()
            .oneshot(authed_request(
                "POST",
                "/api/v1/scan",
                None,
                Some("shadowed"),
                eicar_body(),
            ))
            .await
            .unwrap();
        let body = json_body(res).await;
        assert_eq!(body["action"], "block");
        assert_eq!(body["shadowed"], false);
    }

    /// Positive: a key's tenant binding wins over a spoofed header, so a
    /// caller cannot escalate to another tenant's policy.
    #[tokio::test]
    async fn key_tenant_binding_overrides_header() {
        use crate::rbac::{ApiKeyEntry, Role};
        let mut settings = tenancy_settings(true);
        settings.rbac.enabled = true;
        settings.rbac.keys = vec![ApiKeyEntry {
            key: "k-acme".into(),
            role: Role::Scanner,
            // Bound to a tenant that is NOT the shadowed one.
            tenant: Some("acme".into()),
            note: String::new(),
        }];
        let res = app_with(settings)
            .oneshot(authed_request(
                "POST",
                "/api/v1/scan",
                Some("k-acme"),
                // Attempts to select the permissive tenant via the header.
                Some("shadowed"),
                eicar_body(),
            ))
            .await
            .unwrap();
        let body = json_body(res).await;
        assert_eq!(
            body["action"], "block",
            "the key binding must win over the header"
        );
    }

    /// Build a scan request for the concurrency tests.
    fn scan_request(body: Body) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/api/v1/scan")
            .header(header::CONTENT_TYPE, "application/xml")
            .body(body)
            .unwrap()
    }

    /// A body that emits `chunks` empty frames slowly before completing.
    /// Used to hold a concurrency permit deterministically.
    struct SlowBody {
        remaining: usize,
        interval: std::time::Duration,
    }

    impl SlowBody {
        fn new(chunks: usize) -> Self {
            Self {
                remaining: chunks,
                interval: std::time::Duration::from_millis(40),
            }
        }
    }

    impl hyper::body::Body for SlowBody {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            if self.remaining == 0 {
                return std::task::Poll::Ready(None);
            }
            self.remaining -= 1;
            let waker = cx.waker().clone();
            let interval = self.interval;
            tokio::spawn(async move {
                tokio::time::sleep(interval).await;
                waker.wake();
            });
            std::task::Poll::Pending
        }
    }

    /// Positive: `max_concurrency` is applied. With a cap of 1, a second
    /// concurrent request cannot start scanning until the first releases the
    /// permit — observable as the second request being delayed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrency_limit_is_applied() {
        let settings = Settings {
            server: crate::config::ServerConfig {
                max_concurrency: 1,
                ..Default::default()
            },
            scan: crate::config::ScanConfig {
                // Long deadline so the permit holder is not aborted early.
                request_deadline_ms: 60_000,
                stream_early_verdict: false,
                ..Default::default()
            },
            ..Settings::default()
        };
        let app = router(AppState::new(settings, CacheManager::disabled()));

        // First request holds the only permit: its body read never completes.
        let first = tokio::spawn({
            let app = app.clone();
            async move {
                let res = app
                    .oneshot(scan_request(Body::new(SlowBody::new(200))))
                    .await
                    .unwrap();
                res.status()
            }
        });

        // Let the first request acquire the permit.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            !first.is_finished(),
            "first request should still be in flight"
        );

        // The second request must not complete while the first holds the
        // permit. It waits for a permit (bounded limit), so bound the wait.
        let started = std::time::Instant::now();
        let second = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            app.oneshot(scan_request(Body::from("<a/>"))),
        )
        .await;
        let waited = started.elapsed();

        // It either timed out (still waiting) or completed after a delay.
        match second {
            Err(_) => assert!(
                waited >= std::time::Duration::from_millis(250),
                "request should have been held by the concurrency limit"
            ),
            Ok(res) => {
                let res = res.unwrap();
                assert_eq!(res.status(), StatusCode::OK);
                assert!(
                    waited >= std::time::Duration::from_millis(50),
                    "second request completed without waiting for a permit: {waited:?}"
                );
            }
        }

        first.abort();
    }
    /// Switch: with the deadline disabled (0), requests are never aborted.
    #[tokio::test]
    async fn deadline_disabled_never_aborts() {
        let settings = Settings {
            scan: crate::config::ScanConfig {
                request_deadline_ms: 0,
                ..Default::default()
            },
            ..Settings::default()
        };
        let app = router(AppState::new(settings, CacheManager::disabled()));
        let res = app.oneshot(scan_request(Body::from("<a/>"))).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    /// Boundary: a normal request under the default deadline succeeds.
    #[tokio::test]
    async fn request_within_deadline_succeeds() {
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

    /// Regression (P0-1, truncated stream): a body larger than `max_body_bytes`
    /// is rejected with 413 — the truncated prefix is never scanned, so an
    /// attacker cannot smuggle a payload past the size limit by relying on
    /// partial scanning.
    #[tokio::test]
    async fn oversized_body_is_rejected_not_truncated() {
        let settings = Settings {
            scan: crate::config::ScanConfig {
                max_body_bytes: 16,
                ..Default::default()
            },
            ..Settings::default()
        };
        let app = router(AppState::new(settings, CacheManager::disabled()));
        let big = "A".repeat(1024);
        let res = app.oneshot(scan_request(Body::from(big))).await.unwrap();
        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    /// Regression (P0-1): a body stream that fails mid-read is rejected with
    /// 400 — again, never scanned as a truncated prefix.
    #[tokio::test]
    async fn stream_read_error_is_rejected() {
        // A stream that yields one good frame then an I/O error.
        let body = Body::from_stream(futures::stream::iter(vec![
            Ok::<_, std::io::Error>(Bytes::from_static(b"partial-data")),
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "connection reset by peer",
            )),
        ]));

        let settings = Settings {
            scan: crate::config::ScanConfig {
                max_body_bytes: 1024 * 1024,
                ..Default::default()
            },
            ..Settings::default()
        };
        let app = router(AppState::new(settings, CacheManager::disabled()));
        let res = app.oneshot(scan_request(body)).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    /// Unit-level regression on the streaming reader itself: an oversize body
    /// yields `TooLarge` (not a truncated `Complete`).
    #[tokio::test]
    async fn read_body_streaming_returns_too_large() {
        let cfg = crate::config::ScanConfig {
            max_body_bytes: 8,
            ..Default::default()
        };
        let outcome = read_body_streaming(Body::from("0123456789"), &cfg, None).await;
        assert!(matches!(outcome, StreamOutcome::TooLarge));
    }

    /// Unit-level regression: a failing stream yields `ReadError`.
    #[tokio::test]
    async fn read_body_streaming_returns_read_error() {
        let cfg = crate::config::ScanConfig::default();
        let body = Body::from_stream(futures::stream::iter(vec![Err::<Bytes, _>(
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe"),
        )]));
        let outcome = read_body_streaming(body, &cfg, None).await;
        assert!(matches!(outcome, StreamOutcome::ReadError(_)));
    }
}
