//! HTTP API tests (moved verbatim from the old monolithic http.rs).

#![allow(unused_imports)]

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
async fn capabilities_endpoint_declares_engine_shape() {
    let res = app()
        .oneshot(
            Request::builder()
                .uri("/api/v1/capabilities")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), u32::MAX as usize)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["formats"]["rar"], "reject");
    assert_eq!(v["formats"]["cab"], "reject");
    assert_eq!(v["formats"]["lnk"], "reject");
    assert_eq!(v["formats"]["zip"], "unpack");
    assert_eq!(v["formats"]["xml"], "structured");
    assert_eq!(v["stages"]["llm"], "off");
    assert_eq!(v["stages"]["sandbox"], "off");
    assert_eq!(v["limits"]["max_nodes"], 200_000);
    assert_eq!(v["limits"]["max_depth"], 128);
    assert_eq!(v["egress"]["llm"], "opt_in");
}

/// C1 switch: enabling the LLM stage flips the declared stage and egress
/// posture — the declaration is live, not baked.
#[tokio::test]
async fn capabilities_reflect_live_settings() {
    let mut settings = Settings::default();
    settings.llm.enabled = true;
    let res = app_with(settings)
        .oneshot(
            Request::builder()
                .uri("/api/v1/capabilities")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(res.into_body(), u32::MAX as usize)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["stages"]["llm"], "on");
    assert_eq!(v["egress"]["llm"], "enabled");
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
    payload.extend(std::iter::repeat_n(b'x', 4096));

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

// ── Ops endpoints contract tests (P2, remediation-tracking-2026-12-28) ────
//
// The audit_verify endpoint got its own shape tests in ops.rs (shared
// renderer); these pin the remaining operator-facing endpoints. The
// contract pinned is what an operator sees: status code + response
// shape, including the boundary and switch-off branches.

/// Positive: a valid single rule compiles, fires on the matching sample,
/// stays silent on the non-matching one, and the severity meta is
/// surfaced per finding.
#[tokio::test]
async fn rules_test_fires_on_matching_sample_only() {
    let res = app()
        .oneshot(json_request(
            "/api/v1/rules/test",
            json!({
                "rule_source": "rule ops_contract_test { strings: $a = \"ZEPHYR-OPS-TEST-MARKER\" condition: $a }",
                "samples": [
                    "clean document, no marker here",
                    "prefix ZEPHYR-OPS-TEST-MARKER suffix"
                ]
            }),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    assert_eq!(body["rules_compiled"], 1);
    assert_eq!(body["samples_tested"], 2);
    assert_eq!(body["samples_matched"], 1);
    assert_eq!(body["results"][0]["matched"], false);
    assert_eq!(body["results"][1]["matched"], true);
    assert_eq!(
        body["results"][1]["findings"][0]["rule_id"],
        "ops_contract_test"
    );
    // No severity meta declared -> the documented "warn" default.
    assert_eq!(body["results"][1]["findings"][0]["meta_severity"], "warn");
}

/// Boundary: the sample list is bounded on both sides — zero samples and
/// eleven samples are both a 400, not an empty or unbounded run.
#[tokio::test]
async fn rules_test_rejects_empty_and_oversized_sample_lists() {
    for samples in [
        serde_json::json!([]),
        serde_json::json!((0..11).map(|i| i.to_string()).collect::<Vec<_>>()),
    ] {
        let res = app()
            .oneshot(json_request(
                "/api/v1/rules/test",
                json!({ "rule_source": "rule r { condition: false }", "samples": samples }),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "samples {samples}");
    }
}

/// Negative: a rule that does not compile is a 422 with the compiler
/// detail — the operator's sandbox must explain itself, not 500.
#[tokio::test]
async fn rules_test_reports_invalid_rule_as_422() {
    let res = app()
        .oneshot(json_request(
            "/api/v1/rules/test",
            json!({
                "rule_source": "this is not yara",
                "samples": ["anything"]
            }),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = json_body(res).await;
    assert_eq!(body["error"], "rule compilation failed");
    assert!(body["detail"].is_string());
}

/// Switch: quarantine disabled by default — the list endpoint still
/// answers with its full shape rather than erroring, so a monitoring
/// probe can rely on it in every deployment mode.
#[tokio::test]
async fn quarantine_list_answers_with_empty_shape_when_disabled() {
    let res = app()
        .oneshot(
            Request::builder()
                .uri("/api/v1/quarantine/list")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    assert_eq!(body["entries"], 0);
    assert!(body["list"].as_array().is_some_and(Vec::is_empty));
    // The store-wide counters are process-global; assert their presence
    // and type, not an exact value that other tests could shift.
    assert!(body["total_stored"].is_u64());
    assert!(body["total_bytes"].is_u64());
}

/// Positive: key generation returns a zeph_-prefixed CSPRNG key exactly
/// once, with the documented default role and no tenant binding.
#[tokio::test]
async fn key_generate_returns_unique_prefixed_key() {
    let res = app()
        .oneshot(json_request("/api/v1/keys/generate", json!({})))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let body = json_body(res).await;
    let key = body["key"].as_str().expect("key present").to_string();
    assert!(key.starts_with("zeph_"), "key {key}");
    // 32 CSPRNG bytes as hex behind the prefix.
    assert_eq!(key.len(), "zeph_".len() + 64);
    assert!(key["zeph_".len()..].chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(body["role"], "scanner");
    assert!(body["tenant"].is_null());

    // Two generations never collide — that would mean the CSPRNG or the
    // encoding is broken.
    let second = json_body(
        app()
            .oneshot(json_request("/api/v1/keys/generate", json!({})))
            .await
            .unwrap(),
    )
    .await;
    assert_ne!(
        second["key"].as_str(),
        Some(key.as_str()),
        "generated keys must be unique"
    );
}

/// Boundary: an explicit role and tenant binding are echoed back — the
/// operator copies them into rbac.toml alongside the key.
#[tokio::test]
async fn key_generate_echoes_role_and_tenant() {
    let res = app()
        .oneshot(json_request(
            "/api/v1/keys/generate",
            json!({ "role": "operator", "tenant": "acme" }),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let body = json_body(res).await;
    assert_eq!(body["role"], "operator");
    assert_eq!(body["tenant"], "acme");
}

/// Positive: the lint endpoint answers with the manifest-level report
/// shape even when no engine is installed (total zero + the documented
/// manifest-level warning), so it degrades instead of erroring.
#[tokio::test]
async fn rules_lint_reports_manifest_shape() {
    let res = app()
        .oneshot(
            Request::builder()
                .uri("/api/v1/rules/lint")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    assert!(body["total_rules"].is_u64());
    assert!(body["warnings"].as_array().is_some_and(|w| !w.is_empty()));
}

/// Switch: alerts off by default — the status endpoint reports the
/// configuration without leaking whether a URL or key is set beyond the
/// boolean "configured" flags.
#[tokio::test]
async fn alerts_status_reports_disabled_defaults() {
    let res = app()
        .oneshot(
            Request::builder()
                .uri("/api/v1/alerts/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    assert_eq!(body["enabled"], false);
    assert_eq!(body["url_configured"], false);
    assert_eq!(body["hmac_configured"], false);
    assert!(body["on_verdicts"].is_array());
}

/// Positive/boundary: against the shipped reference config, default
/// settings drift by nothing — and the check reports how many fields it
/// compared, so a silently shrinking drift surface is visible.
#[tokio::test]
async fn config_drift_reports_zero_against_reference_defaults() {
    let res = app()
        .oneshot(
            Request::builder()
                .uri("/api/v1/config/drift")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    let checked = body["fields_checked"].as_u64().expect("fields_checked");
    assert!(checked > 0, "an empty drift surface would gate nothing");
    assert_eq!(body["fields_drifted"], 0);
    assert_eq!(body["drift"].as_array().map(Vec::len), Some(0));
}

/// Positive: a changed policy field is named with both values — the
/// endpoint's whole job is answering "what differs from the reference".
#[tokio::test]
async fn config_drift_names_the_changed_field() {
    let mut settings = Settings::default();
    settings.scan.block_threshold = 0.99;
    let res = app_with(settings)
        .oneshot(
            Request::builder()
                .uri("/api/v1/config/drift")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    assert_eq!(body["fields_drifted"], 1);
    let drift = body["drift"]
        .as_array()
        .and_then(|d| d.first())
        .cloned()
        .unwrap_or_default();
    assert_eq!(drift["field"], "scan.block_threshold");
    assert_eq!(drift["current"], "0.990");
    assert_ne!(drift["current"], drift["reference"]);
}

/// Switch: scan replay without a report store (the default deployment)
/// is a visible 503, not a fabricated replay — the endpoint refuses to
/// answer a question it cannot answer honestly.
#[tokio::test]
async fn scan_replay_without_report_store_is_503() {
    let res = app()
        .oneshot(json_request(
            "/api/v1/scan/replay/does-not-exist",
            json!(null),
        ))
        .await
        .unwrap();
    // json_request is a POST builder; replay takes a path parameter and
    // no body, so an empty-body POST is the right call shape here.
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = json_body(res).await;
    assert_eq!(body["error"], "report store unavailable");
}

// ─── route registration (regression guard) ───────────────────────────────

/// Every documented operational endpoint must be registered with the DEFAULT
/// configuration.
///
/// # The defect this exists to prevent
///
/// Fourteen operator-facing routes were registered inside the
/// `if report.api_enabled { ... }` block in `router()`. That switch defaults to
/// **false**, so on a fresh clone — and in every deployment that has not
/// enabled reporting — all of them answered `404`:
///
/// * `GET /health/deep` — the deep health probe, the endpoint a load balancer
///   is told to use;
/// * config drift, rule linting, scan diffing, alerting state, audit-chain
///   verification, quarantine listing, key generation, rule testing.
///
/// None of them touches the report database, and the setting that hid them is
/// documented as "Expose reporting HTTP API". `docs/api.md` documents each of
/// them unconditionally. So an operator who followed the documentation found
/// a 404 and had no way to distinguish "this feature is off" from "you have the
/// wrong URL" — and no way to turn it on, because nothing said it was related
/// to reporting.
///
/// This asserts registration, not behaviour: each route must answer with
/// something other than `404 Not Found` from the ROUTER. A feature that is
/// disabled still answers with its own documented shape.
#[tokio::test]
async fn operational_endpoints_are_registered_with_default_settings() {
    // Default settings — in particular report.api_enabled = false, which is
    // exactly the condition that used to hide these.
    let app = app();

    let operational: &[(&str, &str)] = &[
        ("/health/deep", "GET"),
        ("/api/v1/config/drift", "GET"),
        ("/api/v1/rules/lint", "GET"),
        ("/api/v1/alerts/status", "GET"),
        ("/api/v1/quarantine/list", "GET"),
        ("/api/v1/audit/verify", "GET"),
        ("/api/v1/scan/diff", "POST"),
        ("/api/v1/rules/test", "POST"),
        ("/api/v1/keys/generate", "POST"),
    ];

    let mut missing = Vec::new();
    for (path, method) in operational {
        let req = Request::builder()
            .method(*method)
            .uri(*path)
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        // 404 from axum's router means the path is not registered at all. Any
        // other status — 200, 400, 503, 403 — means it IS registered and the
        // handler answered.
        if res.status() == axum::http::StatusCode::NOT_FOUND {
            missing.push(format!("{method} {path}"));
        }
    }

    assert!(
        missing.is_empty(),
        "these documented endpoints are not registered under the default configuration \
         (report.api_enabled = false):\n  {}\n\n\
         They must be registered unconditionally. Whether the feature behind each one is \
         enabled is that feature's own config's business — a disabled endpoint answers with \
         its own documented shape, it does not vanish from the router.",
        missing.join("\n  ")
    );
}

/// Positive: the core endpoints are registered with the default configuration
/// too. Included so a future refactor of `router()` cannot silently drop one of
/// the routes every deployment depends on.
#[tokio::test]
async fn core_endpoints_are_registered_with_default_settings() {
    let app = app();
    let core = [
        "/health",
        "/ready",
        "/api/v1/status",
        "/api/v1/capabilities",
        "/metrics",
        "/api/v1/openapi.json",
        "/api/v1/rules/reputation",
    ];
    for path in core {
        let req = Request::builder().uri(path).body(Body::empty()).unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_ne!(
            res.status(),
            axum::http::StatusCode::NOT_FOUND,
            "{path} must always be registered"
        );
    }
}

/// Switch: the report endpoints ARE still gated on `report.api_enabled`, which
/// is what that setting says it does. Turning it on must register them — so
/// this fix did not simply delete the switch's effect.
#[tokio::test]
async fn report_endpoints_appear_only_when_the_report_api_is_enabled() {
    let disabled = app();
    for path in ["/api/v1/report/summary", "/api/v1/report/recent"] {
        let req = Request::builder().uri(path).body(Body::empty()).unwrap();
        let res = disabled.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            axum::http::StatusCode::NOT_FOUND,
            "{path} must stay gated behind report.api_enabled"
        );
    }

    let mut settings = Settings::default();
    settings.report.api_enabled = true;
    let enabled = app_with(settings);
    for path in ["/api/v1/report/summary", "/api/v1/report/recent"] {
        let req = Request::builder().uri(path).body(Body::empty()).unwrap();
        let res = enabled.clone().oneshot(req).await.unwrap();
        assert_ne!(
            res.status(),
            axum::http::StatusCode::NOT_FOUND,
            "{path} must be registered when report.api_enabled = true"
        );
    }
}

// ─── tenant resolution (regression guard) ────────────────────────────────

/// No handler may hardcode the `"default"` tenant when querying the report
/// store.
///
/// # The defect this prevents
///
/// `correlation_check` and `scan_replay` both called
/// `store.recent_scans(n, "default")` — a literal, not the caller's tenant. The
/// other report handlers in the same file read the real tenant, so a key bound
/// to a specific tenant:
///
/// * could not find its own records through those two endpoints, and
/// * could read the default tenant's scan ids, verdicts and timestamps.
///
/// The second half is a cross-tenant metadata exposure, not just a bug. Both
/// handlers resolved the tenant for themselves instead of reading the one
/// `access_middleware` had already resolved, which is why the fix was to add
/// `tenant_label()` and route every handler through it.
///
/// This check is static — it reads the source — so it runs in the ordinary
/// suite with no database and no server.
#[test]
fn no_handler_hardcodes_the_default_tenant_in_a_store_query() {
    let files = [
        (
            "src/server/http/report_api.rs",
            include_str!("report_api.rs"),
        ),
        ("src/server/ops.rs", include_str!("../ops.rs")),
    ];

    let mut offenders: Vec<String> = Vec::new();
    for (name, src) in files {
        // Production code only: this test's own source quotes the pattern.
        let src = match src.find("#[cfg(test)]") {
            Some(i) => &src[..i],
            None => src,
        };
        for (n, line) in src.lines().enumerate() {
            let t = line.trim();
            if t.starts_with("//") {
                continue; // a comment describing the defect is not the defect
            }
            // `recent_scans(<n>, "default")` and any similar store call.
            if t.contains("recent_scans(") && t.contains("\"default\"") {
                offenders.push(format!("{name}:{}: {t}", n + 1));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "these lines query the report store with a hardcoded default tenant instead of the \\
         caller's own:\\n  {}\\n\\n\
         Read the tenant with `tenant_label(&extensions)`. A hardcoded default means a key \\
         bound to a tenant cannot see its own records and can read the default tenant's.",
        offenders.join("\\n  ")
    );
}

/// Positive: the shared helper exists and is what the handlers use.
///
/// Five handlers each carried their own copy of the resolve-and-default block
/// before `tenant_label` existed. This pins that they now go through one place,
/// so a future handler cannot quietly re-derive it.
#[test]
fn report_handlers_resolve_the_tenant_through_one_helper() {
    let src = include_str!("report_api.rs");
    let src = match src.find("#[cfg(test)]") {
        Some(i) => &src[..i],
        None => src,
    };

    let helper_uses = src.matches("tenant_label(&extensions)").count();
    assert!(
        helper_uses >= 5,
        "the report handlers should all resolve the tenant through tenant_label(); found {helper_uses} \
         use(s). Each handler deriving the tenant for itself is how two of them got it wrong."
    );

    // And no handler should still carry the longhand form.
    let longhand = src.matches("tenant_from(&extensions)").count();
    assert_eq!(
        longhand, 0,
        "found {longhand} handler(s) still calling tenant_from directly; use tenant_label(&extensions)"
    );
}
