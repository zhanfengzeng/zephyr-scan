//! Scan diffing (X6): compare two payloads' verdicts side by side.
//!
//! The operator's question: "what changed between these two payloads that
//! made one clean and one malicious?" — a structural diff of the two scan
//! results, field by field.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::pipeline::{self, ScanRequest, Source};
use crate::server::AppState;

#[derive(Debug, Deserialize)]
pub(crate) struct DiffRequest {
    /// First payload (base64-encoded).
    pub payload_a: String,
    /// Second payload (base64-encoded).
    pub payload_b: String,
    /// Content-Type to apply to both (defaults to application/xml).
    #[serde(default = "default_ct")]
    pub content_type: String,
}

fn default_ct() -> String {
    "application/xml".to_string()
}

#[derive(Debug, Serialize)]
pub(crate) struct ScanDiff {
    pub verdict_a: String,
    pub verdict_b: String,
    pub verdict_changed: bool,
    pub score_a: f32,
    pub score_b: f32,
    /// Rules that fired on A but not B.
    pub rules_only_a: Vec<String>,
    /// Rules that fired on B but not A.
    pub rules_only_b: Vec<String>,
    /// Rules that fired on both.
    pub rules_common: Vec<String>,
    /// Size difference.
    pub size_a: usize,
    pub size_b: usize,
}

/// POST /api/v1/scan/diff — scan two payloads and diff the results.
pub(crate) async fn scan_diff(
    State(state): State<AppState>,
    axum::Json(req): axum::Json<DiffRequest>,
) -> Response {
    use base64::Engine;

    let decode =
        |s: &str| -> Option<Vec<u8>> { base64::engine::general_purpose::STANDARD.decode(s).ok() };

    let (Some(bytes_a), Some(bytes_b)) = (decode(&req.payload_a), decode(&req.payload_b)) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "payloads must be valid base64" })),
        )
            .into_response();
    };

    // Bound the total input.
    if bytes_a.len() + bytes_b.len() > state.settings().scan.max_body_bytes {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({ "error": "combined payloads exceed max_body_bytes" })),
        )
            .into_response();
    }

    let cfg = state.settings().scan.clone();
    let ct = req.content_type.clone();
    let a = bytes_a.clone();
    let b = bytes_b.clone();

    let handle = tokio::task::spawn_blocking(move || {
        let req_a = ScanRequest::new(Source::Http, Some(ct.clone()), a.into());
        let req_b = ScanRequest::new(Source::Http, Some(ct), b.into());
        (pipeline::run(&req_a, &cfg), pipeline::run(&req_b, &cfg))
    });

    let (report_a, report_b) = match handle.await {
        Ok(pair) => pair,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "diff scan failed" })),
            )
                .into_response()
        }
    };

    let rules_a: std::collections::HashSet<&str> = report_a
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    let rules_b: std::collections::HashSet<&str> = report_b
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();

    let only_a: Vec<String> = rules_a
        .difference(&rules_b)
        .map(|s| s.to_string())
        .collect();
    let only_b: Vec<String> = rules_b
        .difference(&rules_a)
        .map(|s| s.to_string())
        .collect();
    let common: Vec<String> = rules_a
        .intersection(&rules_b)
        .map(|s| s.to_string())
        .collect();

    let diff = ScanDiff {
        verdict_a: format!("{:?}", report_a.verdict).to_lowercase(),
        verdict_b: format!("{:?}", report_b.verdict).to_lowercase(),
        verdict_changed: report_a.verdict != report_b.verdict,
        score_a: report_a.score,
        score_b: report_b.score,
        rules_only_a: only_a,
        rules_only_b: only_b,
        rules_common: common,
        size_a: bytes_a.len(),
        size_b: bytes_b.len(),
    };

    (
        StatusCode::OK,
        Json(serde_json::to_value(&diff).unwrap_or(json!({}))),
    )
        .into_response()
}

// ── Tests ─────────────────────────────────────────────────────────────
//
// The diff endpoint had no tests. Its contract: a structural comparison
// an operator uses to understand WHY one payload blocks and another does
// not — so the verdict change flag, the per-side rule attribution and the
// input guards all need pinning.

#[cfg(test)]
mod tests {
    use crate::cache::CacheManager;
    use crate::config::Settings;
    use crate::server::AppState;
    use axum::body::Body;
    use axum::http::Request;
    use axum::http::StatusCode;
    use serde_json::json;
    use tower::ServiceExt;

    fn app() -> axum::Router {
        crate::server::http::router(AppState::new(Settings::default(), CacheManager::disabled()))
    }

    fn app_with(settings: Settings) -> axum::Router {
        crate::server::http::router(AppState::new(settings, CacheManager::disabled()))
    }

    fn diff_request(a: &str, b: &str) -> Request<Body> {
        let mut req = Request::builder()
            .method(axum::http::Method::POST)
            .uri("/api/v1/scan/diff")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "payload_a": a, "payload_b": b })).unwrap(),
            ))
            .unwrap();
        let addr: std::net::SocketAddr = "127.0.0.1:40000".parse().unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(addr));
        req
    }

    fn b64(data: &str) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(data)
    }

    async fn body_json(res: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(res.into_body(), 64 * 1024 * 1024)
            .await
            .expect("read body");
        serde_json::from_slice(&bytes).expect("json body")
    }

    /// The EICAR test string: detectable by the built-in rule set with no
    /// curated directory present, so the malicious side of the diff is
    /// reliably non-clean in every environment.
    const EICAR: &str = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    /// A benign payload that must scan clean. Named because the test asserts
    /// on its byte length as well as its verdict — see below.
    const BENIGN: &str = "<doc><note>ordinary clinical message</note></doc>";

    /// Positive: a benign payload vs a detectably malicious one reports
    /// verdict_changed, per-side sizes, and attributes rules to the side
    /// that fired them.
    #[tokio::test]
    async fn diff_reports_verdict_change_and_attribution() {
        let res = app()
            .oneshot(diff_request(&b64(BENIGN), &b64(EICAR)))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert_eq!(body["verdict_changed"], true);
        assert_eq!(body["verdict_a"], "clean");
        assert_ne!(body["verdict_b"], "clean");
        // Derived from the literal rather than hard-coded. The previous
        // version asserted `46`, but the payload below is 49 bytes, so the
        // assertion failed against a correct implementation — a magic number
        // that silently goes stale the moment the sample string is edited.
        // Pinning the relationship instead of the number keeps the test about
        // what it means: the reported size is the size of the payload.
        assert_eq!(
            body["size_a"],
            BENIGN.len(),
            "size_a must be the byte length of the benign payload"
        );
        assert_eq!(body["size_b"], EICAR.len());
        // The malicious side carries findings the clean side lacks —
        // attribution is the endpoint's whole point.
        let only_b = body["rules_only_b"].as_array().expect("array");
        assert!(!only_b.is_empty(), "findings must be attributed to side B");
        assert_eq!(
            body["rules_only_a"].as_array().map(Vec::len),
            Some(0),
            "the clean side must not contribute rules"
        );
    }

    /// Boundary: two identical benign payloads — nothing changed, no
    /// rules anywhere, common list empty.
    #[tokio::test]
    async fn identical_benign_payloads_report_no_change() {
        let payload = &b64("<doc><note>same on both sides</note></doc>");
        let res = app().oneshot(diff_request(payload, payload)).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert_eq!(body["verdict_changed"], false);
        assert_eq!(body["verdict_a"], body["verdict_b"]);
        assert_eq!(body["rules_only_a"].as_array().map(Vec::len), Some(0));
        assert_eq!(body["rules_only_b"].as_array().map(Vec::len), Some(0));
        assert_eq!(body["rules_common"].as_array().map(Vec::len), Some(0));
    }

    /// Boundary: invalid base64 on either side is a 400 — the endpoint
    /// refuses to guess what the caller meant.
    #[tokio::test]
    async fn invalid_base64_is_rejected() {
        for (a, b) in [("!!!not-base64!!!", ""), ("", "!!!not-base64!!!")] {
            let res = app().oneshot(diff_request(a, b)).await.unwrap();
            assert_eq!(res.status(), StatusCode::BAD_REQUEST);
            let body = body_json(res).await;
            assert!(body["error"].as_str().unwrap().contains("base64"));
        }
    }

    /// Boundary: the COMBINED size is bounded — two payloads that each
    /// fit but together exceed max_body_bytes are a 413, not a scan.
    #[tokio::test]
    async fn combined_size_bound_is_enforced() {
        let mut settings = Settings::default();
        settings.scan.max_body_bytes = 60;
        let a = &b64(&"<doc>".to_string().repeat(20));
        let b = &b64(&"<doc>".to_string().repeat(20));
        let res = app_with(settings)
            .oneshot(diff_request(a, b))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }
}
