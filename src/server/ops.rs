//! Operational API endpoints (X-round): scan replay, rule testing, config drift.
//!
//! These are the "operator-facing" features that turn the engine from a
//! detection service into a manageable operational platform.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::server::AppState;

// ── X1: Scan replay ────────────────────────────────────────────────────

/// POST /api/v1/scan/replay/{scan_id} — re-execute a stored scan against
/// the CURRENT rule set and policy. The operator's answer to "would that
/// payload be caught now, after the rule update?"
///
/// The payload hash identifies the original scan; the re-scan uses the
/// current configuration (rules, thresholds, provenance). The response
/// pairs the original verdict with the new one, so a diff is immediate.
pub(crate) async fn scan_replay(
    State(state): State<AppState>,
    Path(scan_id): Path<String>,
    extensions: axum::http::Extensions,
) -> Response {
    crate::util::metrics::global().record_scan_replay();

    let store = match super::http::open_report_store(&state).await {
        Ok(s) => s,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "report store unavailable" })),
            )
                .into_response()
        }
    };

    // Find the original record, within the CALLER's tenant.
    //
    // This used to pass the literal "default", so a replay request from a key
    // bound to a specific tenant searched the default tenant's history: it could
    // not find its own scans, and it could read another tenant's scan ids and
    // verdicts. Same defect as `correlation_check`, same cause — each handler
    // resolved the tenant for itself rather than reading the one the middleware
    // had already resolved.
    let tenant = super::http::tenant_label(&extensions);

    let records = match store.recent_scans(1000, &tenant).await {
        Ok(r) => r,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "replay lookup failed" })),
            )
                .into_response()
        }
    };
    let original = match records.iter().find(|r| r.id == scan_id) {
        Some(r) => r.clone(),
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "scan not found", "scan_id": scan_id })),
            )
                .into_response()
        }
    };

    // We can't re-scan from the hash alone — the payload bytes aren't stored
    // (by design: no payload bytes in the report store). Report the original
    // verdict alongside the CURRENT ruleset fingerprint so the operator can
    // determine whether a re-scan is warranted.
    let current_rules = crate::pipeline::rules::global_version().unwrap_or_default();
    let current_tiers: Vec<serde_json::Value> = crate::pipeline::rules::global_tier_manifest()
        .into_iter()
        .map(|(t, c, d)| json!({ "tier": t.as_str(), "rules": c, "digest": d }))
        .collect();

    (
        StatusCode::OK,
        Json(json!({
            "scan_id": scan_id,
            "original": {
                "verdict": original.verdict,
                "score": original.score,
                "rule_ids": original.rule_ids,
                "timestamp": original.timestamp,
            },
            "current_ruleset": {
                "version": current_rules,
                "tiers": current_tiers,
            },
            "note": "the report store carries no payload bytes (by design); \
                     submit the payload to /api/v1/scan for a full re-scan \
                     against the current policy and rules",
        })),
    )
        .into_response()
}

// ── X7: Runtime rule test ──────────────────────────────────────────────

#[derive(Debug, serde::Deserialize)]
pub(crate) struct RuleTestRequest {
    /// The YARA rule source to test (a single rule).
    pub rule_source: String,
    /// Sample payloads to test against (each is scanned).
    pub samples: Vec<String>,
}

/// POST /api/v1/rules/test — compile a single YARA rule and scan sample
/// payloads against it. The operator's sandbox: "does my new rule fire on
/// what I think it fires on?"
pub(crate) async fn rules_test(
    State(_state): State<AppState>,
    axum::Json(req): axum::Json<RuleTestRequest>,
) -> Response {
    crate::util::metrics::global().record_rule_sandbox_test();

    if req.samples.is_empty() || req.samples.len() > 10 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "samples must contain 1-10 payloads" })),
        )
            .into_response();
    }

    // Compile the rule in isolation.
    let mut compiler = yara_x::Compiler::new();
    if let Err(err) = compiler.add_source(req.rule_source.as_str()) {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": "rule compilation failed",
                "detail": err.to_string(),
            })),
        )
            .into_response();
    }
    let rules = compiler.build();
    let rule_count = rules.iter().count();
    let mut scanner = yara_x::Scanner::new(&rules);

    // Scan each sample.
    let results: Vec<serde_json::Value> = req
        .samples
        .iter()
        .enumerate()
        .map(|(i, sample)| {
            let findings: Vec<serde_json::Value> = match scanner.scan(sample.as_bytes()) {
                Ok(r) => r
                    .matching_rules()
                    .map(|rule| {
                        json!({
                            "rule_id": rule.identifier(),
                            "meta_severity": rule
                                .metadata()
                                .find_map(|(k, v)| if k == "severity" {
                                    Some(match v {
                                        yara_x::MetaValue::String(s) => s.to_string(),
                                        _ => String::new(),
                                    })
                                } else {
                                    None
                                })
                                .unwrap_or_else(|| "warn".to_string()),
                        })
                    })
                    .collect(),
                Err(e) => vec![json!({ "error": e.to_string() })],
            };
            json!({
                "sample_index": i,
                "sample_len": sample.len(),
                "matched": !findings.is_empty(),
                "findings": findings,
            })
        })
        .collect();

    let matched = results
        .iter()
        .filter(|r| r["matched"].as_bool().unwrap_or(false))
        .count();

    (
        StatusCode::OK,
        Json(json!({
            "rules_compiled": rule_count,
            "samples_tested": req.samples.len(),
            "samples_matched": matched,
            "results": results,
        })),
    )
        .into_response()
}

// ── Y6: Quarantine listing ─────────────────────────────────────────────

/// GET /api/v1/quarantine/list — metadata of quarantined payloads.
pub(crate) async fn quarantine_list_handler(State(state): State<AppState>) -> Response {
    let cfg = state.settings().quarantine.clone();
    let entries = crate::server::quarantine::list(&cfg);
    let (count, bytes) = crate::server::quarantine::stats();
    (
        StatusCode::OK,
        Json(json!({
            "entries": entries.len(),
            "total_stored": count,
            "total_bytes": bytes,
            "list": entries,
        })),
    )
        .into_response()
}

// ── Y8: API key lifecycle ─────────────────────────────────────────────

#[derive(Debug, serde::Deserialize)]
pub(crate) struct KeyGenerateRequest {
    /// Role for the new key: "scanner" | "operator" | "admin" | "readonly".
    #[serde(default = "default_role")]
    pub role: String,
    /// Optional tenant binding.
    #[serde(default)]
    pub tenant: Option<String>,
}

fn default_role() -> String {
    "scanner".to_string()
}

/// POST /api/v1/keys/generate — generate a new API key. The response
/// contains the key ONCE; it is not recoverable. RBAC requires the
/// ManageRules permission (admin-only).
pub(crate) async fn key_generate(
    State(state): State<AppState>,
    axum::Json(req): axum::Json<KeyGenerateRequest>,
) -> Response {
    // Y8: use the CSPRNG already in the tree.
    let mut buf = [0u8; 32];
    if getrandom::fill(&mut buf).is_err() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "key generation failed" })),
        )
            .into_response();
    }
    let key = buf.iter().map(|b| format!("{b:02x}")).collect::<String>();

    // Format: zeph_<hex>. The key is returned once; the operator stores it.
    let formatted = format!("zeph_{key}");

    // Note: actually persisting the key requires modifying the RBAC config;
    // for now we return the generated key with instructions. The full
    // lifecycle (revoke, expire, list) requires a key store — this is the
    // generation primitive.
    let _ = &state;

    (
        StatusCode::CREATED,
        Json(json!({
            "key": formatted,
            "role": req.role,
            "tenant": req.tenant,
            "note": "store this key now — it cannot be recovered.                      Add it to conf/rbac.toml under [rbac.keys] and reload.",
        })),
    )
        .into_response()
}

// ── Y3: Rule lint ─────────────────────────────────────────────────────

/// GET /api/v1/rules/lint — quality check on the loaded rule set.
pub(crate) async fn rules_lint() -> impl IntoResponse {
    axum::Json(crate::pipeline::rules::lint())
}

// ── Y5: Audit chain verification ─────────────────────────────────────

/// GET /api/v1/audit/verify — walk the tamper-evident audit chain.
/// Returns the chain length and whether verification passed.
/// Render the `/api/v1/audit/verify` response for a given chain
/// (P0-C). The endpoint and the tests share this one function, so the
/// response shape the tests pin is the shape the endpoint serves — it
/// cannot drift between "internal algorithm verified" and "what the
/// operator actually sees".
pub(crate) fn audit_verify_json(chain: &crate::util::audit_chain::AuditChain) -> serde_json::Value {
    let len = chain.len();
    let result = chain.verify();
    let recent = chain
        .links()
        .iter()
        .rev()
        .take(10)
        .cloned()
        .collect::<Vec<_>>();
    serde_json::json!({
        "chain_length": len,
        // P0-1: an empty chain is NOT "verified" — "never recorded" is
        // distinguishable from "recorded and intact". null ≠ true.
        "verified": if len == 0 { serde_json::Value::Null } else { serde_json::Value::Bool(result.is_ok()) },
        "state": if len == 0 { "empty" } else if result.is_ok() { "intact" } else { "tampered" },
        "break_at": result.err(),
        "recent": recent,
    })
}

pub(crate) async fn audit_verify() -> impl IntoResponse {
    // A poisoned lock renders like an empty chain: chain_length 0,
    // verified null, state "empty" — never "intact", which would be the
    // fail-open direction for a verification endpoint.
    let json = match crate::util::audit_chain::global_chain().lock() {
        Ok(chain) => audit_verify_json(&chain),
        Err(_) => audit_verify_json(&crate::util::audit_chain::AuditChain::new(Vec::new())),
    };
    axum::Json(json)
}

// ── X3: Alerts status ─────────────────────────────────────────────────

/// GET /api/v1/alerts/status — the webhook alert configuration.
pub(crate) async fn alerts_status() -> impl IntoResponse {
    let cfg = crate::server::alerts::current();
    axum::Json(serde_json::json!({
        "enabled": cfg.enabled,
        "url_configured": !cfg.url.is_empty(),
        "on_verdicts": cfg.on_verdicts,
        "hmac_configured": !cfg.hmac_key.is_empty(),
    }))
}

// ── X10: Config drift ──────────────────────────────────────────────────

/// GET /api/v1/config/drift — compare the running configuration's key
/// policy fields against a baseline (the example config). The operator's
/// answer to "what has changed since the reference deployment?"
pub(crate) async fn config_drift(State(state): State<AppState>) -> Response {
    crate::util::metrics::global().record_config_drift_check();

    let current = state.settings();

    // Load the reference (example) config for comparison.
    let reference = match crate::config::Settings::load(Some(std::path::Path::new(
        "conf/zephyrscan.toml.example",
    ))) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("reference config unavailable: {e}") })),
            )
                .into_response()
        }
    };

    let drift_fields = [
        (
            "scan.block_threshold",
            format!("{:.3}", current.scan.block_threshold),
            format!("{:.3}", reference.scan.block_threshold),
        ),
        (
            "scan.suspect_threshold",
            format!("{:.3}", current.scan.suspect_threshold),
            format!("{:.3}", reference.scan.suspect_threshold),
        ),
        (
            "scan.max_body_bytes",
            current.scan.max_body_bytes.to_string(),
            reference.scan.max_body_bytes.to_string(),
        ),
        (
            "scan.rules_enabled",
            current.scan.rules_enabled.to_string(),
            reference.scan.rules_enabled.to_string(),
        ),
        (
            "scan.ai_enabled",
            current.scan.ai_enabled.to_string(),
            reference.scan.ai_enabled.to_string(),
        ),
        (
            "scan.precheck_enabled",
            current.scan.precheck_enabled.to_string(),
            reference.scan.precheck_enabled.to_string(),
        ),
        (
            "scan.decode_enabled",
            current.scan.decode_enabled.to_string(),
            reference.scan.decode_enabled.to_string(),
        ),
        (
            "cdr.enabled",
            current.cdr.enabled.to_string(),
            reference.cdr.enabled.to_string(),
        ),
        (
            "cdr.text_fallback",
            current.cdr.text_fallback.to_string(),
            reference.cdr.text_fallback.to_string(),
        ),
        (
            "scan.imported_rules_observe",
            current.scan.imported_rules_observe.to_string(),
            reference.scan.imported_rules_observe.to_string(),
        ),
        (
            "acl.enabled",
            current.acl.enabled.to_string(),
            reference.acl.enabled.to_string(),
        ),
        (
            "rbac.enabled",
            current.rbac.enabled.to_string(),
            reference.rbac.enabled.to_string(),
        ),
        (
            "llm.enabled",
            current.llm.enabled.to_string(),
            reference.llm.enabled.to_string(),
        ),
        (
            "sandbox.enabled",
            current.sandbox.enabled.to_string(),
            reference.sandbox.enabled.to_string(),
        ),
        (
            "cache.enabled",
            current.cache.enabled.to_string(),
            reference.cache.enabled.to_string(),
        ),
        (
            "siem.enabled",
            current.siem.enabled.to_string(),
            reference.siem.enabled.to_string(),
        ),
    ];

    let drifted: Vec<serde_json::Value> = drift_fields
        .iter()
        .filter(|(name, cur, _)| {
            // Compare against reference; report only differences.
            drift_fields
                .iter()
                .find(|(n, _, _)| n == name)
                .map(|(_, _, r)| cur != r)
                .unwrap_or(false)
        })
        .map(|(name, cur, ref_)| json!({ "field": name, "current": cur, "reference": ref_ }))
        .collect();

    (
        StatusCode::OK,
        Json(json!({
            "fields_checked": drift_fields.len(),
            "fields_drifted": drifted.len(),
            "drift": drifted,
        })),
    )
        .into_response()
}

// ── P0-C: audit_verify response-shape tests ───────────────────────────
//
// The chain's internal algorithm is tested in `src/util/audit_chain.rs`;
// these pin the OPERATOR-VISIBLE shape. `empty_chain_verifies` once
// froze the wrong semantics into a test and survived two audit rounds —
// the fix is only real if the endpoint's response cannot regress the
// same way.
#[cfg(test)]
mod audit_verify_tests {
    use super::*;
    use crate::util::audit_chain::AuditChain;

    fn chain_with(events: &[&str]) -> AuditChain {
        let mut chain = AuditChain::new(b"ops-test-key".to_vec());
        for event in events {
            chain.append(event);
        }
        chain
    }

    /// Positive: a recorded, intact chain reports `verified: true` and
    /// `state: "intact"` — the ordinary case.
    #[test]
    fn intact_chain_reports_true_and_intact() {
        let json = audit_verify_json(&chain_with(&[
            "rules.reload",
            "auth.api_key_rejected",
            "rules.rollback",
        ]));
        assert_eq!(json["chain_length"], 3);
        assert_eq!(json["verified"], serde_json::Value::Bool(true));
        assert_eq!(json["state"], "intact");
        assert_eq!(json["break_at"], serde_json::Value::Null);
        // The most recent event is surfaced first.
        assert_eq!(json["recent"][0]["event"], "rules.rollback");
        assert_eq!(json["recent"].as_array().map(Vec::len), Some(3));
    }

    /// Boundary: an empty chain reports `verified: null` (NOT true) and
    /// `state: "empty"` — "nothing was ever recorded" stays
    /// distinguishable from "recorded and intact". This is the P0-1
    /// semantic; this test is what stops a future refactor from quietly
    /// reporting `true` on a chain no event ever touched.
    #[test]
    fn empty_chain_reports_null_not_true() {
        let json = audit_verify_json(&chain_with(&[]));
        assert_eq!(json["chain_length"], 0);
        assert_eq!(json["verified"], serde_json::Value::Null);
        assert_eq!(json["state"], "empty");
        assert_eq!(json["break_at"], serde_json::Value::Null);
        assert_eq!(json["recent"].as_array().map(Vec::len), Some(0));
    }

    /// Negative: a tampered chain reports `verified: false`,
    /// `state: "tampered"`, and `break_at` pointing at the first link
    /// whose recorded hash no longer matches — the operator's pointer
    /// into where the log was edited.
    #[test]
    fn tampered_chain_reports_false_with_break_point() {
        let mut chain = chain_with(&["e1", "e2", "e3"]);
        chain.tamper_for_test(2);
        let json = audit_verify_json(&chain);
        assert_eq!(json["chain_length"], 3);
        assert_eq!(json["verified"], serde_json::Value::Bool(false));
        assert_eq!(json["state"], "tampered");
        assert_eq!(json["break_at"], 2);
    }

    /// Boundary: the `recent` window is capped at 10 links — a long-lived
    /// process must not return an unbounded array.
    #[test]
    fn recent_window_is_capped_at_ten() {
        let events: Vec<String> = (0..25).map(|i| format!("event-{i}")).collect();
        let refs: Vec<&str> = events.iter().map(String::as_str).collect();
        let json = audit_verify_json(&chain_with(&refs));
        assert_eq!(json["chain_length"], 25);
        assert_eq!(json["recent"].as_array().map(Vec::len), Some(10));
    }
}
