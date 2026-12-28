//! The scan endpoints: /api/v1/scan (sync, streaming early verdict)
//! and /api/v1/scan/cdr.

use super::*;

/// Outcome of a streaming body read.
///
/// Truncated content is never scanned: a limit breach or stream error is an
/// explicit reject (fail-closed), not a silent scan of the received prefix.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // the EarlyVerdict variant carries a full report by design
pub(crate) enum StreamOutcome {
    /// Full body received.
    Complete(Vec<u8>),
    /// Early verdict hit; the payload may be incomplete.
    EarlyVerdict(Vec<u8>, ScanReport),
    /// Body exceeded `max_body_bytes`.
    TooLarge,
    /// The stream itself failed.
    ReadError(String),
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
pub(crate) async fn scan_uncached(
    state: &AppState,
    req: &ScanRequest,
    cfg: &crate::config::ScanConfig,
    key: &str,
    payload_hash: &str,
    tenant: &str,
    settings: &crate::config::Settings,
) -> ScanReport {
    // ONE snapshot, passed in by the caller, for the whole decision.
    //
    // This used to make four separate `state.settings()` calls: `llm.enabled`,
    // `sandbox.enabled`, then `llm`, then `sandbox`. Each call returns the
    // configuration as of that instant, so a config reload landing between them
    // produced a decision made under one policy and executed under another — the
    // guard could see `llm.enabled = true` from config N while the `&llm`
    // handed to `run_deep` came from config N+1. That is exactly what
    // invariant 6 ("config reload never half-applies") forbids, in the code
    // path that runs L3 analysis.
    //
    // Taking the snapshot as an argument rather than re-reading it here also
    // means this request is evaluated under the same configuration as the
    // tenant-scoped `cfg` the caller already derived from it.
    let report = if settings.llm.enabled || settings.sandbox.enabled {
        pipeline::run_deep(req, cfg, &settings.llm, &settings.sandbox, key).await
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

/// Query parameters for the scan endpoint.
#[derive(Debug, Default, serde::Deserialize)]
pub(crate) struct ScanQuery {
    /// G1 (三1): run the mutation probe after the primary scan. The value
    /// is the number of variants to generate (capped at 16).
    #[serde(default)]
    pub mutation_probe: Option<usize>,
}

pub(crate) async fn scan(
    State(state): State<AppState>,
    extensions: axum::http::Extensions,
    headers: HeaderMap,
    axum::extract::Query(query): axum::extract::Query<ScanQuery>,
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

    let probe_body = body_bytes.clone();
    let req = ScanRequest::new(Source::Http, content_type.clone(), Bytes::from(body_bytes));

    // Cache lookup. Any cache error is non-fatal — fall back to scanning.
    // The key is scoped to the tenant, because a verdict depends on the
    // policy it was computed under — two tenants must never share one.
    // G1: spawn the mutation probe (opt-in via ?mutation_probe=N).
    if query.mutation_probe.is_some() {
        crate::util::metrics::global().record_mutation_probe();
    }
    let mutation_result = query.mutation_probe.map(|n| {
        let cfg_probe = cfg.clone();
        let ct = content_type.clone();
        let bb = probe_body.clone();
        tokio::task::spawn_blocking(move || {
            pipeline::mutation::probe(&bb, ct.as_deref(), &cfg_probe, n)
        })
    });

    let key = cache::key_for_tenant(&settings.cache.key_prefix, &tenant, &req.body);
    // SHA-256 of the payload feeds the cache (tamper check) and the audit
    // record — with the cache disabled it is pure cost (~35 ms per 10 MiB),
    // so compute it only when at least one consumer is active.
    let payload_hash = if state.cache.is_enabled() || settings.report.enabled {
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
        None => scan_uncached(&state, &req, cfg, &key, &payload_hash, &tenant, &settings).await,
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

    // Z1: quarantine storage — Action::Quarantine stores the payload.
    // body_bytes has been moved into the pipeline; use the probe copy or
    // re-derive from the request.
    if report.action == crate::pipeline::Action::Quarantine {
        // Use the original request's body (the pipeline cloned it, the
        // original Bytes are still available via req.body).
        let quarantine_body: Vec<u8> = req.body.to_vec();
        let cfg = settings.quarantine.clone();
        let rules: Vec<String> = report
            .findings
            .iter()
            .map(|f| f.rule_id.clone())
            .take(5)
            .collect();
        match crate::server::quarantine::store(
            &quarantine_body,
            &report.id,
            &payload_hash,
            &format!("{:?}", report.verdict).to_lowercase(),
            &rules,
            &cfg,
        ) {
            Ok(_) => tracing::info!(id = %report.id, "payload quarantined"),
            Err(e) => tracing::warn!(id = %report.id, error = %e, "quarantine store failed"),
        }
    }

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

    // G1 (三1): the mutation probe rides the response when requested.
    // It runs on the blocking pool, does NOT change the verdict, and uses
    // the fast path only (no L3 — 三4).
    if let Some(handle) = mutation_result {
        if let Ok(probe) = handle.await {
            let mut value = serde_json::to_value(&report).unwrap_or(serde_json::json!({}));
            value["mutation_probe"] =
                serde_json::to_value(&probe).unwrap_or(serde_json::Value::Null);
            return axum::Json(value).into_response();
        }
    }

    Json(report).into_response()
}

// ─── Async task API & batch (P1-5) ────────────────────────────────────

/// Read the request body in streaming fashion, supporting early verdicts.
///
/// Scans as data arrives: attempts an early verdict once `stream_window_kb`
/// of data has been received. On a hit, returns immediately (without
/// reading the rest); on a miss, continues receiving the full file.
pub(crate) async fn read_body_streaming(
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
pub(crate) fn should_attempt_early(current_len: usize, window_size: usize) -> bool {
    current_len >= window_size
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
pub(crate) async fn scan_cdr(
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
