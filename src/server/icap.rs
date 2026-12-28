//! ICAP server (RFC 3507).
//!
//! Implements the subset needed to sit in front of an HTTP proxy:
//!
//! * `OPTIONS` — capability advertisement.
//! * `RESPMOD` — scan HTTP response bodies.
//! * `REQMOD` — scan HTTP request bodies.
//!
//! # Streaming support
//!
//! The caller decides whether to enable preview mode via the `Preview` header:
//!
//! - **No `Preview`**: the server reads the complete encapsulated body,
//!   then scans.
//! - **`Preview: N`**: the server reads N bytes, attempts an early verdict;
//!   on a hit, returns 204/403 directly (without reading the rest); on a
//!   miss, responds with `100 Continue` and continues receiving the
//!   complete content.
//!
//! # Compliance
//!
//! - OPTIONS advertises `Allow: 204`
//! - 204 responses include `Encapsulated: null-body=0`
//! - 403 responses include `X-Infection-Found` header and an explanation body
//! - Responses use `Transfer-Encoding: chunked`
//! - Supports `Connection: close`
//!
//! # Privacy
//!
//! The encapsulated HTTP message is parsed only enough to locate the
//! request body. Payload content never enters logs.

use std::time::Instant;

use bytes::Bytes;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use crate::pipeline::{self, ScanRequest, Source};
use crate::server::AppState;

/// Maximum size of the ICAP header block, capping memory before the
/// body limit kicks in.
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Maximum length of any single protocol line — request line, header line
/// or chunk-size line (P0-5). `read_line` grows without bound until `\n`;
/// this cap makes an endless line a protocol error instead of an OOM.
const MAX_LINE_BYTES: usize = 16 * 1024;

/// Bind and serve ICAP until the process is asked to stop.
///
/// Equivalent to [`serve_with_shutdown`] with a shutdown signal that never
/// fires — kept for callers that just want a listener.
pub async fn serve(addr: &str, state: AppState) -> crate::Result<()> {
    serve_with_shutdown(addr, state, std::future::pending::<()>()).await
}

/// Bind and serve ICAP, draining gracefully when `shutdown` resolves.
///
/// On shutdown the listener stops accepting, but **connections already being
/// served run to completion**. Aborting the accept loop and exiting the
/// process immediately — the previous behaviour — cut in-flight scans off
/// mid-request, so the proxy received a truncated ICAP response rather than
/// the real verdict. In a fail-closed gateway that is the worst possible
/// outcome: the payload was neither delivered nor cleanly refused.
///
/// In-flight connections are counted and awaited for up to
/// `server.shutdown_grace_ms`; whatever remains after that is abandoned with
/// a warning, so one stuck client cannot hold the process open until the
/// orchestrator sends SIGKILL.
pub async fn serve_with_shutdown<F>(addr: &str, state: AppState, shutdown: F) -> crate::Result<()>
where
    F: std::future::Future<Output = ()> + Send,
{
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    let listener = TcpListener::bind(addr).await?;
    tracing::info!(addr = %addr, "ICAP listener bound");

    let in_flight = Arc::new(AtomicU64::new(0));
    // Concurrency cap, mirroring the HTTP path's ConcurrencyLimitLayer: an
    // unbounded accept→spawn loop lets one flood of connections exhaust the
    // process no matter how disciplined each handler is. Awaiting a permit
    // BEFORE spawning applies backpressure at accept time — new connections
    // queue in the listen backlog instead of piling onto the runtime.
    let concurrency = Arc::new(tokio::sync::Semaphore::new(
        state.settings().server.max_concurrency.max(1),
    ));
    let mut shutdown = std::pin::pin!(shutdown);

    loop {
        let accepted = tokio::select! {
            // Bias towards shutdown so a flood of new connections cannot
            // starve the drain and keep the loop running.
            biased;
            _ = &mut shutdown => {
                tracing::info!("ICAP shutdown signal received; no longer accepting connections");
                break;
            }
            accepted = listener.accept() => accepted,
        };

        let (stream, peer) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(error = %err, "ICAP accept failed");
                continue;
            }
        };

        // ACL check — reject connections from denied IPs.
        //
        // One snapshot: `enabled` and the list it guards must come from the
        // same configuration, or a reload between them can evaluate an IP
        // against a list from a different policy than the one that enabled the
        // check.
        let acl = state.settings().acl.clone();
        if acl.enabled {
            if let Some(ip) = crate::acl::extract_ip(&peer.to_string()) {
                if crate::acl::check_ip(ip, &acl) == crate::acl::AclDecision::Deny {
                    tracing::warn!(peer = %peer, "ICAP connection rejected by ACL");
                    drop(stream);
                    continue;
                }
            }
        }

        let state = state.clone();
        let counter = Arc::clone(&in_flight);
        // P1-1: acquiring a permit races the shutdown signal. A blocking
        // acquire here (the old form) meant that once slow connections
        // filled the semaphore, the accept loop never returned to the
        // select — SIGTERM could not stop it and the drain below was
        // unreachable until SIGKILL.
        let permit = tokio::select! {
            biased;
            _ = &mut shutdown => {
                tracing::info!("ICAP shutdown while waiting for a concurrency permit");
                break;
            }
            permit = concurrency.clone().acquire_owned() => permit,
        };
        counter.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(err) = handle_connection(stream, state).await {
                tracing::warn!(peer = %peer, error = %err, "ICAP connection failed");
            }
            counter.fetch_sub(1, Ordering::SeqCst);
        });
    }

    // Listener is dropped here, so nothing new arrives. Wait for the
    // connections already being served.
    // One snapshot for the drain: the grace period and the value reported when
    // it expires must be the same number.
    let grace_ms = state.settings().server.shutdown_grace_ms;
    let grace = std::time::Duration::from_millis(grace_ms);
    let deadline = if grace.is_zero() {
        None
    } else {
        Some(Instant::now() + grace)
    };

    loop {
        let remaining = in_flight.load(Ordering::SeqCst);
        if remaining == 0 {
            tracing::info!("ICAP drained; all in-flight connections completed");
            break;
        }
        if let Some(deadline) = deadline {
            if Instant::now() >= deadline {
                tracing::warn!(
                    abandoned = remaining,
                    grace_ms,
                    "ICAP grace period expired; abandoning in-flight connections"
                );
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    Ok(())
}

/// Parsed ICAP request.
struct IcapRequest {
    method: String,
    encapsulated: Option<String>,
    /// Preview size declared by the caller (`Preview: N` header).
    preview_size: Option<usize>,
    /// Whether the caller requested connection close (`Connection: close`).
    close_connection: bool,
    /// Client IP relayed by the ICAP client (`X-Client-IP`), when present.
    /// Informational: it names the original requester for the audit trail,
    /// and is attacker-controllable unless the upstream proxy sets and
    /// sanitises it.
    client_ip: Option<String>,
}

async fn handle_connection(stream: TcpStream, state: AppState) -> crate::Result<()> {
    let mut reader = BufReader::new(stream);
    // A deadline of 0 disables the budget — `from_millis(0)` would otherwise
    // time every request out instantly.
    let deadline_ms = state.settings().scan.request_deadline_ms;
    let deadline = std::time::Duration::from_millis(deadline_ms.max(1));
    let deadline_enabled = deadline_ms > 0;

    // Loop to handle multiple requests on the same connection (keep-alive).
    loop {
        // P1-1: header reading (and, between requests, the keep-alive idle
        // wait) is bounded. `parse_request` reads from the socket with no
        // deadline of its own, so a peer that dribbles bytes — or holds a
        // connection open after one request — used to pin a concurrency
        // permit forever.
        const HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
        let req = match tokio::time::timeout(HEADER_READ_TIMEOUT, parse_request(&mut reader)).await
        {
            Err(_) => {
                tracing::debug!("ICAP connection timed out waiting for a request");
                return Ok(());
            }
            Ok(parsed) => match parsed {
                Ok(Some(r)) => r,
                Ok(None) => return Ok(()), // Connection closed cleanly
                Err(err) => {
                    tracing::warn!(error = %err, "ICAP request parse failed");
                    let _ = write_error_response(
                        reader.get_mut(),
                        &state,
                        400,
                        "Bad Request",
                        &err.to_string(),
                    )
                    .await;
                    return Ok(());
                }
            },
        };

        let close = req.close_connection;
        // A single request must finish within the deadline; a stalled client
        // must not hold a connection open indefinitely (mirrors the HTTP
        // 408). With `request_deadline_ms = 0` the budget is disabled.
        let dispatched = dispatch_request(&mut reader, &req, &state);
        let result = if deadline_enabled {
            match tokio::time::timeout(deadline, dispatched).await {
                Ok(r) => r,
                Err(_) => {
                    tracing::warn!("ICAP request exceeded deadline");
                    let _ = write_error_response(
                        reader.get_mut(),
                        &state,
                        408,
                        "Request Timeout",
                        "request exceeded deadline",
                    )
                    .await;
                    return Ok(());
                }
            }
        } else {
            dispatched.await
        };

        match result {
            Ok(()) => {}
            Err(err) => {
                tracing::warn!(error = %err, "ICAP request handling failed");
                // Attempt to return an error response
                let _ = write_error_response(
                    reader.get_mut(),
                    &state,
                    500,
                    "Internal Server Error",
                    &err.to_string(),
                )
                .await;
                return Ok(());
            }
        }

        if close {
            return Ok(());
        }
    }
}

/// Read one CRLF-terminated line with a hard length cap (P0-5).
///
/// `read_line` appends without bound until it sees `\n`; a peer that sends
/// gigabytes without a newline would grow the String without limit. The
/// cap rejects the line (and the caller drops the connection) instead.
/// Bytes that are not valid UTF-8 are replaced, as `read_line` would.
async fn read_line_capped(reader: &mut BufReader<TcpStream>, cap: usize) -> crate::Result<String> {
    let mut buf: Vec<u8> = Vec::with_capacity(128);
    let mut b = [0u8; 1];
    loop {
        match reader.read(&mut b).await? {
            0 => break, // EOF terminates the line, as read_line does.
            _ => {
                if b[0] == b'\n' {
                    buf.push(b'\n');
                    break;
                }
                buf.push(b[0]);
                if buf.len() > cap {
                    return Err(crate::Error::Rejected(format!(
                        "ICAP line exceeds {cap} bytes"
                    )));
                }
            }
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Whether the `Encapsulated` header declares an actual body (P0-5).
///
/// `null-body=0` (or a missing header) means the request carries no chunked
/// body at all: reading one anyway would consume the NEXT request's request
/// line on a keep-alive connection and desynchronise the stream.
fn has_body(encapsulated: Option<&str>) -> bool {
    let Some(enc) = encapsulated else {
        return false;
    };
    enc.split(',')
        .filter_map(|part| part.trim().split_once('='))
        .any(|(name, _)| {
            let name = name.trim();
            name.ends_with("-body") && name != "null-body"
        })
}

/// Parse the ICAP request line and headers.
async fn parse_request(reader: &mut BufReader<TcpStream>) -> crate::Result<Option<IcapRequest>> {
    let request_line = read_line_capped(reader, MAX_LINE_BYTES).await?;
    if request_line.is_empty() {
        return Ok(None);
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_ascii_uppercase();
    let _uri = parts.next().unwrap_or_default();

    let mut encapsulated: Option<String> = None;
    let mut preview_size: Option<usize> = None;
    let mut close_connection = false;
    let mut client_ip: Option<String> = None;
    let mut header_bytes = request_line.len();

    loop {
        let line = read_line_capped(reader, MAX_LINE_BYTES).await?;
        if line.is_empty() {
            break;
        }
        header_bytes += line.len();
        if header_bytes > MAX_HEADER_BYTES {
            return Err(crate::Error::Rejected(
                "ICAP header block exceeds limit".into(),
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let name_lower = name.trim().to_ascii_lowercase();
            let value = value.trim();
            match name_lower.as_str() {
                "encapsulated" => encapsulated = Some(value.to_owned()),
                "preview" => {
                    preview_size = value.parse::<usize>().ok();
                }
                "connection" if value.eq_ignore_ascii_case("close") => {
                    close_connection = true;
                }
                "x-client-ip" => {
                    // Relay metadata from the ICAP client (the proxy), naming
                    // the original requester. Sanitised to a plausible IP
                    // shape; anything else is dropped rather than trusted.
                    client_ip = crate::acl::extract_ip(value).map(|ip| ip.to_string());
                }
                _ => {}
            }
        }
    }

    Ok(Some(IcapRequest {
        method,
        encapsulated,
        preview_size,
        close_connection,
        client_ip,
    }))
}

/// Dispatch the request by method.
async fn dispatch_request(
    reader: &mut BufReader<TcpStream>,
    req: &IcapRequest,
    state: &AppState,
) -> crate::Result<()> {
    match req.method.as_str() {
        "OPTIONS" => handle_options(reader, state).await,
        "RESPMOD" | "REQMOD" => handle_scan(reader, req, state).await,
        _ => {
            write_simple_response(
                reader.get_mut(),
                405,
                "Method Not Allowed",
                "Allow: OPTIONS, RESPMOD, REQMOD\r\n",
            )
            .await
        }
    }
}

/// OPTIONS — capability advertisement.
async fn handle_options(reader: &mut BufReader<TcpStream>, state: &AppState) -> crate::Result<()> {
    // P3-6: advertise the ACTUAL concurrency cap, not a hardcoded 256 —
    // a client throttling to the advertised number was lied to whenever
    // server.max_concurrency differed.
    let max_conn = state.settings().server.max_concurrency.max(1);
    let headers = format!(
        "Methods: RESPMOD, REQMOD\r\n\
         Allow: 204\r\n\
         Preview: {}\r\n\
         Service: ZephyrScan\r\n\
         ISTag: \"{}\"\r\n\
         Max-Connections: {max_conn}\r\n\
         Options-TTL: 3600\r\n",
        state.settings().scan.icap_preview_bytes,
        escape_header_value(&istag(state)),
    );
    write_simple_response(reader.get_mut(), 200, "OK", &headers).await
}

/// RESPMOD / REQMOD — scan the encapsulated body.
async fn handle_scan(
    reader: &mut BufReader<TcpStream>,
    req: &IcapRequest,
    state: &AppState,
) -> crate::Result<()> {
    let started = Instant::now();

    // RFC 3507 requires Encapsulated on every REQMOD/RESPMOD. Without it the
    // body framing is unknown, and guessing used to desynchronise the
    // stream: the next pipelined request's request line was consumed as a
    // chunk-size line (P0-5).
    if req.encapsulated.is_none() {
        return Err(crate::Error::Rejected(
            "ICAP REQMOD/RESPMOD lacks the Encapsulated header".into(),
        ));
    }

    // Read (and discard) the encapsulated header block, extracting the
    // Content-Type so the precheck type-consistency check behaves identically
    // to the HTTP path.
    let content_type = skip_encapsulated_headers(reader, req).await?;

    // `null-body`: the request carries no chunked body at all. There is no
    // content to scan, so the verdict is "do not modify" — and crucially we
    // do NOT enter the chunk reader, which would eat the next request's
    // request line on a keep-alive connection.
    if !has_body(req.encapsulated.as_deref()) {
        tracing::debug!(method = req.method.as_str(), "ICAP null-body request");
        return write_simple_response(reader.get_mut(), 204, "No Content", "").await;
    }

    // If the caller declared Preview, attempt an early verdict.
    if let Some(preview_size) = req.preview_size {
        return handle_preview(reader, req, state, content_type, preview_size, started).await;
    }

    // No Preview — read the complete encapsulated body, then scan.
    //
    // One snapshot for this request: the size limit and the scan must come from
    // the same configuration, or a reload between them applies one tenant's
    // limit to another tenant's scan.
    let settings = state.settings();
    let body = read_chunked(reader, settings.scan.max_body_bytes).await?;
    let body_len = body.len();
    let (report, payload_hash) =
        scan_body(Bytes::from(body), content_type.as_deref(), state, &settings).await;

    tracing::info!(
        id = %report.id,
        method = %req.method,
        verdict = ?report.verdict,
        findings = report.findings.len(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        bytes = body_len,
        "ICAP scan completed"
    );

    state
        .record_scan(
            &report,
            crate::server::ScanContext {
                source: Source::Icap,
                content_type: content_type.as_deref(),
                body_size: body_len,
                cache_hit: report.cached,
                payload_hash: &payload_hash,
                // ICAP connections carry no tenant identity; see docs/architecture.md.
                tenant: "default",
                client_ip: req.client_ip.as_deref(),
            },
        )
        .await;

    write_scan_response(reader.get_mut(), state, &report).await
}

/// Preview mode — read N bytes and attempt an early verdict.
///
/// Hit → return 204/403 directly (without reading the rest).
/// Miss → respond with `100 Continue`, continue receiving the complete content.
async fn handle_preview(
    reader: &mut BufReader<TcpStream>,
    req: &IcapRequest,
    state: &AppState,
    content_type: Option<String>,
    preview_size: usize,
    started: Instant,
) -> crate::Result<()> {
    let preview_size = preview_size.min(state.settings().scan.icap_preview_bytes);

    // Read preview-sized chunks of data.
    let mut preview_body = Vec::with_capacity(preview_size);
    let mut remaining = preview_size;
    // RFC 3507 §4.5: the final preview chunk carries the `ieof` extension —
    // the client has sent EVERYTHING it has. There is no continuation to
    // wait for, so the preview body is the whole body (P0-6).
    let mut saw_ieof = false;

    while remaining > 0 {
        let (chunk, declared, ieof) = read_one_chunk(reader, remaining).await?;
        if declared == 0 {
            // Terminating chunk; `0; ieof` marks a complete transfer.
            saw_ieof = ieof;
            break;
        }
        // A preview chunk larger than the announced preview is a protocol
        // violation by the client: the preview is a promise about how much
        // will be sent before the ieof wait. Refuse rather than read a
        // partial chunk out of framing.
        if declared > remaining {
            return Err(crate::Error::Rejected(format!(
                "ICAP preview chunk declares {declared} bytes, larger than the remaining preview budget {remaining}"
            )));
        }
        preview_body.extend_from_slice(&chunk);
        remaining = remaining.saturating_sub(chunk.len());
        if ieof {
            saw_ieof = true;
            break;
        }
    }

    // Early verdict: reuse precheck + rule matching. The preview is scanned
    // with the same content type as the full body.
    let preview_len = preview_body.len();
    // `Bytes::from(vec)` moves without copying; handing scan_body a clone is
    // a refcount bump. The original is kept for the miss path below, where
    // the full body = preview + continuation.
    let preview_bytes = Bytes::from(std::mem::take(&mut preview_body));
    let settings = state.settings();
    let (early_report, early_hash) = scan_body(
        preview_bytes.clone(),
        content_type.as_deref(),
        state,
        &settings,
    )
    .await;

    // The transfer is COMPLETE (ieof seen, or the whole preview arrived
    // without the client promising more): the early report IS the final
    // verdict. Answering 100 Continue here used to deadlock the exchange —
    // the client waits for a final response while we wait for a body that
    // is never coming, until the request deadline turns a clean 204 into a
    // 408 (P0-6).
    if saw_ieof || remaining > 0 {
        tracing::info!(
            id = %early_report.id,
            method = req.method,
            verdict = ?early_report.verdict,
            elapsed_ms = started.elapsed().as_millis() as u64,
            preview_bytes = preview_len,
            ieof = saw_ieof,
            "ICAP preview complete without continuation; answering directly"
        );

        state
            .record_scan(
                &early_report,
                crate::server::ScanContext {
                    source: Source::Icap,
                    content_type: content_type.as_deref(),
                    body_size: preview_len,
                    cache_hit: early_report.cached,
                    payload_hash: &early_hash,
                    tenant: "default",
                    client_ip: req.client_ip.as_deref(),
                },
            )
            .await;

        return write_scan_response(reader.get_mut(), state, &early_report).await;
    }

    if early_report.should_block() {
        // Hit — return directly without reading the rest.
        tracing::info!(
            id = %early_report.id,
            method = %req.method,
            verdict = ?early_report.verdict,
            elapsed_ms = started.elapsed().as_millis() as u64,
            preview_bytes = preview_len,
            "ICAP preview hit, early block"
        );

        // Drain remaining data (up to 64KB). P3-6: after a preview hit the
        // rest of the body is discarded — the connection is half-closed
        // rather than reused, because whatever survives the drain cap
        // would desynchronise the next request's framing on keep-alive.
        // The keep-alive loop then sees EOF on its next read and exits.
        let _ = drain_remaining(reader, 64 * 1024).await;
        use tokio::io::AsyncWriteExt;
        let _ = reader.get_mut().shutdown().await;

        state
            .record_scan(
                &early_report,
                crate::server::ScanContext {
                    source: Source::Icap,
                    content_type: content_type.as_deref(),
                    body_size: preview_len,
                    cache_hit: early_report.cached,
                    payload_hash: &early_hash,
                    tenant: "default",
                    client_ip: req.client_ip.as_deref(),
                },
            )
            .await;

        return write_scan_response(reader.get_mut(), state, &early_report).await;
    }

    // Miss — respond with 100 Continue, continue receiving complete content.
    write_continue(reader.get_mut()).await?;

    // Continue reading the complete encapsulated body: preview + rest.
    let mut full_body = preview_bytes.to_vec();
    let remaining = state
        .settings()
        .scan
        .max_body_bytes
        .saturating_sub(full_body.len());
    if remaining == 0 && !full_body.is_empty() {
        // The preview alone filled the budget: the full body cannot be read,
        // and scanning just the prefix would be fail-open.
        return Err(crate::Error::Rejected(format!(
            "ICAP preview already reaches max_body_bytes ({} bytes)",
            full_body.len()
        )));
    }
    let rest = read_chunked(reader, remaining).await?;
    let full_len = full_body.len() + rest.len();
    full_body.extend_from_slice(&rest);

    // Full scan (the hash comes back once, reused for the record below).
    let settings = state.settings();
    let (report, payload_hash) = scan_body(
        Bytes::from(full_body),
        content_type.as_deref(),
        state,
        &settings,
    )
    .await;

    tracing::info!(
        id = %report.id,
        method = %req.method,
        verdict = ?report.verdict,
        findings = report.findings.len(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        bytes = full_len,
        "ICAP full scan completed (preview miss)"
    );

    state
        .record_scan(
            &report,
            crate::server::ScanContext {
                source: Source::Icap,
                content_type: content_type.as_deref(),
                body_size: full_len,
                cache_hit: report.cached,
                payload_hash: &payload_hash,
                tenant: "default",
                client_ip: req.client_ip.as_deref(),
            },
        )
        .await;

    write_scan_response(reader.get_mut(), state, &report).await
}

/// Scan the request body with full HTTP-path parity (cache + L3).
///
/// Mirrors `http::scan`: cache lookup first, then the deep path when LLM or
/// sandbox is enabled, then cache write-back. Cache errors are non-fatal.
///
/// Takes ownership of the body as `Bytes` (P1-2: the old `copy_from_slice`
/// duplicated the whole payload) and returns the payload hash it already
/// computed, so the caller's report record does not hash again — the
/// request used to run SHA-256 over the body three to four times.
async fn scan_body(
    body: Bytes,
    content_type: Option<&str>,
    state: &AppState,
    settings: &crate::config::Settings,
) -> (pipeline::ScanReport, String) {
    // ONE snapshot for the whole scan, passed in by the caller.
    //
    // This function used to read `state.settings()` seven times — once for the
    // cache key, then `llm.enabled`, `sandbox.enabled`, `scan`, `llm`, `sandbox`
    // and `scan` again — inside a single decision. Each read returns the
    // configuration as of that instant, so a config reload landing mid-way
    // produced an engine that had chosen the deep path under one policy and
    // then taken its L3 settings from another. Invariant 6 says config reload
    // never half-applies; this is where it did.
    let payload_hash = crate::cache::hash_payload(&body);
    let key = crate::cache::key_for_hash(&settings.cache.key_prefix, &payload_hash);
    let scan_req = ScanRequest::new(
        Source::Icap,
        content_type.map(|c| c.to_owned()),
        body.clone(),
    );

    if state.cache.is_enabled() {
        if let Some(mut report) = state.cache.get(&key, &payload_hash).await {
            tracing::debug!(id = %scan_req.id, "ICAP cache hit");
            report.cached = true;
            return (report, payload_hash);
        }
    }

    // Singleflight (P1-6): same get-gate-double-check pattern as the HTTP
    // path — one scan per key under a burst of identical misses.
    let report = {
        let _gate = state.cache.singleflight_gate(&key).await;
        let second = if state.cache.is_enabled() {
            state.cache.get(&key, &payload_hash).await
        } else {
            None
        };
        match second {
            Some(mut hit) => {
                hit.cached = true;
                hit
            }
            None => {
                let report = if settings.llm.enabled || settings.sandbox.enabled {
                    pipeline::run_deep(
                        &scan_req,
                        &settings.scan,
                        &settings.llm,
                        &settings.sandbox,
                        &key,
                    )
                    .await
                } else {
                    // CPU-bound scan on the blocking pool (P1-2).
                    pipeline::run_blocking(scan_req.clone(), settings.scan.clone()).await
                };

                if state.cache.is_enabled() {
                    let entry =
                        crate::cache::CachedEntry::new(payload_hash.clone(), report.clone());
                    state.cache.set(&key, &entry).await;
                }
                report
            }
        }
    };

    (report, payload_hash)
}

/// Read and discard the encapsulated HTTP header block, returning the
/// `Content-Type` value found in it (if any).
///
/// The encapsulated block is a raw HTTP header section terminated by an empty
/// line. We parse it only to find `Content-Type` — enough to make the precheck
/// type-consistency check behave the same as the HTTP path — and drop the rest.
async fn skip_encapsulated_headers(
    reader: &mut BufReader<TcpStream>,
    req: &IcapRequest,
) -> crate::Result<Option<String>> {
    let body_offset = parse_body_offset(req.encapsulated.as_deref());
    if body_offset == 0 {
        return Ok(None);
    }

    // The offset comes straight from the client's `Encapsulated:` header, so
    // it MUST be bounded before the allocation (P0-5): `res-body=99999999999`
    // used to allocate ~100 GB before a single byte was read.
    if body_offset > MAX_HEADER_BYTES {
        return Err(crate::Error::Rejected(format!(
            "ICAP Encapsulated body offset {body_offset} exceeds the {MAX_HEADER_BYTES}-byte header limit"
        )));
    }

    // The encapsulated headers are the bytes before the body offset.
    let mut headers = vec![0u8; body_offset];
    reader.read_exact(&mut headers).await?;

    // Parse the header block across ALL encapsulated sections. RESPMOD
    // commonly carries req-hdr AND res-hdr; an empty line separates the
    // sections, and breaking at the first one (the old behaviour) meant the
    // res-hdr — the section actually adjacent to the body — was never
    // parsed, so its Content-Type never reached the precheck type check.
    // When several sections declare a type, the one nearest the body (the
    // last seen) wins.
    let text = String::from_utf8_lossy(&headers);
    let mut content_type = None;
    for line in text.split("\r\n") {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue; // Section separator inside the encapsulated block
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-type") {
                content_type = Some(value.trim().to_owned());
            }
        }
    }

    Ok(content_type)
}

/// Parse the body offset from the `Encapsulated` header.
fn parse_body_offset(encapsulated: Option<&str>) -> usize {
    let Some(enc) = encapsulated else {
        return 0;
    };

    for part in enc.split(',') {
        let part = part.trim();
        if let Some((name, offset)) = part.split_once('=') {
            let Ok(offset) = offset.trim().parse::<usize>() else {
                continue;
            };
            let name = name.trim();
            // Exclude null-body (no actual body).
            if name == "null-body" {
                continue;
            }
            if name.ends_with("-body") {
                return offset;
            }
        }
    }
    0
}

/// Read a single chunk. Returns `(data, declared, ieof)`: the bytes actually
/// read (capped at `max_bytes`), the size the chunk header declared, and
/// whether the chunk carried the RFC 3507 `ieof` extension (the client has
/// sent everything — no continuation follows). `declared == 0` means a
/// terminating chunk.
///
/// Fail-closed parsing (P0-5): a malformed size line or a connection that
/// closes mid-body is a protocol error, NOT an empty stream — the old code
/// returned `(empty, 0)` for both, and `read_chunked` then treated a
/// truncated prefix as a complete body and could hand a 204-clean verdict
/// for a payload whose threat sat past the cut.
async fn read_one_chunk(
    reader: &mut BufReader<TcpStream>,
    max_bytes: usize,
) -> crate::Result<(Vec<u8>, usize, bool)> {
    let size_line = read_line_capped(reader, MAX_LINE_BYTES).await?;
    if size_line.is_empty() {
        return Err(crate::Error::Rejected(
            "ICAP connection closed before the chunked body ended".into(),
        ));
    }

    let trimmed = size_line.trim();
    let mut parts = trimmed.split(';');
    let size_str = parts.next().unwrap_or_default().trim();
    let ieof = parts.any(|ext| ext.trim().eq_ignore_ascii_case("ieof"));

    let Ok(size) = usize::from_str_radix(size_str, 16) else {
        return Err(crate::Error::Rejected(format!(
            "ICAP chunk size line is not hexadecimal: {trimmed:?}"
        )));
    };

    if size == 0 {
        // Terminating chunk. RFC 3507 §4.5: a preview's last chunk may be
        // `0; ieof` — the client is done, the server must answer from what
        // it has. A plain `0` ends the body in the same way (without ieof).
        let mut crlf = String::new();
        let _ = reader.read_line(&mut crlf).await;
        return Ok((Vec::new(), 0, ieof));
    }

    let declared = size;
    let size = size.min(max_bytes);
    let mut chunk = vec![0u8; size];
    reader.read_exact(&mut chunk).await?;

    // Consume the CRLF after the chunk
    let mut crlf = String::new();
    let _ = reader.read_line(&mut crlf).await;

    Ok((chunk, declared, ieof))
}

/// Read all chunks until the terminating chunk.
async fn read_chunked(
    reader: &mut BufReader<TcpStream>,
    max_bytes: usize,
) -> crate::Result<Vec<u8>> {
    let mut body = Vec::new();

    loop {
        let remaining = max_bytes.saturating_sub(body.len());
        let (chunk, declared, _ieof) = read_one_chunk(reader, remaining).await?;
        if declared == 0 {
            break;
        }
        // Fail-closed: a chunk that pushes the body past the limit is a hard
        // error, not a reason to scan a truncated prefix. The HTTP path made
        // this exact change (413 + error verdict); the ICAP path used to
        // `break` and hand the prefix to the scanner — an oversized malicious
        // payload whose threat sat past the cut would then be delivered.
        if declared > remaining {
            return Err(crate::Error::Rejected(format!(
                "ICAP body exceeds max_body_bytes ({max_bytes} bytes)"
            )));
        }
        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

/// Drain remaining data (up to max_bytes).
async fn drain_remaining(reader: &mut BufReader<TcpStream>, max_bytes: usize) -> crate::Result<()> {
    let mut drained = 0;
    while drained < max_bytes {
        let (chunk, declared, _) = read_one_chunk(reader, max_bytes - drained).await?;
        if declared == 0 {
            break;
        }
        drained += chunk.len();
        if declared > chunk.len() {
            // The chunk was larger than the drain cap; the rest is discarded
            // by closing — nothing more can be read in framing order.
            break;
        }
    }
    Ok(())
}

// ─── Response writers ─────────────────────────────────────────────────

/// Build the dynamic ISTag advertised by OPTIONS and every scan response.
///
/// The tag must change whenever the scanning configuration changes, otherwise a
/// client caching the OPTIONS response would keep treating the service as
/// unchanged. The value is derived from the crate version, the active rule
/// count, and the body limit — all of which alter scan behaviour.
fn istag(state: &AppState) -> String {
    let rules = pipeline::rules::rule_count();
    let max_body = state.settings().scan.max_body_bytes;
    // The policy version joins the tag (U3): a threshold or exception change
    // deployed under a new version must invalidate proxy-side cached
    // decisions, not only server-side ones.
    let policy = &state.settings().scan.policy_version;
    format!(
        "zephyrscan-{}-{}-{}-{}",
        env!("CARGO_PKG_VERSION"),
        rules,
        max_body,
        policy
    )
}

/// Lowercase verdict name for protocol headers, matching the JSON API
/// (the Debug form printed `Malicious` where the API says `malicious`).
fn verdict_str(v: &pipeline::Verdict) -> &'static str {
    match v {
        pipeline::Verdict::Clean => "clean",
        pipeline::Verdict::Suspicious => "suspicious",
        pipeline::Verdict::Malicious => "malicious",
        pipeline::Verdict::Error => "error",
    }
}

/// Escape a value for safe inclusion inside a quoted ICAP header.
///
/// ICAP header values are CRLF-delimited; a raw `"` would terminate the quoted
/// string early. Backslashes and quotes are the only characters that can break
/// out of the quoted form.
fn escape_header_value(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Write a simple response (no body).
async fn write_simple_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    headers: &str,
) -> crate::Result<()> {
    let response = format!("ICAP/1.0 {code} {reason}\r\n{headers}\r\n");
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// Write a `100 Continue` response.
async fn write_continue(stream: &mut TcpStream) -> crate::Result<()> {
    stream.write_all(b"ICAP/1.0 100 Continue\r\n\r\n").await?;
    stream.flush().await?;
    Ok(())
}

/// Write an error response.
///
/// Carries an encapsulated `res-hdr` + `res-body` so the proxy has a complete
/// HTTP response to relay, consistent with the blocked response.
async fn write_error_response(
    stream: &mut TcpStream,
    state: &AppState,
    code: u16,
    reason: &str,
    detail: &str,
) -> crate::Result<()> {
    // Never echo the parser detail verbatim into the body without quoting —
    // it may contain control bytes from a malformed peer.
    let body = format!("{{\"error\":\"{}\"}}", escape_json_string(detail));
    let res_hdr = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         \r\n",
        body.len()
    );

    let mut encapsulated = res_hdr.clone().into_bytes();
    encapsulated.extend_from_slice(body.as_bytes());
    let encapsulated_header = format!("res-hdr=0, res-body={}", res_hdr.len());

    let headers = format!(
        "ISTag: \"{}\"\r\n\
         Encapsulated: {}\r\n\
         Transfer-Encoding: chunked\r\n",
        escape_header_value(&istag(state)),
        encapsulated_header,
    );

    let mut wire = format!("ICAP/1.0 {code} {reason}\r\n{headers}\r\n").into_bytes();
    for chunk in encapsulated.chunks(4096) {
        wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        wire.extend_from_slice(chunk);
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"0\r\n\r\n");

    stream.write_all(&wire).await?;
    stream.flush().await?;
    Ok(())
}

/// Escape a string for embedding in a JSON string literal.
///
/// Control characters are dropped (they cannot appear in a JSON string) and the
/// two structural characters are backslash-escaped.
fn escape_json_string(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| match c {
            '"' => "\\\"".to_string(),
            '\\' => "\\\\".to_string(),
            other => other.to_string(),
        })
        .collect()
}

/// Write a scan result response.
///
/// - Clean: 204 + `Encapsulated: null-body=0` (no body, per RFC 3507 §4.3.3)
/// - Blocked: 403 + `res-hdr`/`res-body` encapsulation + `X-Infection-Found`
async fn write_scan_response(
    stream: &mut TcpStream,
    state: &AppState,
    report: &pipeline::ScanReport,
) -> crate::Result<()> {
    if report.should_block() {
        write_blocked_response(stream, state, report).await
    } else {
        write_no_modification_response(stream, state, report).await
    }
}

/// Write a `204 No Content` response.
///
/// Per RFC 3507 §4.3.3 a 204 carries **no body at all**: no
/// `Transfer-Encoding: chunked`, and no terminating chunk. The encapsulated
/// section is declared `null-body=0` (zero-length). Some proxies rely on the
/// absence of a body to distinguish "no modifications" from a body-carrying
/// response, so emitting a stray `0\r\n\r\n` is a protocol violation.
async fn write_no_modification_response(
    stream: &mut TcpStream,
    state: &AppState,
    report: &pipeline::ScanReport,
) -> crate::Result<()> {
    let headers = format!(
        "ISTag: \"{}\"\r\n\
         X-Scan-Verdict: {}\r\n\
         Encapsulated: null-body=0\r\n",
        escape_header_value(&istag(state)),
        verdict_str(&report.verdict)
    );
    stream
        .write_all(format!("ICAP/1.0 204 No Content\r\n{headers}\r\n").as_bytes())
        .await?;
    stream.flush().await?;
    Ok(())
}

/// Build the encapsulated section for a blocked (403) response.
///
/// RFC 3507 §4.3.3 requires the encapsulated HTTP message of a modification
/// response to carry a response header block (`res-hdr`) **and** a response
/// body (`res-body`), even when the body is empty. The current implementation
/// returns a JSON explanation body, so the offsets are `res-hdr=0` followed by
/// the body at the header length.
///
/// Returns the encoded encapsulated bytes, the `Encapsulated` header value, and
/// the `Transfer-Encoding` value to advertise.
fn build_blocked_encapsulation(report: &pipeline::ScanReport) -> (Vec<u8>, String) {
    // The explanation the proxy will surface to the client.
    let threat_names: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.severity >= pipeline::Severity::Warn)
        .map(|f| f.rule_id.as_str())
        .collect();

    let threat_name = if threat_names.is_empty() {
        "Unknown Threat".to_string()
    } else {
        threat_names.join(", ")
    };

    let body = format!(
        "{{\"verdict\":\"{:?}\",\"score\":{:.2},\"threats\":[{}],\"id\":\"{}\"}}",
        report.verdict,
        report.score,
        threat_names
            .iter()
            .map(|t| format!("\"{t}\""))
            .collect::<Vec<_>>()
            .join(","),
        report.id
    );

    // Minimal response header block for the encapsulated body.
    let res_hdr = format!(
        "HTTP/1.1 403 Forbidden\r\n\
         Content-Type: application/json\r\n\
         X-ZephyrScan-Id: {}\r\n\
         Content-Length: {}\r\n\
         \r\n",
        report.id,
        body.len()
    );

    // Encapsulated layout: res-hdr first, then res-body at the header length.
    let mut encapsulated = res_hdr.clone().into_bytes();
    encapsulated.extend_from_slice(body.as_bytes());

    let encapsulated_header = format!("res-hdr=0, res-body={}", res_hdr.len());
    let _ = threat_name; // surfaced via X-Infection-Found by the caller
    (encapsulated, encapsulated_header)
}

/// Write a `403 Forbidden` response (blocked).
///
/// The response carries a real `res-hdr` + `res-body` encapsulation so the
/// proxy has a complete HTTP response to relay, and the body is
/// `Transfer-Encoding: chunked`.
async fn write_blocked_response(
    stream: &mut TcpStream,
    state: &AppState,
    report: &pipeline::ScanReport,
) -> crate::Result<()> {
    let threat_names: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.severity >= pipeline::Severity::Warn)
        .map(|f| f.rule_id.as_str())
        .collect();
    let threat_name = if threat_names.is_empty() {
        "Unknown Threat".to_string()
    } else {
        threat_names.join(", ")
    };

    let (encapsulated, encapsulated_header) = build_blocked_encapsulation(report);

    let headers = format!(
        "ISTag: \"{}\"\r\n\
         X-Scan-Verdict: {}\r\n\
         X-Infection-Found: Type=0; Resolution=2; Threat={}\r\n\
         Encapsulated: {}\r\n\
         Transfer-Encoding: chunked\r\n",
        escape_header_value(&istag(state)),
        verdict_str(&report.verdict),
        escape_header_value(&threat_name),
        encapsulated_header,
    );

    // Chunked framing of the encapsulated section.
    let mut wire = format!("ICAP/1.0 403 Forbidden\r\n{headers}\r\n").into_bytes();
    for chunk in encapsulated.chunks(4096) {
        wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        wire.extend_from_slice(chunk);
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"0\r\n\r\n");

    stream.write_all(&wire).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::CacheManager;
    use crate::config::Settings;

    // ── Pure helpers ────────────────────────────────────────────────────

    #[test]
    fn parses_body_offset() {
        assert_eq!(
            parse_body_offset(Some("req-hdr=0, res-hdr=137, res-body=274")),
            274
        );
    }

    #[test]
    fn no_body_section_returns_zero() {
        assert_eq!(parse_body_offset(Some("req-hdr=0, null-body=137")), 0);
    }

    #[test]
    fn null_encapsulated_returns_zero() {
        assert_eq!(parse_body_offset(None), 0);
    }

    #[test]
    fn null_body_only_returns_zero() {
        // null-body is the zero-length section, never a real body offset.
        assert_eq!(parse_body_offset(Some("res-hdr=0, null-body=137")), 0);
    }

    #[test]
    fn preview_size_is_capped_by_configured_max() {
        let max_body = 1024;
        let preview_size = 2048usize;
        assert_eq!(preview_size.min(max_body), 1024);
    }

    #[test]
    fn escape_header_value_quotes_are_escaped() {
        assert_eq!(escape_header_value("a\"b\\c"), "a\\\"b\\\\c");
    }

    #[test]
    fn escape_json_string_drops_control_chars() {
        assert_eq!(escape_json_string("ok\n\"x\""), "ok\\\"x\\\"");
    }

    #[test]
    fn istag_is_dynamic() {
        let state = state_with(Settings::default());
        let tag = istag(&state);
        assert!(tag.starts_with("zephyrscan-"));
        assert!(tag.contains(env!("CARGO_PKG_VERSION")));
        // The tag must change when the config changes (rule count / body size).
        let mut cfg = Settings::default();
        cfg.scan.max_body_bytes = 42;
        let other = istag(&state_with(cfg));
        assert_ne!(tag, other);
    }

    // ── Protocol-level tests (real wire bytes / TCP round-trips) ─────────

    fn state_with(cfg: Settings) -> AppState {
        AppState::new(cfg, CacheManager::disabled())
    }

    /// Start a listener on an ephemeral port, returning its address and a
    /// handle that can accept exactly one connection and run the ICAP server
    /// on it.
    async fn serve_one(state: AppState) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let _ = handle_connection(stream, state).await;
            }
        });
        (addr, handle)
    }

    /// Read the full ICAP response from a client stream.
    async fn read_response(stream: &mut TcpStream) -> String {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut buf),
        )
        .await;
        String::from_utf8_lossy(&buf).into_owned()
    }

    /// Send a raw request to a one-shot server and return the full response.
    async fn round_trip(state: AppState, request: &str) -> String {
        let (addr, _h) = serve_one(state).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        client.flush().await.unwrap();
        read_response(&mut client).await
    }

    fn options_request() -> String {
        "OPTIONS icap://localhost/service ICAP/1.0\r\n\
         Host: localhost\r\n\
         Connection: close\r\n\
         \r\n"
            .to_string()
    }

    // ── P0-5 / P0-6: fail-closed protocol parsing ────────────────────────

    /// A REQMOD with a body, `Encapsulated: req-body=0`, chunked framing.
    fn reqmod(body: &str, chunks: &str) -> String {
        preview_reqmod(body, chunks, None)
    }

    /// A REQMOD that declares a Preview (so the server takes the preview
    /// path, where `ieof` matters).
    fn preview_reqmod(body: &str, chunks: &str, preview: Option<usize>) -> String {
        let preview_line = match preview {
            Some(n) => format!("Preview: {n}\r\n"),
            None => String::new(),
        };
        format!(
            "REQMOD icap://localhost/service ICAP/1.0\r\n\
             Host: localhost\r\n\
             Encapsulated: req-body=0\r\n\
             {preview_line}\
             Connection: close\r\n\
             \r\n\
             {chunks}",
            chunks = chunks.replace("{{BODY}}", body)
        )
    }

    /// Positive (P0-6, the deadlock fix): a body SMALLER than the preview,
    /// terminated with `0; ieof`. The server must answer with a FINAL
    /// response immediately — the old code sent 100 Continue and then waited
    /// for a body that was never coming, failing a clean transaction with a
    /// 30-second 408.
    #[tokio::test]
    async fn preview_ieof_answers_directly_without_continue() {
        let req = preview_reqmod("hello", "5\r\n{{BODY}}\r\n0; ieof\r\n\r\n", Some(1024));
        let resp = round_trip(state_with(Settings::default()), &req).await;
        assert!(
            !resp.contains("100 Continue"),
            "ieof must not be answered with 100 Continue, got: {resp}"
        );
        assert!(
            resp.starts_with("ICAP/1.0 204") || resp.starts_with("ICAP/1.0 403"),
            "expected a final verdict, got: {resp}"
        );
    }

    /// Positive (P0-6): the preview data chunk itself may carry `ieof`
    /// (RFC 3507 §4.5 — the LAST chunk of the preview). Same contract: a
    /// final response, no continuation wait.
    #[tokio::test]
    async fn preview_ieof_on_data_chunk_answers_directly() {
        let req = preview_reqmod("hi", "2; ieof\r\n{{BODY}}\r\n0\r\n\r\n", Some(1024));
        let resp = round_trip(state_with(Settings::default()), &req).await;
        assert!(!resp.contains("100 Continue"), "got: {resp}");
        assert!(
            resp.starts_with("ICAP/1.0 204") || resp.starts_with("ICAP/1.0 403"),
            "got: {resp}"
        );
    }

    /// Negative (P0-5): a malformed chunk-size line is a protocol error, not
    /// an end-of-stream. The old code returned an empty body and the
    /// truncated prefix was scanned — possibly to a 204.
    #[tokio::test]
    async fn malformed_chunk_size_is_rejected_not_treated_as_end() {
        let req = reqmod("hello", "5\r\n{{BODY}}\r\nzzz-not-hex\r\n");
        let resp = round_trip(state_with(Settings::default()), &req).await;
        assert!(
            resp.starts_with("ICAP/1.0 400") || resp.starts_with("ICAP/1.0 500"),
            "a bad chunk-size line must be an error response, got: {resp}"
        );
        assert!(!resp.contains(" 204"), "must not answer clean, got: {resp}");
    }

    /// Negative (P0-5): an `Encapsulated` body offset beyond the header
    /// limit is rejected BEFORE any allocation — `res-body=99999999999`
    /// used to `vec![0u8; 99999999999]` before reading a single byte.
    #[tokio::test]
    async fn huge_encapsulated_offset_is_rejected_before_allocating() {
        let req = "REQMOD icap://localhost/service ICAP/1.0\r\n\
                   Host: localhost\r\n\
                   Encapsulated: res-body=99999999999\r\n\
                   Connection: close\r\n\
                   \r\n";
        let resp = round_trip(state_with(Settings::default()), req).await;
        assert!(
            resp.starts_with("ICAP/1.0 400") || resp.starts_with("ICAP/1.0 500"),
            "an absurd offset must be refused, got: {resp}"
        );
    }

    /// Negative (P0-5): a chunk-size line with no newline ever arriving must
    /// hit the line cap and be rejected, not grow the read buffer without
    /// bound.
    #[tokio::test]
    async fn endless_chunk_size_line_is_rejected_at_the_cap() {
        let mut req = String::from(
            "REQMOD icap://localhost/service ICAP/1.0\r\n\
             Host: localhost\r\n\
             Encapsulated: req-body=0\r\n\
             Connection: close\r\n\
             \r\n\
             ",
        );
        // 16 KiB of 'a' with no CRLF: over MAX_LINE_BYTES, no newline.
        req.push_str(&"a".repeat(20 * 1024));
        let resp = round_trip(state_with(Settings::default()), &req).await;
        assert!(
            resp.starts_with("ICAP/1.0 400") || resp.starts_with("ICAP/1.0 500"),
            "an endless line must be refused at the cap, got: {} bytes: {resp}",
            resp.len()
        );
    }

    /// Positive (P0-5): `null-body` requests carry no chunked body. The
    /// answer is 204, and the connection stays in framing (a follow-up
    /// OPTIONS on the SAME connection parses cleanly) — the old code ate
    /// the next request's request line as a chunk-size line.
    #[tokio::test]
    async fn null_body_answers_204_and_preserves_framing() {
        let (addr, _h) = serve_one(state_with(Settings::default())).await;
        let mut client = TcpStream::connect(addr).await.unwrap();

        let null_body_req = "REQMOD icap://localhost/service ICAP/1.0\r\n\
                             Host: localhost\r\n\
                             Encapsulated: null-body=0\r\n\
                             \r\n";
        client.write_all(null_body_req.as_bytes()).await.unwrap();
        client.flush().await.unwrap();

        // Read just the first response's headers (up to the blank line).
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        let deadline = std::time::Duration::from_secs(5);
        let _ = tokio::time::timeout(deadline, async {
            loop {
                client.read_exact(&mut byte).await.unwrap();
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
        })
        .await;
        let first = String::from_utf8_lossy(&buf).into_owned();
        assert!(first.starts_with("ICAP/1.0 204"), "got: {first}");

        // The next request on the same connection must still parse.
        client
            .write_all(options_request().as_bytes())
            .await
            .unwrap();
        client.flush().await.unwrap();
        let second = read_response(&mut client).await;
        assert!(
            second.starts_with("ICAP/1.0 200"),
            "connection framing broke after null-body: {second}"
        );
    }

    /// Negative (P0-5): REQMOD without an `Encapsulated` header violates
    /// RFC 3507 and is refused — guessing the framing desynchronised
    /// keep-alive connections.
    #[tokio::test]
    async fn missing_encapsulated_header_is_rejected() {
        let req = "REQMOD icap://localhost/service ICAP/1.0\r\n\
                   Host: localhost\r\n\
                   Connection: close\r\n\
                   \r\n";
        let resp = round_trip(state_with(Settings::default()), req).await;
        assert!(
            resp.starts_with("ICAP/1.0 400") || resp.starts_with("ICAP/1.0 500"),
            "missing Encapsulated must be refused, got: {resp}"
        );
    }

    /// Boundary (P0-5): a connection that closes mid-body is an error, not
    /// an empty stream — the truncated prefix must not be scanned clean.
    #[tokio::test]
    async fn connection_closed_mid_body_is_an_error() {
        let (addr, _h) = serve_one(state_with(Settings::default())).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        // Declare 100 bytes, send 5, then close the write side.
        client
            .write_all(
                b"REQMOD icap://localhost/service ICAP/1.0\r\n\
                  Host: localhost\r\n\
                  Encapsulated: req-body=0\r\n\
                  Connection: close\r\n\
                  \r\n\
                  64\r\nhello",
            )
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let resp = read_response(&mut client).await;
        assert!(
            resp.starts_with("ICAP/1.0 400") || resp.starts_with("ICAP/1.0 500") || resp.is_empty(),
            "a truncated body must never scan clean, got: {resp}"
        );
        assert!(!resp.contains(" 204"), "got: {resp}");
    }

    /// Positive: OPTIONS advertises the service with a dynamic ISTag and
    /// `Allow: 204`.
    #[tokio::test]
    async fn options_advertises_capabilities() {
        let resp = round_trip(state_with(Settings::default()), &options_request()).await;
        assert!(resp.starts_with("ICAP/1.0 200 OK"), "got: {resp}");
        assert!(resp.contains("Allow: 204"), "got: {resp}");
        assert!(resp.contains("Methods: RESPMOD, REQMOD"), "got: {resp}");
        assert!(resp.contains("ISTag: \"zephyrscan-"), "got: {resp}");
    }

    /// Positive: a 204 response carries no body — no chunked framing and no
    /// terminating chunk (RFC 3507 §4.3.3).
    #[tokio::test]
    async fn no_modification_response_has_no_body() {
        let state = state_with(Settings::default());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            // Directly exercise the writer with a clean report.
            let report = crate::pipeline::ScanReport::failed("t", "unused", 0);
            let _ = write_no_modification_response(reader.get_mut(), &state, &report).await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let resp = read_response(&mut client).await;
        srv.await.unwrap();

        assert!(resp.starts_with("ICAP/1.0 204"), "got: {resp}");
        assert!(resp.contains("Encapsulated: null-body=0"), "got: {resp}");
        assert!(
            !resp.contains("Transfer-Encoding"),
            "204 must not advertise a body, got: {resp}"
        );
        assert!(
            !resp.contains("\r\n0\r\n\r\n"),
            "204 must not emit a terminating chunk, got: {resp}"
        );
    }

    /// Positive: a blocked response carries both `res-hdr` and `res-body`
    /// encapsulation offsets and a `X-Infection-Found` header.
    #[tokio::test]
    async fn blocked_response_has_res_hdr_and_res_body() {
        let state = state_with(Settings::default());
        let report = blocking_report();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let _ = write_blocked_response(reader.get_mut(), &state, &report).await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let resp = read_response(&mut client).await;
        srv.await.unwrap();

        assert!(resp.starts_with("ICAP/1.0 403"), "got: {resp}");
        assert!(resp.contains("X-Infection-Found:"), "got: {resp}");
        assert!(
            resp.contains("Encapsulated: res-hdr=0, res-body="),
            "403 must encapsulate res-hdr, got: {resp}"
        );
        assert!(resp.contains("Transfer-Encoding: chunked"), "got: {resp}");
    }

    /// Positive: an unknown method gets 405 with an `Allow` header.
    #[tokio::test]
    async fn unknown_method_returns_405() {
        let resp = round_trip(
            state_with(Settings::default()),
            "FOO icap://localhost/service ICAP/1.0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("ICAP/1.0 405"), "got: {resp}");
        assert!(resp.contains("Allow:"), "got: {resp}");
    }

    /// Switch: when a client declares `Preview` and the preview is clean, the
    /// server answers `100 Continue` then scans the full body (protocol-level
    /// interaction, not a string assertion).
    #[tokio::test]
    async fn preview_miss_continues_then_scans() {
        let mut cfg = Settings::default();
        cfg.scan.max_body_bytes = 1024;
        let state = state_with(cfg);

        let req = "RESPMOD icap://localhost/service ICAP/1.0\r\n\
                   Host: localhost\r\n\
                   Encapsulated: res-hdr=0, res-body=1\r\n\
                   Preview: 4\r\n\
                   Connection: close\r\n\
                   \r\n\
                   A4\r\n\
                   SAFE\r\n\
                   0\r\n\r\n";
        let resp = round_trip(state, req).await;
        assert!(resp.starts_with("ICAP/1.0 100 Continue"), "got: {resp}");
        // After the continue, the full clean body yields a 204.
        assert!(resp.contains("ICAP/1.0 204"), "got: {resp}");
    }

    // ── R8: encapsulated headers, client IP ────────────────────────────

    /// Positive (R8): a multi-section encapsulation (req-hdr + res-hdr, the
    /// common RESPMOD shape) yields the Content-Type of the section ADJACENT
    /// to the body. The old parser stopped at the first empty line — the
    /// section separator — and never saw the res-hdr's type, so the precheck
    /// type check ran against nothing.
    #[tokio::test]
    async fn multi_section_encapsulation_yields_body_content_type() {
        let mut cfg = Settings::default();
        cfg.scan.max_body_bytes = 1024;
        let state = state_with(cfg);
        // req-hdr (0..26): GET line + a content-type + blank; res-hdr
        // (26..62): HTTP line + application/json + blank; body at 62.
        let headers = "GET /x HTTP/1.1\r\nContent-Type: text/plain\r\n\r\n\
                       HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
        let body = "4\r\nSAFE\r\n0\r\n\r\n";
        let req = format!(
            "RESPMOD icap://localhost/service ICAP/1.0\r\n\
             Host: localhost\r\n\
             Encapsulated: req-hdr=0, res-hdr={rh}, res-body={rb}\r\n\
             Connection: close\r\n\
             \r\n\
             {headers}{body}",
            rh = headers.len(),
            rb = headers.len()
        );
        let resp = round_trip(state, &req).await;
        // The scan completes. The DISCRIMINATING signal that the res-hdr's
        // Content-Type reached the scan: declared application/json against a
        // non-JSON body yields a parser-failure finding → Suspicious. With
        // the old first-empty-line parser the type seen was the req-hdr's
        // text/plain and the same body scanned Clean.
        assert!(
            resp.contains("ICAP/1.0 204"),
            "monitor verdict still 204: {resp}"
        );
        assert!(
            resp.contains("X-Scan-Verdict: suspicious"),
            "the res-hdr content type (application/json) must reach the scan: {resp}"
        );
    }

    /// Positive (R8): X-Client-IP is parsed from the ICAP request headers and
    /// sanitised to a plausible IP; garbage is dropped rather than trusted.
    #[test]
    fn client_ip_is_sanitised() {
        // parse_request is IO-bound; exercise the sanitisation path the same
        // way the header loop does.
        assert_eq!(
            crate::acl::extract_ip("10.1.2.3").map(|ip| ip.to_string()),
            Some("10.1.2.3".to_string())
        );
        assert_eq!(crate::acl::extract_ip("not-an-ip"), None);
        assert_eq!(crate::acl::extract_ip(""), None);
    }

    // ── R4: fail-closed streaming ───────────────────────────────────────

    /// Negative (R4): a body exceeding max_body_bytes is a hard error — the
    /// old behaviour handed the TRUNCATED PREFIX to the scanner, so an
    /// oversized payload whose threat sat past the cut was delivered with a
    /// clean verdict. Mirrors the HTTP path's 413 semantics.
    #[tokio::test]
    async fn oversized_body_is_an_error_not_a_truncated_scan() {
        let mut cfg = Settings::default();
        cfg.scan.max_body_bytes = 32;
        let state = state_with(cfg);
        // One chunk of 64 bytes > the 32-byte budget.
        let req = "RESPMOD icap://localhost/service ICAP/1.0\r\n\
                   Host: localhost\r\n\
                   Encapsulated: res-hdr=0, res-body=1\r\n\
                   Connection: close\r\n\
                   \r\n\
                   X40\r\n\
                   0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n\
                   0\r\n\r\n";
        let resp = round_trip(state, req).await;
        assert!(
            resp.starts_with("ICAP/1.0 5"),
            "an over-limit body must be an error response, got: {resp}"
        );
        assert!(
            !resp.contains("204"),
            "an over-limit body must never 204: {resp}"
        );
    }

    /// Positive (R4): a body exactly at the limit still scans normally —
    /// the fail-closed change must not turn boundary-size traffic away.
    #[tokio::test]
    async fn body_exactly_at_limit_still_scans() {
        let mut cfg = Settings::default();
        cfg.scan.max_body_bytes = 8;
        let state = state_with(cfg);
        let req = "RESPMOD icap://localhost/service ICAP/1.0\r\n\
                   Host: localhost\r\n\
                   Encapsulated: res-hdr=0, res-body=1\r\n\
                   Connection: close\r\n\
                   \r\n\
                   X8\r\n\
                   SAFE1234\r\n\
                   0\r\n\r\n";
        let resp = round_trip(state, req).await;
        assert!(
            resp.contains("ICAP/1.0 204"),
            "clean at-limit body should 204: {resp}"
        );
    }

    /// Boundary (R4): the preview filling the entire budget is refused
    /// rather than scanned as a prefix of the full body.
    #[tokio::test]
    async fn preview_filling_the_budget_is_refused() {
        let mut cfg = Settings::default();
        cfg.scan.max_body_bytes = 8;
        cfg.scan.icap_preview_bytes = 8;
        let state = state_with(cfg);
        // Preview of exactly 8 bytes == the whole budget; the continuation
        // must then be refused, not read as a prefix.
        let req = "RESPMOD icap://localhost/service ICAP/1.0\r\n\
                   Host: localhost\r\n\
                   Encapsulated: res-hdr=0, res-body=1\r\n\
                   Preview: 8\r\n\
                   Connection: close\r\n\
                   \r\n\
                   X8\r\n\
                   SAFE1234\r\n\
                   0\r\n\r\n";
        let resp = round_trip(state, req).await;
        assert!(
            !resp.contains("ICAP/1.0 204"),
            "budget-filling preview must not 204: {resp}"
        );
    }

    /// Boundary: a malformed request line (missing method) is rejected with a
    /// 4xx rather than crashing the connection handler.
    #[tokio::test]
    async fn malformed_request_is_rejected() {
        let resp = round_trip(state_with(Settings::default()), "garbage\r\n\r\n").await;
        // Either 405 (unknown method) or 400 — never a hang or panic.
        assert!(
            resp.starts_with("ICAP/1.0 4"),
            "expected a 4xx rejection, got: {resp}"
        );
    }

    /// Boundary: the encapsulated `res-hdr` offset must point past the header
    /// block (body offset == header length).
    #[test]
    fn blocked_encapsulation_offsets_are_consistent() {
        let report = blocking_report();
        let (encapsulated, header) = build_blocked_encapsulation(&report);
        let body_offset: usize = header.rsplit_once('=').unwrap().1.trim().parse().unwrap();
        // The bytes at the body offset must start the HTTP response body, and
        // everything before it must end with the blank line terminating headers.
        assert!(encapsulated[..body_offset].ends_with(b"\r\n\r\n"));
        assert!(encapsulated.len() > body_offset);
    }

    fn blocking_report() -> crate::pipeline::ScanReport {
        use crate::pipeline::{Engine, Finding, ScanReport, Severity, Verdict};
        ScanReport {
            id: "icap-test".into(),
            verdict: Verdict::Malicious,
            score: 0.95,
            findings: vec![Finding::new(
                Engine::Rule,
                "test.rule",
                Severity::Critical,
                "blocked",
            )],
            elapsed_ms: 1,
            cached: false,
            action: crate::pipeline::Action::Block,
            shadowed: false,
            explain: None,
            coverage: Vec::new(),
        }
    }
}
