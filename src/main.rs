//! ZephyrScan entry point.
//!
//! Supports two modes:
//!
//! * **Server mode** (default): start HTTP and ICAP listeners.
//! * **Report mode**: `zephyr-scan report` — CLI scan statistics.
//!
//! Both listeners share a single [`AppState`], so config and result cache
//! are process-wide.

mod startup;

use std::future::IntoFuture;
use std::path::PathBuf;

use zephyr_scan::config::Settings;
use zephyr_scan::server::{http, icap, AppState};
use zephyr_scan::{util, Result};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // Report mode
    if args.first().map(|s| s.as_str()) == Some("report") {
        return run_report(&args[1..]).await;
    }

    // Server mode
    let config_path = parse_config_path();

    // Install a logging subscriber BEFORE reading the config file.
    //
    // The config loader has things to say about the config — most importantly
    // that a file it was told to include does not exist. Emitting those before
    // any subscriber is installed means they are silently discarded, which
    // defeats the point of warning at all.
    //
    // This first subscriber is deliberately minimal, and is NOT replaced
    // afterwards: `logger::init` uses `try_init` and discards the error, so
    // whichever call installs first wins. The configured `[logging]` section is
    // therefore applied once, below, by `init` — the early warnings from
    // config loading are emitted to stderr directly instead, so they survive
    // regardless of where the real log output is directed.
    let missing_includes = zephyr_scan::config::Settings::missing_includes(config_path.as_deref());

    let settings = Settings::load(config_path.as_deref())?;

    util::logger::init(&settings.logging);

    // Report missing includes through the real subscriber now that it exists,
    // so the warning lands in the configured log destination (stdout, file or
    // both) rather than only on stderr.
    for missing in &missing_includes {
        tracing::warn!(
            include = %missing.include,
            path = %missing.path.display(),
            "included config file not found; its section will use built-in defaults"
        );
    }

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        config = ?config_path,
        rules_enabled = settings.scan.rules_enabled,
        ai_enabled = settings.scan.ai_enabled,
        cache_enabled = settings.cache.enabled,
        "starting zephyr-scan"
    );

    // Detection components and process-wide settings, in the order they must
    // happen: the audit key and observe mode before anything that audits or
    // scans, then each engine in turn. See `startup::components`.
    startup::components::init_process_globals(&settings);

    // Build multi-level cache. Redis is L1; persistence is L2.
    let cache = startup::state::build_cache(&settings).await;

    // Rules, IOC, AI, sandbox and the distribution channels. Each is a no-op
    // when disabled, and each logs exactly what the inline version logged.
    startup::components::init_rules(&settings, spawn_rules_hot_reload_task)?;
    startup::components::init_ioc(&settings);
    startup::components::init_ai(&settings)?;
    startup::components::init_sandbox(&settings)?;
    startup::components::init_distribution(&settings);

    // The shared state every handler reads: task store, config hot-reload and
    // the report store. See `startup::state`.
    let mut state = AppState::new(settings.clone(), cache);
    let task_store = startup::state::build_task_store(&settings).await?;
    state = state.with_task_store(task_store);
    startup::state::install_config_reload(&state, &settings, config_path.clone());
    let state = startup::state::attach_report_store(state, &settings).await;

    // Long-running tasks: SIEM export, the SLO log line, the sandbox poller and
    // the two retention sweeps. See `startup::background`.
    let background = startup::background::start_siem_and_slo(&settings);
    startup::background::start_sandbox_poller(&state, &settings);
    startup::background::start_retention_sweeps(&state, &settings);

    // ICAP runs as a background task; if it dies the process keeps serving
    // HTTP but the failure is logged loudly. It is given a shutdown channel so
    // in-flight ICAP scans finish rather than being cut off mid-response.
    //
    // The ICAP listener is always plaintext — see `server::tls`. When the
    // operator has asked for TLS on the HTTP API, that asymmetry is worth one
    // loud line rather than being left for them to discover in a packet capture.
    if settings.tls.enabled {
        tracing::warn!(
            addr = %settings.server.icap_addr,
            "ICAP listener is plaintext even though tls.enabled is true; ICAP clients \
             (Squid and similar) do not generally speak icaps, so terminate TLS for ICAP \
             in a sidecar or on a trusted network segment"
        );
    }
    let (icap_shutdown_tx, icap_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let icap_addr = settings.server.icap_addr.clone();
    let icap_state = state.clone();
    let icap_task = tokio::spawn(async move {
        if let Err(err) = icap::serve_with_shutdown(&icap_addr, icap_state, async move {
            let _ = icap_shutdown_rx.await;
        })
        .await
        {
            tracing::error!(error = %err, "ICAP server exited");
        }
    });

    // HTTP API.
    let listener = tokio::net::TcpListener::bind(&settings.server.http_addr).await?;
    let lifecycle = util::lifecycle::global();

    // Inbound TLS. Loaded BEFORE the listener is declared ready, and fatally:
    // if `tls.enabled` is true and the certificate cannot be read, the process
    // must not come up serving plaintext. An operator who set that switch asked
    // for an encrypted listener, and quietly handing them an unencrypted one is
    // the exact failure the switch exists to prevent — invisible, too, because
    // every existing client would keep working.
    let tls_acceptor = if settings.tls.enabled {
        let (acceptor, loaded) = match zephyr_scan::server::tls::TlsAcceptor::from_config(
            &settings.tls,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                tracing::error!(
                    error = %err,
                    cert = %settings.tls.cert_path.display(),
                    key = %settings.tls.key_path.display(),
                    "TLS is enabled but its certificate material could not be loaded; refusing to \
                     start rather than serving plaintext"
                );
                return Err(zephyr_scan::Error::Other(anyhow::anyhow!(
                    "tls.enabled is true but the TLS configuration could not be loaded: {err}"
                )));
            }
        };
        tracing::info!(
            addr = %settings.server.http_addr,
            chain_len = loaded.chain_len,
            client_cas = loaded.client_cas,
            mutual = loaded.mutual,
            require_tls13 = settings.tls.require_tls13,
            handshake_timeout_ms = settings.tls.handshake_timeout_ms,
            "HTTPS listener bound"
        );
        Some(acceptor)
    } else {
        tracing::info!(addr = %settings.server.http_addr, "HTTP listener bound (plaintext)");
        None
    };

    let app = http::router(state.clone());

    // Everything is bound and configured — this instance can take traffic.
    lifecycle.mark_ready();
    tracing::info!("zephyr-scan ready");

    // The shutdown future drives the whole rolling-upgrade sequence rather
    // than simply resolving axum's graceful shutdown.
    let drain_delay = std::time::Duration::from_millis(settings.server.shutdown_drain_delay_ms);
    let grace = std::time::Duration::from_millis(settings.server.shutdown_grace_ms);

    // Resolve the shutdown future exactly once, from a task that owns the
    // signal and the drain delay.
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    {
        let lifecycle = lifecycle.clone();
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;

            // 1. Stop advertising readiness. /ready now returns 503, so the
            //    load balancer starts taking this instance out of the pool.
            if lifecycle.begin_drain() {
                tracing::info!("draining: readiness withdrawn, finishing in-flight requests");
            }

            // 2. Keep serving while the balancer notices. Endpoint removal is
            //    asynchronous; closing the listener immediately would mean
            //    requests still arriving at a socket nobody accepts on.
            if !drain_delay.is_zero() {
                tracing::info!(
                    drain_delay_ms = drain_delay.as_millis() as u64,
                    "serving while the load balancer drains this instance"
                );
                tokio::time::sleep(drain_delay).await;
            }

            // 3. Signal axum to stop accepting and drain in-flight requests.
            let _ = shutdown_tx.send(());
        });
    }

    // The plaintext and TLS listeners need different servers — `axum::serve`
    // versus the hand-written TLS accept loop — but they must share the drain
    // sequence exactly, so both are turned into one future here and everything
    // below is common. `Box::pin` is what lets the two arms have different
    // concrete types.
    let serve_future: std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>,
    > = match tls_acceptor {
        Some(acceptor) => Box::pin(zephyr_scan::server::tls::serve_tls(
            listener,
            acceptor,
            app,
            state,
            async move {
                let _ = shutdown_rx.await;
            },
        )),
        None => Box::pin(
            // ConnectInfo: the ACL must judge the SOCKET peer address, not a
            // client-supplied X-Forwarded-For (P0-2). Without this wrapper
            // the middleware has no peer to read and would have to trust the
            // header — or skip the check, which was the old bypass.
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .into_future(),
        ),
    };
    let mut serve = serve_future;

    // 4. Bound the drain so one stuck scan cannot hang the process until the
    //    orchestrator sends SIGKILL.
    //
    //    The grace clock must start when the DRAIN starts, not when the server
    //    starts. Wrapping `serve` in `tokio::time::timeout(grace, …)` looks
    //    equivalent but is not: the timer is armed on first poll, i.e. at
    //    startup, so any process alive for longer than `grace` — which is every
    //    real deployment — would hit the "grace period expired" branch on a
    //    perfectly normal shutdown, with a message about abandoned requests
    //    that never existed. So the timer is armed here, only once the drain
    //    has actually begun.
    let serve_result = if grace.is_zero() {
        serve.await
    } else {
        tokio::select! {
            result = &mut serve => result,
            _ = lifecycle.wait_for_drain() => {
                match tokio::time::timeout(grace, &mut serve).await {
                    Ok(result) => result,
                    Err(_) => {
                        // Report what was actually abandoned. Warning about
                        // "requests still in flight" when the count is zero
                        // trains operators to ignore this line, and the count is
                        // the point of logging it — it is what tells you whether
                        // the grace period is too short for your slowest scan.
                        let abandoned = lifecycle.in_flight();
                        if abandoned > 0 {
                            tracing::warn!(
                                grace_ms = grace.as_millis() as u64,
                                abandoned,
                                "HTTP grace period expired; abandoning requests still in flight"
                            );
                        } else {
                            tracing::info!(
                                grace_ms = grace.as_millis() as u64,
                                "HTTP listener did not close within the grace period, but nothing was in flight"
                            );
                        }
                        Ok(())
                    }
                }
            }
        }
    };
    serve_result?;

    // 4. Drain ICAP: stop accepting, wait for in-flight connections.
    let _ = icap_shutdown_tx.send(());
    match tokio::time::timeout(grace.max(std::time::Duration::from_millis(1)), icap_task).await {
        Ok(_) => tracing::info!("ICAP listener stopped"),
        Err(_) => tracing::warn!("ICAP listener did not stop within the grace period"),
    }

    // 5. Drain the SIEM queue (P3-5): queued export events get their send
    // before the process exits — bounded, so an unreachable collector
    // cannot hang the shutdown.
    let _ = background.siem_shutdown.send(());
    if let Some(task) = background.siem_task {
        match tokio::time::timeout(std::time::Duration::from_secs(5), task).await {
            Ok(_) => tracing::info!("SIEM export drained"),
            Err(_) => tracing::warn!("SIEM export drain exceeded its deadline; exiting"),
        }
    }

    lifecycle.mark_stopped();
    tracing::info!("zephyr-scan stopped");
    Ok(())
}

/// Spawn the rule hot-reload task.
///
/// Passed to `startup::components::init_rules` as a plain function pointer, so
/// that module can decide *whether* hot reload should start without knowing how
/// the task itself works.
fn spawn_rules_hot_reload_task(
    rules_dir: PathBuf,
    ioc_dir: PathBuf,
    interval_secs: u64,
    rules_use_imported: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    tokio::spawn(async move {
        rules_hot_reload_task(rules_dir, ioc_dir, interval_secs, rules_use_imported).await;
    });
}

/// Hot-reload YARA rules periodically.
///
/// Monitors the rules directory for changes and reloads rules when needed.
/// On compilation failure the old engine is preserved unchanged.
async fn rules_hot_reload_task(
    rules_dir: PathBuf,
    ioc_dir: PathBuf,
    interval_secs: u64,
    rules_use_imported: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    // P3-5: the full fingerprint (count + bytes + mtime) — deletions and
    // in-place shrinks change it, where max-mtime alone never dropped.
    let mut last_fp = rules_fingerprint(&rules_dir);
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_secs));

    loop {
        interval.tick().await;

        let current_fp = rules_fingerprint(&rules_dir);
        if current_fp != last_fp {
            tracing::info!(
                dir = %rules_dir.display(),
                "YARA rules changed, reloading"
            );
            // V1: the opt-in is read per reload attempt — flipping the
            // flag and touching a rule file re-shapes the engine.
            let use_imported = rules_use_imported.load(std::sync::atomic::Ordering::SeqCst);
            let reload_result = if use_imported {
                zephyr_scan::pipeline::rules::reload_curated_plus_imported(
                    &rules_dir,
                    &rules_dir.join("imported"),
                    &ioc_dir,
                )
            } else {
                zephyr_scan::pipeline::rules::reload_global(&rules_dir, &ioc_dir)
            };
            match reload_result {
                Ok(count) => {
                    tracing::info!(rules = count, "YARA rules hot-reloaded");
                    last_fp = current_fp;
                }
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        "YARA rules hot-reload failed, keeping old engine"
                    );
                }
            }
        }
    }
}

/// Get the latest modification time of .yar files in a directory.
/// Fingerprint of a rules directory: (file count, total bytes, latest
/// mtime). P3-5: the old max-mtime-only signal could not see DELETIONS —
/// removing a rule file never lowered the maximum, so the engine kept the
/// deleted rule until some other file changed. Count and size both drop
/// when files go away.
fn rules_fingerprint(dir: &PathBuf) -> (usize, u64, std::time::SystemTime) {
    let mut count = 0usize;
    let mut total = 0u64;
    let mut latest = std::time::SystemTime::UNIX_EPOCH;

    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let (c, t, l) = rules_fingerprint(&path);
                count += c;
                total += t;
                if l > latest {
                    latest = l;
                }
            } else if path.extension().is_some_and(|ext| ext == "yar") {
                if let Ok(metadata) = path.metadata() {
                    count += 1;
                    total += metadata.len();
                    if let Ok(modified) = metadata.modified() {
                        if modified > latest {
                            latest = modified;
                        }
                    }
                }
            }
        }
    }

    (count, total, latest)
}

/// Report mode — CLI scan statistics.
async fn run_report(args: &[String]) -> Result<()> {
    let mut from: Option<String> = None;
    let mut to: Option<String> = None;
    let mut format_json = false;
    let mut recent_limit: usize = 0;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from" | "-f" => {
                i += 1;
                from = args.get(i).cloned();
            }
            "--to" | "-t" => {
                i += 1;
                to = args.get(i).cloned();
            }
            "--json" | "-j" => {
                format_json = true;
            }
            "--recent" | "-r" => {
                i += 1;
                recent_limit = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(20);
            }
            "--help" | "-h" => {
                print_report_help();
                return Ok(());
            }
            _ => {}
        }
        i += 1;
    }

    // Default time range: last 24 hours
    let now = chrono::Utc::now();
    let default_from = (now - chrono::Duration::hours(24)).to_rfc3339();
    let default_to = now.to_rfc3339();
    let from = from.unwrap_or(default_from);
    let to = to.unwrap_or(default_to);

    // Load config for persistence connection
    let config_path = parse_config_path();
    let settings = Settings::load(config_path.as_deref())?;

    // Check if persistence is configured
    let persistence = match &settings.cache.persistence {
        Some(p) => p,
        None => {
            eprintln!(
                "error: reporting requires persistence storage. Configure cache.persistence."
            );
            return Ok(());
        }
    };

    // Connect to report database
    let store = zephyr_scan::report::store::ReportStore::connect(&persistence.url).await?;

    if recent_limit > 0 {
        let records = store.recent_scans(recent_limit, "default").await?;
        if format_json {
            println!("{}", serde_json::to_string_pretty(&records).unwrap());
        } else {
            print_recent_scans(&records);
        }
    } else {
        let summary = store.summary(&from, &to, "default").await?;
        if format_json {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
        } else {
            print_summary(&summary);
        }
    }

    Ok(())
}

/// Print report help.
fn print_report_help() {
    println!(
        "zephyr-scan report — view scan statistics\n\n\
         Usage:\n\
             zephyr-scan report [options]\n\n\
         Options:\n\
             -f, --from <time>     Start time (ISO 8601, default 24h ago)\n\
             -t, --to <time>       End time (ISO 8601, default now)\n\
             -r, --recent <count>  View last N scan records (default 20)\n\
             -j, --json            Output as JSON\n\
             -h, --help            Show this help\n\n\
         Examples:\n\
             zephyr-scan report\n\
             zephyr-scan report --from 2026-01-01T00:00:00Z --to 2026-12-31T23:59:59Z\n\
             zephyr-scan report --recent 50\n\
             zephyr-scan report --json\n"
    );
}

/// Print summary statistics (human-readable).
fn print_summary(summary: &zephyr_scan::report::ReportSummary) {
    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║                    ZephyrScan Scan Report                    ║");
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║ Period: {} ~ {}", summary.from, summary.to);
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║ Total scans:       {:>10}", summary.total_scans);
    println!(
        "║ Total bytes:       {:>10}",
        format_bytes(summary.total_bytes)
    );
    println!(
        "║ Avg payload size:  {:>10}",
        format_bytes(summary.avg_body_size as u64)
    );
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║ Verdicts:");
    println!("║   clean:           {:>10}", summary.verdicts.clean);
    println!("║   suspicious:      {:>10}", summary.verdicts.suspicious);
    println!("║   malicious:       {:>10}", summary.verdicts.malicious);
    println!("║   error:           {:>10}", summary.verdicts.error);
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║ Cache:");
    println!("║   hits:            {:>10}", summary.cache_hits);
    println!(
        "║   hit rate:        {:>9.1}%",
        summary.cache_hit_rate * 100.0
    );
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║ Precheck rejects:  {:>10}", summary.precheck_rejections);
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║ Formats:");
    println!("║   XML:             {:>10}", summary.formats.xml);
    println!("║   HL7:             {:>10}", summary.formats.hl7);
    println!("║   JSON:            {:>10}", summary.formats.json);
    println!("║   unknown:         {:>10}", summary.formats.unknown);
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║ Engine hits:");
    println!("║   precheck:        {:>10}", summary.engines.precheck);
    println!("║   parser:          {:>10}", summary.engines.parser);
    println!("║   rule:            {:>10}", summary.engines.rule);
    println!("║   heuristic:       {:>10}", summary.engines.heuristic);
    println!("║   ai:              {:>10}", summary.engines.ai);
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║ Latency (ms):");
    println!("║   avg:             {:>10.1}", summary.latency.avg_ms);
    println!("║   min:             {:>10}", summary.latency.min_ms);
    println!("║   max:             {:>10}", summary.latency.max_ms);
    println!("║   P50:             {:>10}", summary.latency.p50_ms);
    println!("║   P95:             {:>10}", summary.latency.p95_ms);
    println!("║   P99:             {:>10}", summary.latency.p99_ms);

    if !summary.top_rules.is_empty() {
        println!("╠══════════════════════════════════════════════════════════════╣");
        println!("║ Top triggered rules (top 10):");
        for rule in &summary.top_rules {
            println!("║   {:<40} {:>6}", rule.rule_id, rule.count);
        }
    }

    println!("╚══════════════════════════════════════════════════════════════╝");
}

/// Print recent scan records.
fn print_recent_scans(records: &[zephyr_scan::report::ScanRecord]) {
    if records.is_empty() {
        println!("No scan records yet");
        return;
    }

    println!(
        "{:<38} {:<10} {:<10} {:<8} {:>6} {:>8} {:>6}",
        "ID", "Time", "Format", "Verdict", "Hits", "ms", "Size"
    );
    println!("{}", "-".repeat(90));

    for r in records {
        let id_short = if r.id.len() > 36 { &r.id[..36] } else { &r.id };
        let time_short = if r.timestamp.len() > 19 {
            &r.timestamp[..19]
        } else {
            &r.timestamp
        };
        println!(
            "{:<38} {:<10} {:<10} {:<8} {:>6} {:>8} {:>6}",
            id_short,
            time_short,
            r.format,
            r.verdict,
            r.finding_count,
            r.elapsed_ms,
            format_bytes(r.body_size as u64),
        );
    }
}

/// Format byte count.
fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

/// Parse config path from `--config <path>` or `ZEPHYR_CONFIG`.
fn parse_config_path() -> Option<PathBuf> {
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" | "-c" => return args.next().map(PathBuf::from),
            "--help" | "-h" => {
                println!(
                    "zephyr-scan {}\n\n\
                     Usage:\n\
                         zephyr-scan [--config <path>]    Start scan server\n\
                         zephyr-scan report [options]     View scan statistics\n\n\
                     Environment:\n\
                         ZEPHYR_CONFIG                    TOML config file path\n\
                         ZEPHYR_SCAN__AI_ENABLED          Override scan.ai_enabled\n\
                         ZEPHYR_CACHE__ENABLED            Override cache.enabled\n\
                         ZEPHYR_REPORT__API_ENABLED       Override report.api_enabled\n",
                    env!("CARGO_PKG_VERSION")
                );
                std::process::exit(0);
            }
            _ => {}
        }
    }

    std::env::var_os("ZEPHYR_CONFIG").map(PathBuf::from)
}

/// Resolve when the process receives SIGINT (Ctrl-C) or SIGTERM.
///
/// Only reports that a signal arrived; the caller owns the drain sequence, so
/// the ordering of "withdraw readiness" and "close the listener" stays visible
/// in one place instead of being hidden inside this future.
async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(err) => tracing::warn!(error = %err, "failed to install SIGTERM handler"),
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("shutdown signal received");
}
