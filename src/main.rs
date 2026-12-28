//! ZephyrScan entry point.
//!
//! Supports two modes:
//!
//! * **Server mode** (default): start HTTP and ICAP listeners.
//! * **Report mode**: `zephyr-scan report` — CLI scan statistics.
//!
//! Both listeners share a single [`AppState`], so config and result cache
//! are process-wide.

use std::future::IntoFuture;
use std::path::PathBuf;

use zephyr_scan::config::Settings;
use zephyr_scan::server::{http, icap, AppState};
use zephyr_scan::{cache, util, Result};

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

    // Build multi-level cache. Redis is L1; persistence is L2.
    let cache = if settings.cache.enabled {
        let redis = match cache::redis::RedisStore::connect(&settings.cache.redis).await {
            Ok(store) => {
                tracing::info!(url = %settings.cache.redis.url, "redis cache connected");
                Some(std::sync::Arc::new(store) as std::sync::Arc<dyn cache::CacheStore>)
            }
            Err(err) => {
                tracing::warn!(error = %err, "redis unavailable; running without L1 cache");
                None
            }
        };

        // Persistence (L2) — MongoDB or relational database.
        let persistence: Option<std::sync::Arc<dyn cache::CacheStore>> = if let Some(cfg) =
            &settings.cache.persistence
        {
            match cfg.backend_type {
                zephyr_scan::config::PersistenceType::Mongodb => {
                    match cache::mongo::MongoStore::connect(cfg).await {
                        Ok(store) => {
                            tracing::info!(url = %cfg.url, "mongodb persistence connected");
                            Some(std::sync::Arc::new(store))
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "mongodb unavailable; running without L2");
                            None
                        }
                    }
                }
                zephyr_scan::config::PersistenceType::Postgres
                | zephyr_scan::config::PersistenceType::Mysql => {
                    match cache::relational::RelationalStore::connect(cfg).await {
                        Ok(store) => {
                            tracing::info!(
                                backend = ?cfg.backend_type,
                                url = %cfg.url,
                                "relational persistence connected"
                            );
                            Some(std::sync::Arc::new(store))
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "relational store unavailable; running without L2");
                            None
                        }
                    }
                }
            }
        } else {
            None
        };

        cache::CacheManager::new(redis, persistence)
    } else {
        tracing::info!("result cache disabled");
        cache::CacheManager::disabled()
    };

    // Load YARA rule corpus. A corpus that fails to compile is a deployment
    // error — fail loudly rather than silently running with weaker rules.
    // P0-A: audit chain key from deployment config.
    zephyr_scan::util::audit_chain::init_global_chain(settings.audit.chain_key.as_bytes());

    // E4: observe mode from live config (default ON — imported rules
    // record, they do not block, until the operator escalates trust).
    zephyr_scan::pipeline::rules::set_observe_mode(settings.scan.imported_rules_observe);

    if settings.scan.rules_enabled {
        let scan_timeout =
            zephyr_scan::pipeline::rules::timeout_from_ms(settings.scan.rules_scan_timeout_ms);
        // V1: the imported third-party library joins under its opt-in —
        // fault-tolerant compile, real scan cost, off by default.
        let engine_result = if settings.scan.rules_imported_enabled {
            let imported = settings.scan.rules_dir.join("imported");
            zephyr_scan::pipeline::rules::RuleEngine::from_curated_plus_imported(
                &settings.scan.rules_dir,
                &imported,
            )
        } else {
            zephyr_scan::pipeline::rules::RuleEngine::from_dir(&settings.scan.rules_dir)
        };
        match engine_result {
            Ok(engine) => {
                let engine = engine.with_scan_timeout(scan_timeout);
                tracing::info!(
                    rules = engine.rule_count(),
                    files = engine.sources().len(),
                    dir = %settings.scan.rules_dir.display(),
                    scan_timeout_ms = settings.scan.rules_scan_timeout_ms,
                    "yara-x rule engine loaded"
                );
                zephyr_scan::pipeline::rules::init_global(engine)?;
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    dir = %settings.scan.rules_dir.display(),
                    "yara-x rule engine unavailable; falling back to built-in rules"
                );
            }
        }

        // Start hot-reload task if enabled.
        if settings.scan.rules_hot_reload {
            let rules_dir = settings.scan.rules_dir.clone();
            let ioc_dir = settings.scan.ioc_dir.clone();
            let interval = settings.scan.rules_reload_interval_secs;
            let rules_use_imported = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
                settings.scan.rules_imported_enabled,
            ));
            tokio::spawn(async move {
                rules_hot_reload_task(rules_dir, ioc_dir, interval, rules_use_imported).await;
            });
            tracing::info!(interval_secs = interval, "YARA rules hot-reload enabled");
        }
    }

    // Load the IOC hash blocklist. Additive signal — a missing corpus just means
    // no hash matches, never a startup failure.
    if settings.scan.ioc_enabled {
        let count = zephyr_scan::pipeline::ioc::load_global(&settings.scan.ioc_dir);
        let strings = zephyr_scan::pipeline::ioc::load_string_iocs(&settings.scan.ioc_dir);
        tracing::info!(hashes = count,
            string_iocs = strings, dir = %settings.scan.ioc_dir.display(), "IOC blocklist loaded");
    }

    // Load AI model. A model that fails to load must not fail open —
    // the pipeline records the failure and runs degraded.
    if settings.scan.ai_enabled {
        match zephyr_scan::pipeline::analyzer::Analyzer::load(
            &settings.scan.model_path,
            settings.scan.ai_threshold,
        ) {
            Ok(analyzer) => {
                tracing::info!(
                    model = %settings.scan.model_path.display(),
                    threshold = analyzer.threshold(),
                    "AI analyzer loaded"
                );
                zephyr_scan::pipeline::analyzer::init_global(analyzer)?;
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    model = %settings.scan.model_path.display(),
                    "AI model unavailable; running degraded"
                );
            }
        }
    }

    // Initialize sandbox analyzer (optional).
    if settings.sandbox.enabled {
        match zephyr_scan::pipeline::sandbox::HttpSandboxClient::new(&settings.sandbox) {
            Ok(sandbox) => {
                tracing::info!(
                    backend = %settings.sandbox.backend,
                    endpoint = %settings.sandbox.endpoint,
                    "sandbox analyzer initialized"
                );
                zephyr_scan::pipeline::sandbox::init_global(Box::new(sandbox))?;
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    backend = %settings.sandbox.backend,
                    "sandbox analyzer unavailable"
                );
            }
        }
    }

    // Rule distribution. Pulls a signed/verified rule bundle onto this node
    // and installs it through the same atomic swap a hot reload uses. No-op
    // unless rules_dist.enabled = true.
    if settings.rules_dist.enabled {
        tracing::info!(
            source = settings.rules_dist.source.as_str(),
            require_signature = settings.rules_dist.require_signature,
            allow_downgrade = settings.rules_dist.allow_downgrade,
            "rule distribution enabled"
        );
        zephyr_scan::pipeline::rule_dist::start(settings.rules_dist.clone());
    }

    // Model distribution: same trust scheme as rule distribution (SHA-256 +
    // HMAC + replay watermark), applied to the L2 model. Swaps the global
    // analyzer only after the candidate model loads cleanly.
    if settings.model_dist.enabled {
        tracing::info!(
            source = settings.model_dist.source.as_str(),
            install_dir = %settings.model_dist.install_dir.display(),
            model = %settings.model_dist.model_name,
            "model distribution enabled"
        );
        zephyr_scan::pipeline::model_dist::start(
            settings.model_dist.clone(),
            settings.scan.ai_threshold,
        );
    }

    let mut state = AppState::new(settings.clone(), cache);

    // Asynchronous task state. The default is a process-local map, which is
    // correct for one instance and wrong behind a load balancer with more than
    // one replica — there the submit lands on one replica and the poll on
    // another, which answers 404 with nothing in the logs. `async_tasks.store =
    // "redis"` makes task ids valid cluster-wide and across a restart.
    //
    // A configured Redis that cannot be reached is FATAL, not a fallback to
    // per-process state. An operator who asked for a shared task store and
    // silently got a local one is in exactly the broken multi-replica state
    // this exists to fix, with nothing to tell them so. The connect is bounded
    // in time, so this fails in seconds rather than hanging.
    {
        let key_prefix = settings
            .async_tasks
            .resolved_key_prefix(&settings.cache.key_prefix);
        match zephyr_scan::server::task_store::build_redis_backend(
            settings.async_tasks.store,
            &settings.cache.redis.url,
            &key_prefix,
            settings.async_tasks.retention(),
        )
        .await
        {
            Ok(backend) => {
                let store = zephyr_scan::server::tasks::TaskStore::with_backend(
                    settings.async_tasks.retention(),
                    backend,
                );
                tracing::info!(
                    store = store.backend_name(),
                    shared = store.is_shared(),
                    retention_secs = settings.async_tasks.retention_secs,
                    "async scan task store configured"
                );
                if !store.is_shared() {
                    tracing::info!(
                        "task state is process-local: task ids do not survive a restart and                          will 404 if more than one replica sits behind a load balancer. Set                          async_tasks.store = \"redis\" to share it."
                    );
                }
                state = state.with_task_store(store);
            }
            Err(err) => {
                tracing::error!(
                    error = %err,
                    url = %settings.cache.redis.url,
                    "async_tasks.store is \"redis\" but the task store could not be reached;                      refusing to start rather than silently using process-local state"
                );
                return Err(zephyr_scan::Error::Other(anyhow::anyhow!(
                    "async_tasks.store is \"redis\" but the task store could not be reached: {err}"
                )));
            }
        }
    }

    // Config hot-reload. The task owns the current configuration and swaps it
    // into `AppState` atomically, so a request never sees a half-updated
    // policy. No-op unless reload.enabled = true.
    //
    // SIGHUP is handled separately from SIGINT/SIGTERM on purpose: reloading
    // config and starting a drain are different requests, and an operator who
    // wants to tighten a threshold must not thereby take the node out of the
    // load balancer.
    if settings.reload.enabled {
        let initial = std::sync::Arc::new(settings.clone());
        let apply_state = state.clone();
        zephyr_scan::config::reload::start(
            config_path.clone(),
            initial,
            util::lifecycle::global(),
            move |next| {
                apply_state.replace_settings(next);
                // E4: observe mode follows the live config.
                zephyr_scan::pipeline::rules::set_observe_mode(
                    apply_state.settings().scan.imported_rules_observe,
                );
                // Cached verdicts were computed under the old policy; the
                // generation bump stops them being served under the new one.
                zephyr_scan::cache::bump_policy_generation();
            },
        );
        zephyr_scan::config::reload::install_sighup_handler(util::lifecycle::global());
    }

    // Report store. Reuses the persistence connection; absent when reporting
    // is disabled or no persistence store is configured.
    let state = {
        // The shared store serves BOTH the report API and feedback
        // persistence (P1-8): either consumer being on keeps the pool
        // alive, and the HTTP handlers use this one instead of opening
        // their own per request.
        let store = if settings.report.enabled || settings.scan.feedback_persistence {
            match &settings.cache.persistence {
                Some(p) => match zephyr_scan::report::store::ReportStore::connect(&p.url).await {
                    Ok(s) => {
                        tracing::info!("report store connected");
                        Some(std::sync::Arc::new(s))
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "report store unavailable; scan metadata will not be recorded");
                        None
                    }
                },
                None => {
                    tracing::warn!(
                        "report.enabled=true but cache.persistence is not configured; scan metadata will not be recorded"
                    );
                    None
                }
            }
        } else {
            None
        };
        state.with_report_store(store)
    };

    // SIEM export. The background task owns the socket and drains a bounded
    // queue; a slow or unreachable collector drops events rather than
    // stalling the scan path. No-op unless siem.enabled = true.
    // P3-5: the exporter gets a shutdown signal; the drain (queued events,
    // deadline-bounded) is awaited in the shutdown sequence below.
    let (siem_shutdown_tx, siem_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let siem_task =
        zephyr_scan::util::siem::start_with_shutdown(settings.siem.clone(), async move {
            let _ = siem_shutdown_rx.await;
        });

    if settings.slo.enabled {
        tracing::info!(
            latency_p99_ms = settings.slo.latency_p99_ms,
            max_error_rate = settings.slo.max_error_rate,
            max_block_rate = settings.slo.max_block_rate,
            window = settings.slo.window,
            "SLO alerting enabled"
        );
    }

    // Start sandbox background poller if enabled. Pending tasks that outlive
    // the configured timeout are expired with a warning finding.
    if settings.sandbox.enabled && zephyr_scan::pipeline::sandbox::global().is_some() {
        let cache_clone = state.cache.clone();
        let task_ttl = std::time::Duration::from_secs(settings.sandbox.timeout_secs);
        tokio::spawn(async move {
            zephyr_scan::pipeline::sandbox::start_poller(cache_clone, task_ttl).await;
        });
        tracing::info!("sandbox poller started");
    }

    // Retention sweeps (P1-5): both `cache.persistence.ttl_secs` and
    // `report.retention_days` used to be dead config — nothing ever deleted
    // rows, so the tables grew without bound. Two background tasks now make
    // them real: the cache sweep hourly, the report sweep every six hours.
    // Failures are logged and retried on the next tick, never fatal.
    {
        let cache = state.cache.clone();
        let ttl_secs = settings
            .cache
            .persistence
            .as_ref()
            .map(|p| p.ttl_secs)
            .unwrap_or(0);
        tokio::spawn(async move {
            // One hour between sweeps; the first runs after an hour so a
            // restarting pod does not stampede the database at boot.
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
            interval.tick().await; // the first tick completes immediately
            loop {
                interval.tick().await;
                // M5/R7: ttl_secs = 0 means "never expire" and the sweep
                // honours it by doing NOTHING (the earlier 7-day fallback
                // contradicted the documented semantics and purged rows the
                // backends were told to keep forever).
                if ttl_secs > 0 {
                    // Overflow-safe: u64 seconds into i64 saturates at the
                    // chrono bound rather than wrapping negative (a wrapped
                    // negative cutoff sits in the future and the first
                    // sweep would empty the table).
                    let cutoff = chrono::Utc::now()
                        - chrono::Duration::seconds(
                            i64::try_from(ttl_secs)
                                .unwrap_or(i64::MAX / 2)
                                .min(i64::MAX / 2),
                        );
                    cache.purge_expired(cutoff).await;
                }
            }
        });
        if ttl_secs > 0 {
            tracing::info!(ttl_secs, "cache retention sweep started (hourly)");
        } else {
            // R7: say what it actually does — nothing. The old line
            // advertised a 7-day default sweep that no longer runs.
            tracing::info!(
                "cache retention sweep registered but INACTIVE: cache.persistence.ttl_secs = 0 means never expire (set a TTL to enable purging)"
            );
        }
    }
    if let Some(report_store) = state.report_store.clone() {
        let retention_days = settings.report.retention_days;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(6 * 3600));
            interval.tick().await;
            loop {
                interval.tick().await;
                match report_store.cleanup(retention_days).await {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(removed = n, "report retention sweep"),
                    Err(err) => {
                        tracing::warn!(error = %err, "report retention sweep failed")
                    }
                }
            }
        });
        tracing::info!(retention_days, "report retention sweep started (6-hourly)");
    }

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
    let _ = siem_shutdown_tx.send(());
    if let Some(task) = siem_task {
        match tokio::time::timeout(std::time::Duration::from_secs(5), task).await {
            Ok(_) => tracing::info!("SIEM export drained"),
            Err(_) => tracing::warn!("SIEM export drain exceeded its deadline; exiting"),
        }
    }

    lifecycle.mark_stopped();
    tracing::info!("zephyr-scan stopped");
    Ok(())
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
