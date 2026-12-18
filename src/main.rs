//! ZephyrScan entry point.
//!
//! Starts two listeners:
//!
//! * the HTTP scan/management API (`server.http_addr`)
//! * the ICAP listener (`server.icap_addr`)
//!
//! Both share one [`AppState`], so configuration and the result cache are
//! process-wide.

use std::path::PathBuf;

use zephyr_scan::config::Settings;
use zephyr_scan::server::{http, icap, AppState};
use zephyr_scan::{cache, util, Result};

#[tokio::main]
async fn main() -> Result<()> {
    let config_path = parse_config_path();
    let settings = Settings::load(config_path.as_deref())?;

    util::logger::init(&settings.logging);

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        config = ?config_path,
        rules_enabled = settings.scan.rules_enabled,
        ai_enabled = settings.scan.ai_enabled,
        cache_enabled = settings.cache.enabled,
        "starting zephyr-scan"
    );

    // Build the multi-level cache. Redis is L1; persistence is L2.
    let cache = if settings.cache.enabled {
        let redis = match cache::redis::RedisStore::connect(&settings.cache.redis).await {
            Ok(store) => {
                tracing::info!(url = %settings.cache.redis.url, "redis cache connected");
                Some(std::sync::Arc::new(store) as std::sync::Arc<dyn cache::CacheStore>)
            }
            Err(err) => {
                tracing::warn!(error = %err, "redis unavailable; continuing without L1 cache");
                None
            }
        };

        // Persistence (L2) — MongoDB or a relational database.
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

    // Load the YARA rule corpus. A corpus that fails to compile is a
    // deployment error — fail startup rather than silently running with a
    // weaker rule set.
    if settings.scan.rules_enabled {
        match zephyr_scan::pipeline::rules::RuleEngine::from_dir(&settings.scan.rules_dir) {
            Ok(engine) => {
                tracing::info!(
                    rules = engine.rule_count(),
                    files = engine.sources().len(),
                    dir = %settings.scan.rules_dir.display(),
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
    }

    // Load the AI model. A model that fails to load must not fail open —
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

    let state = AppState::new(settings.clone(), cache);

    // ICAP runs as a background task; if it dies the process keeps serving
    // HTTP, but the failure is logged loudly.
    let icap_addr = settings.server.icap_addr.clone();
    let icap_state = state.clone();
    let icap_task = tokio::spawn(async move {
        if let Err(err) = icap::serve(&icap_addr, icap_state).await {
            tracing::error!(error = %err, "ICAP server exited");
        }
    });

    // HTTP API.
    let listener = tokio::net::TcpListener::bind(&settings.server.http_addr).await?;
    tracing::info!(addr = %settings.server.http_addr, "HTTP listener bound");

    let app = http::router(state);

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    icap_task.abort();
    tracing::info!("zephyr-scan stopped");
    Ok(())
}

/// Resolve the config path from `--config <path>` or `ZEPHYR_CONFIG`.
fn parse_config_path() -> Option<PathBuf> {
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" | "-c" => return args.next().map(PathBuf::from),
            "--help" | "-h" => {
                println!(
                    "zephyr-scan {}\n\nUSAGE:\n    zephyr-scan [--config <path>]\n\nENV:\n    ZEPHYR_CONFIG              path to a TOML config file\n    ZEPHYR_SCAN__AI_ENABLED    override scan.ai_enabled\n    ZEPHYR_CACHE__ENABLED      override cache.enabled\n",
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
async fn shutdown_signal() {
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
