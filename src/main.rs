//! ZephyrScan 入口点。
//!
//! 启动两个监听器：
//!
//! * HTTP 扫描/管理 API（`server.http_addr`）
//! * ICAP 监听器（`server.icap_addr`）
//!
//! 两者共享一个 [`AppState`]，所以配置和结果缓存是进程级的。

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
        "启动 zephyr-scan"
    );

    // 构建多级缓存。Redis 是 L1；持久化是 L2。
    let cache = if settings.cache.enabled {
        let redis = match cache::redis::RedisStore::connect(&settings.cache.redis).await {
            Ok(store) => {
                tracing::info!(url = %settings.cache.redis.url, "redis 缓存已连接");
                Some(std::sync::Arc::new(store) as std::sync::Arc<dyn cache::CacheStore>)
            }
            Err(err) => {
                tracing::warn!(error = %err, "redis 不可用；不使用 L1 缓存继续运行");
                None
            }
        };

        // 持久化（L2）—— MongoDB 或关系型数据库。
        let persistence: Option<std::sync::Arc<dyn cache::CacheStore>> = if let Some(cfg) =
            &settings.cache.persistence
        {
            match cfg.backend_type {
                zephyr_scan::config::PersistenceType::Mongodb => {
                    match cache::mongo::MongoStore::connect(cfg).await {
                        Ok(store) => {
                            tracing::info!(url = %cfg.url, "mongodb 持久化已连接");
                            Some(std::sync::Arc::new(store))
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "mongodb 不可用；不使用 L2 运行");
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
                                "关系型持久化已连接"
                            );
                            Some(std::sync::Arc::new(store))
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "关系型存储不可用；不使用 L2 运行");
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
        tracing::info!("结果缓存已禁用");
        cache::CacheManager::disabled()
    };

    // 加载 YARA 规则语料库。编译失败的语料库是部署错误 ——
    // 启动失败，而不是静默使用较弱的规则集运行。
    if settings.scan.rules_enabled {
        match zephyr_scan::pipeline::rules::RuleEngine::from_dir(&settings.scan.rules_dir) {
            Ok(engine) => {
                tracing::info!(
                    rules = engine.rule_count(),
                    files = engine.sources().len(),
                    dir = %settings.scan.rules_dir.display(),
                    "yara-x 规则引擎已加载"
                );
                zephyr_scan::pipeline::rules::init_global(engine)?;
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    dir = %settings.scan.rules_dir.display(),
                    "yara-x 规则引擎不可用；回退到内置规则"
                );
            }
        }
    }

    // 加载 AI 模型。加载失败的模型不能故障开放 ——
    // 管线记录失败并降级运行。
    if settings.scan.ai_enabled {
        match zephyr_scan::pipeline::analyzer::Analyzer::load(
            &settings.scan.model_path,
            settings.scan.ai_threshold,
        ) {
            Ok(analyzer) => {
                tracing::info!(
                    model = %settings.scan.model_path.display(),
                    threshold = analyzer.threshold(),
                    "AI 分析器已加载"
                );
                zephyr_scan::pipeline::analyzer::init_global(analyzer)?;
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    model = %settings.scan.model_path.display(),
                    "AI 模型不可用；降级运行"
                );
            }
        }
    }

    let state = AppState::new(settings.clone(), cache);

    // ICAP 作为后台任务运行；如果它挂了，进程继续服务 HTTP，
    // 但失败会被大声记录。
    let icap_addr = settings.server.icap_addr.clone();
    let icap_state = state.clone();
    let icap_task = tokio::spawn(async move {
        if let Err(err) = icap::serve(&icap_addr, icap_state).await {
            tracing::error!(error = %err, "ICAP 服务器退出");
        }
    });

    // HTTP API。
    let listener = tokio::net::TcpListener::bind(&settings.server.http_addr).await?;
    tracing::info!(addr = %settings.server.http_addr, "HTTP 监听器已绑定");

    let app = http::router(state);

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    icap_task.abort();
    tracing::info!("zephyr-scan 已停止");
    Ok(())
}

/// 从 `--config <path>` 或 `ZEPHYR_CONFIG` 解析配置路径。
fn parse_config_path() -> Option<PathBuf> {
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" | "-c" => return args.next().map(PathBuf::from),
            "--help" | "-h" => {
                println!(
                    "zephyr-scan {}\n\n用法：\n    zephyr-scan [--config <path>]\n\n环境变量：\n    ZEPHYR_CONFIG              TOML 配置文件路径\n    ZEPHYR_SCAN__AI_ENABLED    覆盖 scan.ai_enabled\n    ZEPHYR_CACHE__ENABLED      覆盖 cache.enabled\n",
                    env!("CARGO_PKG_VERSION")
                );
                std::process::exit(0);
            }
            _ => {}
        }
    }

    std::env::var_os("ZEPHYR_CONFIG").map(PathBuf::from)
}

/// 当进程收到 SIGINT（Ctrl-C）或 SIGTERM 时解析。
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
            Err(err) => tracing::warn!(error = %err, "安装 SIGTERM 处理器失败"),
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("收到关闭信号");
}
