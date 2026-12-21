//! ZephyrScan 入口点。
//!
//! 支持两种运行模式：
//!
//! * **服务模式**（默认）：启动 HTTP 和 ICAP 监听器。
//! * **报表模式**：`zephyr-scan report` —— 命令行查看扫描统计。
//!
//! 两个监听器共享一个 [`AppState`]，所以配置和结果缓存是进程级的。

use std::path::PathBuf;

use zephyr_scan::config::Settings;
use zephyr_scan::server::{http, icap, AppState};
use zephyr_scan::{cache, util, Result};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // 报表模式
    if args.first().map(|s| s.as_str()) == Some("report") {
        return run_report(&args[1..]).await;
    }

    // 服务模式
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

/// 报表模式 —— 命令行查看扫描统计。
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
                recent_limit = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(20);
            }
            "--help" | "-h" => {
                print_report_help();
                return Ok(());
            }
            _ => {}
        }
        i += 1;
    }

    // 默认时间范围：最近 24 小时
    let now = chrono::Utc::now();
    let default_from = (now - chrono::Duration::hours(24)).to_rfc3339();
    let default_to = now.to_rfc3339();
    let from = from.unwrap_or(default_from);
    let to = to.unwrap_or(default_to);

    // 加载配置以获取持久化连接
    let config_path = parse_config_path();
    let settings = Settings::load(config_path.as_deref())?;

    // 检查持久化存储是否配置
    let persistence = match &settings.cache.persistence {
        Some(p) => p,
        None => {
            eprintln!("错误：报表功能需要持久化存储。请在 cache.persistence 中配置数据库连接。");
            return Ok(());
        }
    };

    // 连接报表数据库
    let store = zephyr_scan::report::store::ReportStore::connect(&persistence.url).await?;

    if recent_limit > 0 {
        // 查询最近记录
        let records = store.recent_scans(recent_limit).await?;
        if format_json {
            println!("{}", serde_json::to_string_pretty(&records).unwrap());
        } else {
            print_recent_scans(&records);
        }
    } else {
        // 查询汇总统计
        let summary = store.summary(&from, &to).await?;
        if format_json {
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
        } else {
            print_summary(&summary);
        }
    }

    Ok(())
}

/// 打印报表帮助信息。
fn print_report_help() {
    println!(
        "zephyr-scan report —— 查看扫描统计\n\n\
         用法：\n\
             zephyr-scan report [选项]\n\n\
         选项：\n\
             -f, --from <时间>     起始时间（ISO 8601，默认 24 小时前）\n\
             -t, --to <时间>       结束时间（ISO 8601，默认当前时间）\n\
             -r, --recent <数量>   查看最近 N 条扫描记录（默认 20）\n\
             -j, --json            以 JSON 格式输出\n\
             -h, --help            显示帮助信息\n\n\
         示例：\n\
             zephyr-scan report\n\
             zephyr-scan report --from 2026-01-01T00:00:00Z --to 2026-12-31T23:59:59Z\n\
             zephyr-scan report --recent 50\n\
             zephyr-scan report --json\n"
    );
}

/// 打印汇总统计（人类可读格式）。
fn print_summary(summary: &zephyr_scan::report::ReportSummary) {
    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║                    ZephyrScan 扫描报表                       ║");
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║ 统计范围: {} ~ {}", summary.from, summary.to);
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║ 总扫描次数:     {:>10}", summary.total_scans);
    println!("║ 总扫描字节:     {:>10}", format_bytes(summary.total_bytes));
    println!("║ 平均载荷大小:   {:>10}", format_bytes(summary.avg_body_size as u64));
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║ 判定分布:");
    println!("║   clean:        {:>10}", summary.verdicts.clean);
    println!("║   suspicious:   {:>10}", summary.verdicts.suspicious);
    println!("║   malicious:    {:>10}", summary.verdicts.malicious);
    println!("║   error:        {:>10}", summary.verdicts.error);
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║ 缓存:");
    println!("║   命中次数:     {:>10}", summary.cache_hits);
    println!("║   命中率:       {:>9.1}%", summary.cache_hit_rate * 100.0);
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║ 预检拒绝:       {:>10}", summary.precheck_rejections);
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║ 格式分布:");
    println!("║   XML:          {:>10}", summary.formats.xml);
    println!("║   HL7:          {:>10}", summary.formats.hl7);
    println!("║   JSON:         {:>10}", summary.formats.json);
    println!("║   unknown:      {:>10}", summary.formats.unknown);
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║ 引擎触发:");
    println!("║   precheck:     {:>10}", summary.engines.precheck);
    println!("║   parser:       {:>10}", summary.engines.parser);
    println!("║   rule:         {:>10}", summary.engines.rule);
    println!("║   heuristic:    {:>10}", summary.engines.heuristic);
    println!("║   ai:           {:>10}", summary.engines.ai);
    println!("╠══════════════════════════════════════════════════════════════╣");
    println!("║ 耗时统计 (ms):");
    println!("║   平均:         {:>10.1}", summary.latency.avg_ms);
    println!("║   最小:         {:>10}", summary.latency.min_ms);
    println!("║   最大:         {:>10}", summary.latency.max_ms);
    println!("║   P50:          {:>10}", summary.latency.p50_ms);
    println!("║   P95:          {:>10}", summary.latency.p95_ms);
    println!("║   P99:          {:>10}", summary.latency.p99_ms);

    if !summary.top_rules.is_empty() {
        println!("╠══════════════════════════════════════════════════════════════╣");
        println!("║ 触发最多的规则 (前 10):");
        for rule in &summary.top_rules {
            println!("║   {:<40} {:>6}", rule.rule_id, rule.count);
        }
    }

    println!("╚══════════════════════════════════════════════════════════════╝");
}

/// 打印最近扫描记录。
fn print_recent_scans(records: &[zephyr_scan::report::ScanRecord]) {
    if records.is_empty() {
        println!("暂无扫描记录");
        return;
    }

    println!("{:<38} {:<10} {:<10} {:<8} {:>6} {:>8} {:>6}",
        "ID", "时间", "格式", "判定", "发现", "耗时ms", "大小");
    println!("{}", "-".repeat(90));

    for r in records {
        // 截断 ID 显示
        let id_short = if r.id.len() > 36 {
            &r.id[..36]
        } else {
            &r.id
        };
        // 截断时间显示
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

/// 格式化字节数。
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

/// 从 `--config <path>` 或 `ZEPHYR_CONFIG` 解析配置路径。
fn parse_config_path() -> Option<PathBuf> {
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" | "-c" => return args.next().map(PathBuf::from),
            "--help" | "-h" => {
                println!(
                    "zephyr-scan {}\n\n\
                     用法：\n\
                         zephyr-scan [--config <path>]    启动扫描服务\n\
                         zephyr-scan report [选项]         查看扫描统计\n\n\
                     环境变量：\n\
                         ZEPHYR_CONFIG                    TOML 配置文件路径\n\
                         ZEPHYR_SCAN__AI_ENABLED          覆盖 scan.ai_enabled\n\
                         ZEPHYR_CACHE__ENABLED            覆盖 cache.enabled\n\
                         ZEPHYR_REPORT__API_ENABLED       覆盖 report.api_enabled\n",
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
