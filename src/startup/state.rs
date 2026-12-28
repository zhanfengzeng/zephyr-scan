//! Building the shared [`AppState`]: cache tiers, task store, report store and
//! config hot-reload.
//!
//! These are the pieces every request handler reads, so their construction
//! order matters more than anything else at startup.

use std::path::PathBuf;
use std::sync::Arc;

use zephyr_scan::cache::{self, CacheManager, CacheStore};
use zephyr_scan::config::{PersistenceType, Settings};
use zephyr_scan::server::tasks::TaskStore;
use zephyr_scan::server::AppState;
use zephyr_scan::Result;

/// Build the multi-level result cache: Redis (L1) over a persistence store (L2).
///
/// A tier that cannot be reached is a warning and a missing tier, never a
/// startup failure: the cache is an optimization, and the scan path is correct
/// without it.
pub async fn build_cache(settings: &Settings) -> CacheManager {
    if !settings.cache.enabled {
        tracing::info!("result cache disabled");
        return CacheManager::disabled();
    }

    let redis = match cache::redis::RedisStore::connect(&settings.cache.redis).await {
        Ok(store) => {
            tracing::info!(url = %settings.cache.redis.url, "redis cache connected");
            Some(Arc::new(store) as Arc<dyn CacheStore>)
        }
        Err(err) => {
            tracing::warn!(error = %err, "redis unavailable; running without L1 cache");
            None
        }
    };

    let persistence: Option<Arc<dyn CacheStore>> = match &settings.cache.persistence {
        Some(cfg) => match cfg.backend_type {
            PersistenceType::Mongodb => match cache::mongo::MongoStore::connect(cfg).await {
                Ok(store) => {
                    tracing::info!(url = %cfg.url, "mongodb persistence connected");
                    Some(Arc::new(store))
                }
                Err(err) => {
                    tracing::warn!(error = %err, "mongodb unavailable; running without L2");
                    None
                }
            },
            PersistenceType::Postgres | PersistenceType::Mysql => {
                match cache::relational::RelationalStore::connect(cfg).await {
                    Ok(store) => {
                        tracing::info!(
                            backend = ?cfg.backend_type,
                            url = %cfg.url,
                            "relational persistence connected"
                        );
                        Some(Arc::new(store))
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "relational store unavailable; running without L2"
                        );
                        None
                    }
                }
            }
        },
        None => None,
    };

    CacheManager::new(redis, persistence)
}

/// Build the asynchronous task store.
///
/// The default is a process-local map, which is correct for one instance and
/// wrong behind a load balancer with more than one replica — there the submit
/// lands on one replica and the poll on another, which answers 404 with nothing
/// in the logs. `async_tasks.store = "redis"` makes task ids valid cluster-wide
/// and across a restart.
///
/// # Errors
///
/// If a configured Redis cannot be reached. This is deliberately fatal rather
/// than a fallback to per-process state: an operator who asked for a shared task
/// store and silently got a local one is in exactly the broken multi-replica
/// state this exists to fix, with nothing to tell them so. The connect is
/// bounded in time, so this fails in seconds rather than hanging.
pub async fn build_task_store(settings: &Settings) -> Result<TaskStore> {
    let key_prefix = settings
        .async_tasks
        .resolved_key_prefix(&settings.cache.key_prefix);

    let backend = match zephyr_scan::server::task_store::build_redis_backend(
        settings.async_tasks.store,
        &settings.cache.redis.url,
        &key_prefix,
        settings.async_tasks.retention(),
    )
    .await
    {
        Ok(backend) => backend,
        Err(err) => {
            tracing::error!(
                error = %err,
                url = %settings.cache.redis.url,
                "async_tasks.store is \"redis\" but the task store could not be reached; \
                 refusing to start rather than silently using process-local state"
            );
            return Err(zephyr_scan::Error::Other(anyhow::anyhow!(
                "async_tasks.store is \"redis\" but the task store could not be reached: {err}"
            )));
        }
    };

    let store = TaskStore::with_backend(settings.async_tasks.retention(), backend);
    tracing::info!(
        store = store.backend_name(),
        shared = store.is_shared(),
        retention_secs = settings.async_tasks.retention_secs,
        "async scan task store configured"
    );
    if !store.is_shared() {
        tracing::info!(
            "task state is process-local: task ids do not survive a restart and will 404 if \
             more than one replica sits behind a load balancer. Set async_tasks.store = \"redis\" \
             to share it."
        );
    }
    Ok(store)
}

/// Attach the shared report store, if reporting or feedback persistence needs it.
///
/// One pool serves both consumers (P1-8), so either being on keeps it alive and
/// the HTTP handlers share it rather than opening one per request.
pub async fn attach_report_store(state: AppState, settings: &Settings) -> AppState {
    let store = if settings.report.enabled || settings.scan.feedback_persistence {
        match &settings.cache.persistence {
            Some(p) => match zephyr_scan::report::store::ReportStore::connect(&p.url).await {
                Ok(s) => {
                    tracing::info!("report store connected");
                    Some(Arc::new(s))
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "report store unavailable; scan metadata will not be recorded"
                    );
                    None
                }
            },
            None => {
                tracing::warn!(
                    "report.enabled=true but cache.persistence is not configured; scan metadata \
                     will not be recorded"
                );
                None
            }
        }
    } else {
        None
    };
    state.with_report_store(store)
}

/// Start config hot-reload and its SIGHUP handler, if enabled.
///
/// The task owns the current configuration and swaps it into `AppState`
/// atomically, so a request never sees a half-updated policy.
///
/// SIGHUP is handled separately from SIGINT/SIGTERM on purpose: reloading config
/// and starting a drain are different requests, and an operator who wants to
/// tighten a threshold must not thereby take the node out of the load balancer.
pub fn install_config_reload(state: &AppState, settings: &Settings, config_path: Option<PathBuf>) {
    if !settings.reload.enabled {
        return;
    }
    let initial = Arc::new(settings.clone());
    let apply_state = state.clone();
    zephyr_scan::config::reload::start(
        config_path,
        initial,
        zephyr_scan::util::lifecycle::global(),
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
    zephyr_scan::config::reload::install_sighup_handler(zephyr_scan::util::lifecycle::global());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Switch: with the cache disabled, no tier is contacted at all.
    #[tokio::test]
    async fn disabled_cache_builds_a_disabled_manager() {
        let mut settings = Settings::default();
        settings.cache.enabled = false;
        let cache = build_cache(&settings).await;
        assert!(
            !cache.is_enabled(),
            "a disabled cache must report as disabled"
        );
    }

    /// Switch: the default task store is process-local and needs no service.
    #[tokio::test]
    async fn the_default_task_store_is_local_and_needs_nothing() {
        let settings = Settings::default();
        let store = build_task_store(&settings)
            .await
            .expect("the default store cannot need a connection");
        assert!(!store.is_shared(), "the default must be process-local");
        assert_eq!(store.backend_name(), "memory");
    }

    /// Negative: asking for a Redis task store that cannot be reached is a hard
    /// error, not a silent fallback to process-local state.
    #[tokio::test]
    async fn an_unreachable_redis_task_store_is_fatal() {
        let mut settings = Settings::default();
        settings.async_tasks.store = zephyr_scan::server::task_store::TaskStoreKind::Redis;
        settings.cache.redis.url = "redis://127.0.0.1:6391".into();

        let started = std::time::Instant::now();
        let result = build_task_store(&settings).await;
        let elapsed = started.elapsed();

        assert!(
            result.is_err(),
            "an unreachable shared task store must refuse to start"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(20),
            "and must fail promptly rather than hang; took {elapsed:?}"
        );
    }

    /// Switch: reporting and feedback off means no report store is opened.
    #[tokio::test]
    async fn no_report_store_when_both_consumers_are_off() {
        let mut settings = Settings::default();
        settings.report.enabled = false;
        settings.scan.feedback_persistence = false;
        let state = AppState::new(settings.clone(), CacheManager::disabled());
        let state = attach_report_store(state, &settings).await;
        assert!(
            state.report_store.is_none(),
            "no report database should be opened when neither consumer wants one"
        );
    }

    /// Switch: config reload installs nothing when disabled, which is the
    /// default — so an edited config file changes nothing until opted into.
    #[test]
    fn disabled_config_reload_installs_nothing() {
        let settings = Settings::default();
        assert!(!settings.reload.enabled, "reload is off by default");
        let state = AppState::new(settings.clone(), CacheManager::disabled());
        install_config_reload(&state, &settings, None);
        // Nothing to assert beyond "did not panic and did not install a signal
        // handler"; the observable behaviour is covered by the reload suite.
    }
}
