//! Background tasks: SIEM export, SLO, the sandbox poller and the retention
//! sweeps.
//!
//! Each is spawned here rather than inline in `main()` so the long-running
//! parts of the process are visible in one place, and so the shutdown handles
//! they return are explicit instead of being locals that `main()` has to
//! remember to hold.

use zephyr_scan::config::Settings;
use zephyr_scan::server::AppState;

/// Handles for the background tasks that must be drained at shutdown.
///
/// Held by the caller so the drain order is visible in the shutdown sequence
/// rather than implied by which local variable happens to still be in scope.
pub struct BackgroundHandles {
    /// Signals the SIEM exporter to drain its queue and stop.
    pub siem_shutdown: tokio::sync::oneshot::Sender<()>,
    /// The SIEM exporter task, if one was started.
    pub siem_task: Option<tokio::task::JoinHandle<()>>,
}

/// Start SIEM export and log the SLO configuration.
///
/// The SIEM background task owns the socket and drains a bounded queue; a slow
/// or unreachable collector drops events rather than stalling the scan path.
/// No-op unless `siem.enabled`.
///
/// The returned handles let the shutdown sequence drain queued events before the
/// process exits (P3-5).
pub fn start_siem_and_slo(settings: &Settings) -> BackgroundHandles {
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

    BackgroundHandles {
        siem_shutdown: siem_shutdown_tx,
        siem_task,
    }
}

/// Start the sandbox background poller, if the sandbox is enabled and installed.
///
/// Pending tasks that outlive the configured timeout are expired with a warning
/// finding, which is what stops a submitted-but-never-polled task from sitting
/// in the cache forever.
pub fn start_sandbox_poller(state: &AppState, settings: &Settings) {
    if !(settings.sandbox.enabled && zephyr_scan::pipeline::sandbox::global().is_some()) {
        return;
    }
    let cache_clone = state.cache.clone();
    let task_ttl = std::time::Duration::from_secs(settings.sandbox.timeout_secs);
    tokio::spawn(async move {
        zephyr_scan::pipeline::sandbox::start_poller(cache_clone, task_ttl).await;
    });
    tracing::info!("sandbox poller started");
}

/// Start the two retention sweeps: cached verdicts, and report rows.
///
/// Both `cache.persistence.ttl_secs` and `report.retention_days` used to be dead
/// config — nothing ever deleted rows, so the tables grew without bound. These
/// two tasks make them real: the cache sweep hourly, the report sweep every six
/// hours. Failures are logged and retried on the next tick, never fatal.
pub fn start_retention_sweeps(state: &AppState, settings: &Settings) {
    start_cache_retention_sweep(state, settings);
    start_report_retention_sweep(state, settings);
}

/// Hourly purge of expired cached verdicts.
fn start_cache_retention_sweep(state: &AppState, settings: &Settings) {
    let cache = state.cache.clone();
    let ttl_secs = settings
        .cache
        .persistence
        .as_ref()
        .map(|p| p.ttl_secs)
        .unwrap_or(0);

    tokio::spawn(async move {
        // One hour between sweeps; the first runs after an hour so a restarting
        // pod does not stampede the database at boot.
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
        interval.tick().await; // the first tick completes immediately
        loop {
            interval.tick().await;
            // M5/R7: ttl_secs = 0 means "never expire", and the sweep honours it
            // by doing NOTHING. The earlier 7-day fallback contradicted the
            // documented semantics and purged rows the backends were told to
            // keep forever.
            if ttl_secs > 0 {
                // Overflow-safe: u64 seconds into i64 saturates at the chrono
                // bound rather than wrapping negative (a wrapped negative cutoff
                // sits in the future, and the first sweep would empty the
                // table).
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
        // R7: say what it actually does — nothing. The old line advertised a
        // 7-day default sweep that no longer runs.
        tracing::info!(
            "cache retention sweep registered but INACTIVE: cache.persistence.ttl_secs = 0 \
             means never expire (set a TTL to enable purging)"
        );
    }
}

/// Six-hourly purge of expired report rows, when a report store is connected.
fn start_report_retention_sweep(state: &AppState, settings: &Settings) {
    let Some(report_store) = state.report_store.clone() else {
        return;
    };
    let retention_days = settings.report.retention_days;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(6 * 3600));
        interval.tick().await;
        loop {
            interval.tick().await;
            match report_store.cleanup(retention_days).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(removed = n, "report retention sweep"),
                Err(err) => tracing::warn!(error = %err, "report retention sweep failed"),
            }
        }
    });
    tracing::info!(retention_days, "report retention sweep started (6-hourly)");
}

#[cfg(test)]
mod tests {
    use super::*;
    use zephyr_scan::cache::CacheManager;

    fn state() -> AppState {
        AppState::new(Settings::default(), CacheManager::disabled())
    }

    /// Switch: SIEM export is off by default, so no exporter task is started —
    /// and the shutdown handle is still returned, so the drain sequence has
    /// something to signal unconditionally.
    #[test]
    fn siem_off_starts_no_task_but_still_returns_a_handle() {
        let settings = Settings::default();
        assert!(!settings.siem.enabled, "SIEM export is off by default");
        let handles = start_siem_and_slo(&settings);
        assert!(
            handles.siem_task.is_none(),
            "a disabled exporter must not start a background task"
        );
    }

    /// Switch: the sandbox poller does not start when the sandbox is disabled.
    #[test]
    fn disabled_sandbox_starts_no_poller() {
        let mut settings = Settings::default();
        settings.sandbox.enabled = false;
        // Would spawn a task if the guard were wrong; the assertion is that this
        // returns without touching the global sandbox client.
        start_sandbox_poller(&state(), &settings);
        assert!(
            zephyr_scan::pipeline::sandbox::global().is_none(),
            "no sandbox client should be installed when the sandbox is disabled"
        );
    }

    /// Switch: retention sweeps are safe to start with everything off — no
    /// persistence configured, no report store connected.
    #[tokio::test]
    async fn retention_sweeps_start_cleanly_with_nothing_configured() {
        let settings = Settings::default();
        let state = state();
        assert!(state.report_store.is_none());
        start_retention_sweeps(&state, &settings);
    }

    /// Boundary: `ttl_secs = 0` means never expire, and the sweep must not
    /// compute a cutoff in that case — the earlier 7-day fallback deleted rows
    /// the configuration had promised to keep forever.
    #[test]
    fn a_zero_ttl_means_the_cache_sweep_does_nothing() {
        let settings = Settings::default();
        let ttl = settings
            .cache
            .persistence
            .as_ref()
            .map(|p| p.ttl_secs)
            .unwrap_or(0);
        assert_eq!(ttl, 0, "with no persistence configured there is no TTL");
        // The sweep's own guard is `if ttl_secs > 0`; this pins the value that
        // guard sees, so a change of default cannot quietly start purging.
    }
}
