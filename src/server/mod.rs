//! Network frontends.

pub mod alerts;
pub mod capabilities;
pub mod deep_health;
pub mod diff;
pub mod http;
pub mod icap;
pub mod ops;
pub mod quarantine;
pub mod ratelimit;
pub mod task_store;
pub mod tasks;
pub mod tls;

use std::sync::Arc;

use crate::cache::CacheManager;
use crate::config::Settings;
use crate::report::store::ReportStore;

/// State shared by all request handlers.
#[derive(Clone)]
pub struct AppState {
    /// Live configuration. Held behind an `RwLock` so a config reload can swap
    /// it atomically — every reader gets one complete `Arc<Settings>`, never a
    /// half-updated mixture.
    settings: Arc<std::sync::RwLock<Arc<Settings>>>,
    pub cache: Arc<CacheManager>,
    /// Report database. `None` when reporting is disabled or no persistence
    /// store is configured — recording is then a no-op.
    pub report_store: Option<Arc<ReportStore>>,
    /// Registry of asynchronous scan tasks.
    pub task_store: tasks::TaskStore,
}

/// Everything about a scan that observability needs, other than the verdict
/// itself.
///
/// Grouping these removes a seven-positional-argument call where `body_size`,
/// `cache_hit` and two `&str` sat next to each other and could be transposed
/// without the compiler noticing.
#[derive(Debug, Clone, Copy)]
pub struct ScanContext<'a> {
    /// Which frontend the request arrived on.
    pub source: crate::pipeline::Source,
    /// Caller-declared Content-Type, if any.
    pub content_type: Option<&'a str>,
    /// Payload size in bytes.
    pub body_size: usize,
    /// True when the verdict came from cache rather than being computed.
    pub cache_hit: bool,
    /// SHA-256 of the scanned bytes, hex, so records for identical payloads can
    /// be correlated.
    pub payload_hash: &'a str,
    /// Tenant the scan was attributed to, `default` when tenancy is off.
    pub tenant: &'a str,
    /// Client IP as relayed by the frontend (ICAP `X-Client-IP`).
    /// `None` on the HTTP path. Attacker-controllable unless the upstream
    /// proxy sanitises it — informational, never an auth factor.
    pub client_ip: Option<&'a str>,
}

impl AppState {
    pub fn new(settings: Settings, cache: CacheManager) -> Self {
        let retention = settings.async_tasks.retention();
        Self {
            settings: Arc::new(std::sync::RwLock::new(Arc::new(settings))),
            cache: Arc::new(cache),
            report_store: None,
            task_store: tasks::TaskStore::new(retention),
        }
    }

    /// Replace the task store, so a shared backend can be attached after
    /// construction.
    ///
    /// Separate from `new` because building the Redis-backed store is `async`
    /// and can fail, while `AppState::new` is synchronous and infallible — and
    /// because tests construct an `AppState` constantly without any interest in
    /// task storage.
    pub fn with_task_store(mut self, store: tasks::TaskStore) -> Self {
        self.task_store = store;
        self
    }

    /// The current configuration.
    ///
    /// Returns a cloned `Arc` rather than a guard, so callers can hold it
    /// across an `.await` without keeping the read lock. That matters: a config
    /// reload takes the write lock, and a request parked on an awaited scan
    /// while holding a read guard would block the reload for the duration of
    /// that scan.
    ///
    /// A poisoned lock is recovered rather than propagated. The `Arc<Settings>`
    /// inside cannot be left inconsistent by a panic elsewhere, so refusing to
    /// read configuration at all — which is what unwrapping would do — would
    /// turn an unrelated panic into a dead gateway.
    pub fn settings(&self) -> Arc<Settings> {
        match self.settings.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// Replace the configuration. Used by the config reload task.
    ///
    /// The swap is a whole-`Arc` store, so a concurrent request either sees the
    /// complete old configuration or the complete new one. There is no window
    /// in which half the sections are updated — which is what makes live policy
    /// changes safe to serve mid-flight.
    pub fn replace_settings(&self, settings: Arc<Settings>) {
        match self.settings.write() {
            Ok(mut guard) => *guard = settings,
            Err(poisoned) => *poisoned.into_inner() = settings,
        }
    }

    /// Attach a report store so scan records are persisted.
    pub fn with_report_store(mut self, store: Option<Arc<ReportStore>>) -> Self {
        self.report_store = store;
        self
    }

    /// Record a scan result, if reporting is enabled.
    ///
    /// Takes a [`ScanContext`] rather than seven loose arguments. The arguments
    /// were easy to transpose — `body_size: usize` next to `cache_hit: bool`
    /// next to two `&str` — and every caller had to be read against the
    /// signature to know what each positional value meant. Failures are logged
    /// and swallowed — reporting is observability, never a correctness
    /// dependency.
    pub async fn record_scan(&self, report: &crate::pipeline::ScanReport, ctx: ScanContext<'_>) {
        // X3: fire the webhook alert if the verdict matches the trigger list.
        crate::server::alerts::fire_if_matching(report, ctx.tenant);

        // Z1: quarantine storage signal — the actual bytes are stored by
        // the scan handler (which owns them before the pipeline consumes).
        // Here we record the intent for observability.
        if report.action == crate::pipeline::Action::Quarantine {
            tracing::info!(id = %report.id, "quarantine verdict issued");
        }
        let ScanContext {
            source,
            content_type,
            body_size,
            cache_hit,
            payload_hash,
            tenant,
            client_ip,
        } = ctx;
        let format = crate::report::collector::format_from_content_type(content_type);

        // One snapshot for the whole call. Reading the settings repeatedly would
        // let a concurrent config reload change, say, `siem.enabled` between the
        // check and the export — a single scan would then be half-recorded
        // against two different configurations.
        let settings = self.settings();

        // Observability (always on): metrics + structured audit event. These
        // are cheap and independent of whether the report store is configured.
        crate::util::metrics::global().record_sourced(report, cache_hit, Some(source.name()));
        crate::util::audit::scan_event(
            report, source, &format, body_size, cache_hit, tenant, client_ip,
        );

        // SIEM export — queues and returns immediately, never blocks the scan
        // path and never affects the verdict.
        if settings.siem.enabled {
            let event = crate::util::siem::SiemEvent::from_scan(
                report, source, &format, body_size, cache_hit, tenant,
            );
            crate::util::siem::export(&event, &settings.siem);
        }

        // SLO evaluation — records the observation and raises alerts on
        // breach. Observability only: a breach never changes the verdict or
        // the action.
        crate::util::slo::observe(report, &settings.slo);

        if !settings.report.enabled {
            return;
        }
        let Some(store) = &self.report_store else {
            return;
        };

        let record = crate::report::collector::from_report_with_hash(
            report,
            source,
            &format,
            body_size,
            cache_hit,
            payload_hash,
            tenant,
        );
        if let Err(err) = store.insert(&record).await {
            tracing::warn!(error = %err, id = %report.id, "failed to record scan metadata");
        }
    }
}
