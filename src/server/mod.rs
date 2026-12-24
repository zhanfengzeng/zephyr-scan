//! Network frontends.

pub mod http;
pub mod icap;
pub mod tasks;
pub mod tls;

use std::sync::Arc;

use crate::cache::CacheManager;
use crate::config::Settings;
use crate::report::store::ReportStore;

/// State shared by all request handlers.
#[derive(Clone)]
pub struct AppState {
    pub settings: Arc<Settings>,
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
}

impl AppState {
    pub fn new(settings: Settings, cache: CacheManager) -> Self {
        Self {
            settings: Arc::new(settings),
            cache: Arc::new(cache),
            report_store: None,
            task_store: tasks::TaskStore::new(std::time::Duration::from_secs(300)),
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
        let ScanContext {
            source,
            content_type,
            body_size,
            cache_hit,
            payload_hash,
            tenant,
        } = ctx;
        let format = crate::report::collector::format_from_content_type(content_type);

        // Observability (always on): metrics + structured audit event. These
        // are cheap and independent of whether the report store is configured.
        crate::util::metrics::global().record(report, cache_hit);
        crate::util::audit::scan_event(report, source, &format, body_size, cache_hit, tenant);

        // SIEM export — queues and returns immediately, never blocks the scan
        // path and never affects the verdict.
        if self.settings.siem.enabled {
            let event = crate::util::siem::SiemEvent::from_scan(
                report, source, &format, body_size, cache_hit, tenant,
            );
            crate::util::siem::export(&event, &self.settings.siem);
        }

        // SLO evaluation — records the observation and raises alerts on
        // breach. Observability only: a breach never changes the verdict or
        // the action.
        crate::util::slo::observe(report, &self.settings.slo);

        if !self.settings.report.enabled {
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
        );
        if let Err(err) = store.insert(&record).await {
            tracing::warn!(error = %err, id = %report.id, "failed to record scan metadata");
        }
    }
}
