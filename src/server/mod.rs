//! Network frontends.

pub mod http;
pub mod icap;
pub mod tasks;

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
    /// `payload_hash` is the SHA-256 of the scanned bytes (hex) so records for
    /// identical payloads can be correlated. Failures are logged and
    /// swallowed — reporting is observability, never a correctness dependency.
    pub async fn record_scan(
        &self,
        report: &crate::pipeline::ScanReport,
        source: crate::pipeline::Source,
        content_type: Option<&str>,
        body_size: usize,
        cache_hit: bool,
        payload_hash: &str,
        tenant: &str,
    ) {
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
