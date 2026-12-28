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

use arc_swap::ArcSwap;

use crate::cache::CacheManager;
use crate::config::Settings;
use crate::report::store::ReportStore;

/// State shared by all request handlers.
#[derive(Clone)]
pub struct AppState {
    /// Live configuration, held in an [`ArcSwap`] so reading it is a lock-free
    /// atomic load rather than an `RwLock` read.
    ///
    /// # Why this is not an `RwLock`
    ///
    /// Every HTTP request reads the configuration several times, and every
    /// ICAP connection reads it several more — over sixty call sites across the
    /// request path. An `RwLock` read is not free even when uncontended: it
    /// increments and decrements a reader count in shared memory, so under
    /// concurrency that one cache line bounces between every core that is
    /// serving traffic. The configuration is read on essentially every request
    /// and written almost never, which is the worst possible ratio for a lock
    /// and the best possible one for a lock-free atomic pointer swap.
    ///
    /// `ArcSwap::load` is an atomic load of a pointer — no lock, no shared
    /// counter, nothing to contend on. Reloads are rare and pay the cost
    /// instead.
    ///
    /// The atomicity guarantee is unchanged: a swap stores a whole `Arc`, so a
    /// reader observes either the complete old configuration or the complete
    /// new one, never a mixture. (See [`AppState::settings`] on why callers
    /// must still take ONE snapshot per operation.)
    settings: Arc<ArcSwap<Settings>>,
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
            settings: Arc::new(ArcSwap::from_pointee(settings)),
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
    /// A lock-free atomic load that returns an owned `Arc`, so a caller can
    /// hold it across an `.await` without blocking anything and without paying
    /// for a lock.
    ///
    /// # Take ONE snapshot per operation
    ///
    /// This returns the configuration as of the instant it is called. Two
    /// calls can legitimately straddle a config reload and return different
    /// configurations — each one internally consistent, but the *pair* is a
    /// policy that never existed in any file.
    ///
    /// That is not hypothetical. `scan_uncached` read `llm.enabled`,
    /// `sandbox.enabled`, `llm` and `sandbox` in four separate calls, and the
    /// ICAP path read them plus `scan` six times in a single decision. A reload
    /// landing in the middle produced an engine that had decided to run the deep
    /// path under one configuration and then read the L3 settings from another
    /// — which is precisely what invariant 6 ("config reload never
    /// half-applies") says must not happen.
    ///
    /// So bind the result once at the top of a handler and use it throughout:
    ///
    /// ```ignore
    /// let settings = state.settings();   // once
    /// if settings.llm.enabled { … }       // every later read is consistent
    /// ```
    pub fn settings(&self) -> Arc<Settings> {
        self.settings.load_full()
    }

    /// Replace the configuration. Used by the config reload task.
    ///
    /// Stores a whole `Arc`, so a concurrent reader observes the complete old
    /// configuration or the complete new one. There is no window in which half
    /// the sections are updated — which is what makes live policy changes safe
    /// to serve mid-flight.
    pub fn replace_settings(&self, settings: Arc<Settings>) {
        self.settings.store(settings);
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

#[cfg(test)]
mod settings_snapshot_tests {
    use super::*;
    use crate::config::Settings;

    fn state() -> AppState {
        AppState::new(Settings::default(), CacheManager::disabled())
    }

    /// Settings where two fields always agree, so a half-applied snapshot is
    /// detectable. `max_body_bytes` and `icap_preview_bytes` are set to the same
    /// generation number in every version this test installs — a reader that
    /// ever sees them disagreeing has observed two different configurations.
    fn coherent_settings(generation: usize) -> Settings {
        let mut s = Settings::default();
        s.scan.max_body_bytes = generation;
        s.scan.icap_preview_bytes = generation;
        s.scan.request_deadline_ms = generation as u64;
        s
    }

    /// Positive: with no reload in flight, two calls return the same
    /// configuration.
    #[test]
    fn repeated_reads_agree_when_nothing_reloads() {
        let state = state();
        let a = state.settings();
        let b = state.settings();
        assert_eq!(a.scan.max_body_bytes, b.scan.max_body_bytes);
        assert_eq!(a.scan.icap_preview_bytes, b.scan.icap_preview_bytes);
        // And it is the same allocation, not two clones of a rebuilt value.
        assert!(
            Arc::ptr_eq(&a, &b),
            "repeated reads must return the same Arc, not rebuild the config"
        );
    }

    /// Positive: a replacement is visible to the next read, and carries the
    /// whole new configuration rather than a mixture.
    #[test]
    fn a_replacement_is_visible_and_complete() {
        let state = state();
        state.replace_settings(Arc::new(coherent_settings(7)));
        let seen = state.settings();
        assert_eq!(seen.scan.max_body_bytes, 7);
        assert_eq!(seen.scan.icap_preview_bytes, 7);
        assert_eq!(seen.scan.request_deadline_ms, 7);
    }

    /// Negative — the invariant this exists for: a reader must never observe a
    /// half-applied configuration, even while the config is being replaced
    /// underneath it.
    ///
    /// Every installed version has `max_body_bytes == icap_preview_bytes ==
    /// request_deadline_ms`, so any read where they disagree means the reader
    /// saw part of one configuration and part of another. That is exactly what
    /// the old `Arc<RwLock<Arc<Settings>>>` allowed across two `settings()`
    /// calls, and what the HTTP and ICAP scan paths used to do four, six and
    /// seven times inside a single decision.
    ///
    /// A single `settings()` call is atomic by construction — `ArcSwap` swaps a
    /// whole pointer — so this test pins the property the callers now rely on:
    /// ONE call yields ONE coherent configuration.
    #[test]
    fn a_single_snapshot_is_never_half_applied_under_concurrent_reloads() {
        let state = Arc::new(state());
        state.replace_settings(Arc::new(coherent_settings(1)));

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));

        // Writer: keep replacing the configuration.
        let writer = {
            let state = Arc::clone(&state);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut generation = 2usize;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    state.replace_settings(Arc::new(coherent_settings(generation)));
                    generation = generation.wrapping_add(1).max(1);
                }
            })
        };

        // Readers: every single snapshot must be internally coherent.
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let state = Arc::clone(&state);
                std::thread::spawn(move || {
                    for _ in 0..20_000 {
                        let s = state.settings();
                        assert_eq!(
                            s.scan.max_body_bytes, s.scan.icap_preview_bytes,
                            "a single settings() call returned a half-applied configuration: \
                             max_body_bytes={} but icap_preview_bytes={}",
                            s.scan.max_body_bytes, s.scan.icap_preview_bytes
                        );
                        assert_eq!(
                            s.scan.max_body_bytes as u64, s.scan.request_deadline_ms,
                            "a single settings() call mixed two configurations: \
                             max_body_bytes={} but request_deadline_ms={}",
                            s.scan.max_body_bytes, s.scan.request_deadline_ms
                        );
                    }
                })
            })
            .collect();

        for r in readers {
            r.join().expect("reader thread must not panic");
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        writer.join().expect("writer thread must not panic");
    }

    /// Boundary: the swap is visible across threads, and an `AppState` clone
    /// shares the same live configuration rather than a private copy — which is
    /// what lets the reload task update what the handlers read.
    #[test]
    fn clones_share_the_same_live_configuration() {
        let original = state();
        let clone = original.clone();

        original.replace_settings(Arc::new(coherent_settings(42)));
        assert_eq!(
            clone.settings().scan.max_body_bytes,
            42,
            "a cloned AppState must observe the reload, or the reload task updates \
             a configuration nobody reads"
        );

        clone.replace_settings(Arc::new(coherent_settings(43)));
        assert_eq!(original.settings().scan.max_body_bytes, 43);
    }
}

#[cfg(test)]
mod settings_read_cost {
    //! Not a benchmark — a relative cost check, so the claim "lock-free is
    //! cheaper" is measured rather than asserted. Ignored by default because it
    //! is timing-based and would be flaky in CI.
    //!
    //! Measured on the Windows dev box (2026-12-28, release build not needed —
    //! the ratio is what matters, not the absolute numbers):
    //!
    //! | Representation | 1 thread | 8 threads |
    //! |---|---|---|
    //! | `ArcSwap<Settings>` (now) | ~150 ns/read | **~45 ns/read** |
    //! | `RwLock<Arc<Settings>>` (before) | — | ~101 ns/read |
    //!
    //! The gap under concurrency is the point: an `RwLock` read still writes to a
    //! shared reader-count cache line, so it gets *slower* as threads are added,
    //! while the atomic load stays flat.

    use super::*;
    use crate::config::Settings;

    #[test]
    #[ignore = "timing-based; run explicitly with --ignored --nocapture"]
    fn measure_settings_read_cost() {
        let state = Arc::new(AppState::new(Settings::default(), CacheManager::disabled()));
        const N: usize = 2_000_000;

        // Single thread.
        let t = std::time::Instant::now();
        let mut acc = 0usize;
        for _ in 0..N {
            acc = acc.wrapping_add(state.settings().scan.max_body_bytes);
        }
        let single = t.elapsed();
        println!(
            "1 thread, {N} reads: {single:?} ({:?}/read)",
            single / N as u32
        );

        // Eight threads hammering the same state — this is the contention case
        // the RwLock had and ArcSwap does not.
        let t = std::time::Instant::now();
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let state = Arc::clone(&state);
                std::thread::spawn(move || {
                    let mut local = 0usize;
                    for _ in 0..N / 8 {
                        local = local.wrapping_add(state.settings().scan.max_body_bytes);
                    }
                    local
                })
            })
            .collect();
        for h in handles {
            acc = acc.wrapping_add(h.join().unwrap());
        }
        let eight = t.elapsed();
        println!(
            "8 threads, {N} total reads: {eight:?} ({:?}/read)",
            eight / N as u32
        );
        println!("(acc {acc} — kept so the reads are not optimised away)");

        // The OLD representation, measured the same way, so the comparison in
        // the doc comment above can be reproduced rather than trusted.
        let old = Arc::new(std::sync::RwLock::new(Arc::new(Settings::default())));
        let t = std::time::Instant::now();
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let old = Arc::clone(&old);
                std::thread::spawn(move || {
                    let mut local = 0usize;
                    for _ in 0..N / 8 {
                        let s = match old.read() {
                            Ok(g) => Arc::clone(&g),
                            Err(p) => Arc::clone(&p.into_inner()),
                        };
                        local = local.wrapping_add(s.scan.max_body_bytes);
                    }
                    local
                })
            })
            .collect();
        for h in handles {
            acc = acc.wrapping_add(h.join().unwrap());
        }
        let old_eight = t.elapsed();
        println!(
            "OLD RwLock, 8 threads, {N} total reads: {old_eight:?} ({:?}/read)               <- this is what every request used to pay",
            old_eight / N as u32
        );
        println!("(acc {acc})");
    }
}
