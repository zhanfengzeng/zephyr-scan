//! Lightweight scan metrics, exposed in Prometheus text exposition format.
//!
//! Tracks scan counts by verdict and action, cache hits, and a latency
//! histogram. All counters are lock-free (`AtomicU64`) and safe to update from
//! the request hot path. The process-global registry is rendered by the
//! `/metrics` endpoint.
//!
//! # Format
//!
//! The renderer emits the [Prometheus text exposition format][prom] directly,
//! so no metrics library is required:
//!
//! ```text
//! # TYPE zephyrscan_scans_total counter
//! zephyrscan_scans_total{verdict="clean"} 42
//! ```
//!
//! [prom]: https://prometheus.io/docs/instrumenting/exposition_formats/

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use crate::pipeline::{Action, ScanReport, Verdict};

/// Global metrics registry.
static METRICS: OnceLock<Metrics> = OnceLock::new();

/// Access the process-global metrics, initializing on first use.
pub fn global() -> &'static Metrics {
    METRICS.get_or_init(Metrics::default)
}

/// Latency histogram bucket upper bounds (milliseconds).
const LATENCY_BUCKETS_MS: [u64; 12] = [1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000];

/// Aggregated scan metrics.
pub struct Metrics {
    scans_total: AtomicU64,
    /// Scans by frontend (P2-5): HTTP and ICAP traffic measured separately.
    scans_http: AtomicU64,
    scans_icap: AtomicU64,
    /// Cache hits per layer (P2-5): L1 (redis) vs L2 (persistence) were
    /// indistinguishable in the single cache_hits counter.
    cache_l1_hits: AtomicU64,
    cache_l2_hits: AtomicU64,
    cache_misses: AtomicU64,
    /// Y9: per-stage latency histogram buckets (simplified: 5 buckets).
    #[allow(dead_code)] // infrastructure: wired when the pipeline reports per-stage times

    /// Y7: metrics for the X-round operational features.
    alert_deliveries: AtomicU64,
    alert_failures: AtomicU64,
    mutation_probes_run: AtomicU64,
    scan_replays: AtomicU64,
    rule_sandbox_tests: AtomicU64,
    config_drift_checks: AtomicU64,
    /// Backend read/write errors (P2-5) — previously log-only, invisible to
    /// alerting while the cache silently degraded to a no-op.
    cache_backend_errors: AtomicU64,
    /// Asynchronous task-store reads and writes that failed.
    ///
    /// Deliberately separate from `cache_backend_errors`: a lost cache write
    /// costs one re-scan, whereas a lost TASK write means a caller who was told
    /// `202 Accepted` will poll an id nothing knows about. Alerting on the two
    /// together would bury the second in the noise of the first.
    task_store_errors: AtomicU64,
    verdict_clean: AtomicU64,
    verdict_suspicious: AtomicU64,
    verdict_malicious: AtomicU64,
    verdict_error: AtomicU64,
    action_allow: AtomicU64,
    action_monitor: AtomicU64,
    action_quarantine: AtomicU64,
    action_block: AtomicU64,
    shadowed: AtomicU64,
    cache_hits: AtomicU64,
    /// TLS handshakes that failed, on any listener.
    ///
    /// Counted separately from scans because a failed handshake never becomes a
    /// scan: it is the only signal an operator has that a client certificate was
    /// rejected, and without a counter that event exists only as a log line
    /// nobody greps.
    tls_handshake_failures: AtomicU64,
    /// Scans that fell back to the built-in signature set because no YARA
    /// engine is installed (P2-4) — the L1 layer collapsed, and without
    /// this counter that was invisible.
    rules_fallbacks: AtomicU64,
    /// Scans observed while the AI score distribution was drifted beyond the
    /// configured delta. Drift is operational (the metric + a warning log);
    /// it never becomes a finding on an individual scan.
    ai_drift_events: AtomicU64,
    /// Per-bucket cumulative latency counts (non-cumulative; render sums).
    latency_buckets: [AtomicU64; LATENCY_BUCKETS_MS.len()],
    latency_sum_ms: AtomicU64,
    latency_count: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            scans_total: AtomicU64::new(0),
            scans_http: AtomicU64::new(0),
            scans_icap: AtomicU64::new(0),
            cache_l1_hits: AtomicU64::new(0),
            cache_l2_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            alert_deliveries: AtomicU64::new(0),
            alert_failures: AtomicU64::new(0),
            mutation_probes_run: AtomicU64::new(0),
            scan_replays: AtomicU64::new(0),
            rule_sandbox_tests: AtomicU64::new(0),
            config_drift_checks: AtomicU64::new(0),
            cache_backend_errors: AtomicU64::new(0),
            task_store_errors: AtomicU64::new(0),
            verdict_clean: AtomicU64::new(0),
            verdict_suspicious: AtomicU64::new(0),
            verdict_malicious: AtomicU64::new(0),
            verdict_error: AtomicU64::new(0),
            action_allow: AtomicU64::new(0),
            action_monitor: AtomicU64::new(0),
            action_quarantine: AtomicU64::new(0),
            action_block: AtomicU64::new(0),
            shadowed: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            tls_handshake_failures: AtomicU64::new(0),
            rules_fallbacks: AtomicU64::new(0),
            ai_drift_events: AtomicU64::new(0),
            latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            latency_sum_ms: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
        }
    }
}

/// Outcome of one cache lookup, for metrics (P2-5).
pub enum CacheOutcome {
    L1Hit,
    L2Hit,
    Miss,
}

impl Metrics {
    /// Record a completed scan.
    pub fn record(&self, report: &ScanReport, cache_hit: bool) {
        self.record_sourced(report, cache_hit, None);
    }

    /// [`Metrics::record`] with the frontend named (`"http"` / `"icap"`,
    /// P2-5) — traffic per listener becomes observable separately.
    pub fn record_sourced(&self, report: &ScanReport, cache_hit: bool, source: Option<&str>) {
        self.scans_total.fetch_add(1, Ordering::Relaxed);
        match source {
            Some("icap") => &self.scans_icap,
            // http and anything unnamed default to the HTTP counter.
            _ => &self.scans_http,
        }
        .fetch_add(1, Ordering::Relaxed);

        match report.verdict {
            Verdict::Clean => &self.verdict_clean,
            Verdict::Suspicious => &self.verdict_suspicious,
            Verdict::Malicious => &self.verdict_malicious,
            Verdict::Error => &self.verdict_error,
        }
        .fetch_add(1, Ordering::Relaxed);

        match report.action {
            Action::Allow => &self.action_allow,
            Action::Monitor => &self.action_monitor,
            Action::Quarantine => &self.action_quarantine,
            Action::Block => &self.action_block,
        }
        .fetch_add(1, Ordering::Relaxed);

        if report.shadowed {
            self.shadowed.fetch_add(1, Ordering::Relaxed);
        }
        if cache_hit {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
        }

        // Latency histogram. Exactly ONE bucket per sample: the renderer
        // accumulates buckets into the cumulative form Prometheus expects,
        // and the old also-cumulative recording made le=10000 exceed +Inf
        // (every sample landed in every bucket it fitted, then got summed
        // again at render time).
        let ms = report.elapsed_ms;
        self.latency_sum_ms.fetch_add(ms, Ordering::Relaxed);
        self.latency_count.fetch_add(1, Ordering::Relaxed);
        for (i, bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            if ms <= *bound {
                self.latency_buckets[i].fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
    }

    /// Record a cache lookup outcome (P2-5).
    pub fn record_cache(&self, outcome: CacheOutcome) {
        match outcome {
            CacheOutcome::L1Hit => &self.cache_l1_hits,
            CacheOutcome::L2Hit => &self.cache_l2_hits,
            CacheOutcome::Miss => &self.cache_misses,
        }
        .fetch_add(1, Ordering::Relaxed);
    }

    /// Y7: record an alert delivery.
    pub fn record_alert_delivered(&self) {
        self.alert_deliveries.fetch_add(1, Ordering::Relaxed);
    }

    /// Y7: record an alert failure.
    pub fn record_alert_failure(&self) {
        self.alert_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Y7: record a mutation probe run.
    pub fn record_mutation_probe(&self) {
        self.mutation_probes_run.fetch_add(1, Ordering::Relaxed);
    }

    /// Y7: record a scan replay.
    pub fn record_scan_replay(&self) {
        self.scan_replays.fetch_add(1, Ordering::Relaxed);
    }

    /// Y7: record a rule sandbox test.
    pub fn record_rule_sandbox_test(&self) {
        self.rule_sandbox_tests.fetch_add(1, Ordering::Relaxed);
    }

    /// Y7: record a config drift check.
    pub fn record_config_drift_check(&self) {
        self.config_drift_checks.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a cache backend read/write error (P2-5).
    pub fn record_cache_error(&self) {
        self.cache_backend_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a failed async task-store read or write.
    pub fn record_task_store_error(&self) {
        self.task_store_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Async task-store operations that have failed (for tests).
    pub fn task_store_errors(&self) -> u64 {
        self.task_store_errors.load(Ordering::Relaxed)
    }

    /// Total scans recorded (for tests).
    pub fn scans_total(&self) -> u64 {
        self.scans_total.load(Ordering::Relaxed)
    }

    /// Cache hits recorded (for tests).
    pub fn cache_hits(&self) -> u64 {
        self.cache_hits.load(Ordering::Relaxed)
    }

    /// Record one scan that ran on the built-in signature fallback (P2-4).
    pub fn record_rules_fallback(&self) {
        self.rules_fallbacks.fetch_add(1, Ordering::Relaxed);
    }

    /// Scans that used the built-in fallback (for tests/status).
    pub fn rules_fallbacks(&self) -> u64 {
        self.rules_fallbacks.load(Ordering::Relaxed)
    }

    /// Record a failed TLS handshake.
    ///
    /// On an mTLS listener this is what a rejected client certificate looks
    /// like, so it is worth a counter rather than only a log line: a spike here
    /// is either a rotation gone wrong or someone probing the listener.
    pub fn record_tls_handshake_failure(&self) {
        self.tls_handshake_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// TLS handshakes that have failed (for tests).
    pub fn tls_handshake_failures(&self) -> u64 {
        self.tls_handshake_failures.load(Ordering::Relaxed)
    }

    /// Count one scan observed under AI score drift.
    pub fn record_ai_drift_event(&self) {
        self.ai_drift_events.fetch_add(1, Ordering::Relaxed);
    }

    /// Scans observed under drift (for tests and the status endpoint).
    pub fn ai_drift_events(&self) -> u64 {
        self.ai_drift_events.load(Ordering::Relaxed)
    }

    /// Verdict count for a given verdict (for tests).
    pub fn verdict_count(&self, verdict: Verdict) -> u64 {
        let c = match verdict {
            Verdict::Clean => &self.verdict_clean,
            Verdict::Suspicious => &self.verdict_suspicious,
            Verdict::Malicious => &self.verdict_malicious,
            Verdict::Error => &self.verdict_error,
        };
        c.load(Ordering::Relaxed)
    }

    /// Render all metrics in Prometheus text exposition format.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();

        out.push_str("# HELP zephyrscan_build_info Build metadata (version, immutable).\n");
        out.push_str("# TYPE zephyrscan_build_info gauge\n");
        out.push_str(&format!(
            "zephyrscan_build_info{{version=\"{}\"}} 1\n",
            env!("CARGO_PKG_VERSION")
        ));

        out.push_str("# HELP zephyrscan_scans_total Total scans completed.\n");
        out.push_str("# TYPE zephyrscan_scans_total counter\n");
        counter(
            &mut out,
            "zephyrscan_scans_total",
            &[],
            self.scans_total.load(Ordering::Relaxed),
        );
        out.push_str(
            "# HELP zephyrscan_cache_layer_hits_total Cache hits by layer \
             (l1 = redis, l2 = persistence).\n",
        );
        out.push_str("# TYPE zephyrscan_cache_layer_hits_total counter\n");
        counter(
            &mut out,
            "zephyrscan_cache_layer_hits_total",
            &[("layer", "l1")],
            self.cache_l1_hits.load(Ordering::Relaxed),
        );
        counter(
            &mut out,
            "zephyrscan_cache_layer_hits_total",
            &[("layer", "l2")],
            self.cache_l2_hits.load(Ordering::Relaxed),
        );
        out.push_str("# HELP zephyrscan_cache_misses_total Cache lookups that missed.\n");
        out.push_str("# TYPE zephyrscan_cache_misses_total counter\n");
        counter(
            &mut out,
            "zephyrscan_cache_misses_total",
            &[],
            self.cache_misses.load(Ordering::Relaxed),
        );
        out.push_str(
            "# HELP zephyrscan_cache_backend_errors_total Cache backend \
             read/write failures — a climbing rate means the cache is \
             degrading to a no-op.\n",
        );
        out.push_str("# TYPE zephyrscan_cache_backend_errors_total counter\n");
        counter(
            &mut out,
            "zephyrscan_cache_backend_errors_total",
            &[],
            self.cache_backend_errors.load(Ordering::Relaxed),
        );
        out.push_str(
            "# HELP zephyrscan_task_store_errors_total Async scan task-store              reads and writes that failed. A caller polling a task id may see              404 when this rises; the scan itself is unaffected.
",
        );
        out.push_str("# TYPE zephyrscan_task_store_errors_total counter\n");
        counter(
            &mut out,
            "zephyrscan_task_store_errors_total",
            &[],
            self.task_store_errors.load(Ordering::Relaxed),
        );

        out.push_str("# TYPE zephyrscan_scans_by_source_total counter\n");
        counter(
            &mut out,
            "zephyrscan_scans_by_source_total",
            &[("source", "http")],
            self.scans_http.load(Ordering::Relaxed),
        );
        counter(
            &mut out,
            "zephyrscan_scans_by_source_total",
            &[("source", "icap")],
            self.scans_icap.load(Ordering::Relaxed),
        );

        out.push_str("# HELP zephyrscan_verdict_total Scans by verdict.\n");
        out.push_str("# TYPE zephyrscan_verdict_total counter\n");
        for (label, c) in [
            ("clean", &self.verdict_clean),
            ("suspicious", &self.verdict_suspicious),
            ("malicious", &self.verdict_malicious),
            ("error", &self.verdict_error),
        ] {
            counter(
                &mut out,
                "zephyrscan_verdict_total",
                &[("verdict", label)],
                c.load(Ordering::Relaxed),
            );
        }

        out.push_str("# HELP zephyrscan_action_total Scans by disposition action.\n");
        out.push_str("# TYPE zephyrscan_action_total counter\n");
        for (label, c) in [
            ("allow", &self.action_allow),
            ("monitor", &self.action_monitor),
            ("quarantine", &self.action_quarantine),
            ("block", &self.action_block),
        ] {
            counter(
                &mut out,
                "zephyrscan_action_total",
                &[("action", label)],
                c.load(Ordering::Relaxed),
            );
        }

        out.push_str("# HELP zephyrscan_shadowed_total Scans downgraded by shadow mode.\n");
        out.push_str("# TYPE zephyrscan_shadowed_total counter\n");
        counter(
            &mut out,
            "zephyrscan_shadowed_total",
            &[],
            self.shadowed.load(Ordering::Relaxed),
        );

        out.push_str("# HELP zephyrscan_cache_hits_total Scans served from cache.\n");
        out.push_str("# TYPE zephyrscan_cache_hits_total counter\n");
        counter(
            &mut out,
            "zephyrscan_cache_hits_total",
            &[],
            self.cache_hits.load(Ordering::Relaxed),
        );

        out.push_str(
            "# HELP zephyrscan_rules_fallback_total Scans that ran on the built-in \
             signature set because no YARA engine was installed — the L1 layer \
             collapsed (missing rules directory or a poisoned engine lock).\n",
        );
        out.push_str("# TYPE zephyrscan_rules_fallback_total counter\n");
        counter(
            &mut out,
            "zephyrscan_rules_fallback_total",
            &[],
            self.rules_fallbacks.load(Ordering::Relaxed),
        );

        out.push_str(
            "# HELP zephyrscan_tls_handshake_failures_total TLS handshakes that failed \
             (includes client certificates rejected under mTLS).\n",
        );
        out.push_str("# TYPE zephyrscan_tls_handshake_failures_total counter\n");
        counter(
            &mut out,
            "zephyrscan_tls_handshake_failures_total",
            &[],
            self.tls_handshake_failures.load(Ordering::Relaxed),
        );

        out.push_str(
            "# HELP zephyrscan_ai_drift_events_total Scans observed while the AI score \
distribution was drifted beyond scan.ai_drift_threshold_delta. Operational \
signal only; it never changes a verdict.\n",
        );
        out.push_str("# TYPE zephyrscan_ai_drift_events_total counter\n");
        counter(
            &mut out,
            "zephyrscan_ai_drift_events_total",
            &[],
            self.ai_drift_events.load(Ordering::Relaxed),
        );

        // Latency histogram (cumulative buckets + sum + count).
        out.push_str("# HELP zephyrscan_scan_duration_ms Scan latency histogram (ms).\n");
        out.push_str("# TYPE zephyrscan_scan_duration_ms histogram\n");
        let mut cumulative = 0u64;
        for (i, bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            cumulative += self.latency_buckets[i].load(Ordering::Relaxed);
            out.push_str(&format!(
                "zephyrscan_scan_duration_ms_bucket{{le=\"{bound}\"}} {cumulative}\n"
            ));
        }
        let total = self.latency_count.load(Ordering::Relaxed);
        out.push_str(&format!(
            "zephyrscan_scan_duration_ms_bucket{{le=\"+Inf\"}} {total}\n"
        ));
        counter(
            &mut out,
            "zephyrscan_scan_duration_ms_sum",
            &[],
            self.latency_sum_ms.load(Ordering::Relaxed),
        );
        counter(&mut out, "zephyrscan_scan_duration_ms_count", &[], total);

        out
    }
}

/// Render lifecycle and SIEM/SLO state, appended to the same document.
///
/// `zephyrscan_ready` is a gauge (1 = this instance should receive traffic) so
/// a dashboard can show a rolling upgrade progressing without having to scrape
/// the `/ready` probe separately.
///
/// Kept separate from [`Metrics::render_prometheus`] so the scan counters stay
/// independent of the observability transports — the `/metrics` handler
/// concatenates both.
pub fn render_export_and_slo() -> String {
    use crate::util::{siem, slo};

    let mut out = String::new();
    let s = siem::stats();
    let o = slo::stats();

    out.push_str("# HELP zephyrscan_siem_events_total SIEM export events by outcome.\n");
    out.push_str("# TYPE zephyrscan_siem_events_total counter\n");
    for (label, value) in [
        ("queued", s.queued.load(Ordering::Relaxed)),
        ("sent", s.sent.load(Ordering::Relaxed)),
        ("dropped", s.dropped.load(Ordering::Relaxed)),
        ("failed", s.failed.load(Ordering::Relaxed)),
    ] {
        counter(
            &mut out,
            "zephyrscan_siem_events_total",
            &[("outcome", label)],
            value,
        );
    }

    // Lifecycle gauges.
    let lifecycle = crate::util::lifecycle::global();
    out.push_str(
        "# HELP zephyrscan_ready Whether this instance should receive traffic (1 = ready).\n",
    );
    out.push_str("# TYPE zephyrscan_ready gauge\n");
    out.push_str(&format!(
        "zephyrscan_ready {}\n",
        u8::from(lifecycle.is_ready())
    ));

    out.push_str("# HELP zephyrscan_in_flight_requests Requests currently being served.\n");
    out.push_str("# TYPE zephyrscan_in_flight_requests gauge\n");
    out.push_str(&format!(
        "zephyrscan_in_flight_requests {}\n",
        lifecycle.in_flight()
    ));

    out.push_str(
        "# HELP zephyrscan_lifecycle_state Current lifecycle state, 1 for the active one.\n",
    );
    out.push_str("# TYPE zephyrscan_lifecycle_state gauge\n");
    let current = lifecycle.state();
    for state in [
        crate::util::lifecycle::LifecycleState::Starting,
        crate::util::lifecycle::LifecycleState::Ready,
        crate::util::lifecycle::LifecycleState::Draining,
        crate::util::lifecycle::LifecycleState::Stopped,
    ] {
        out.push_str(&format!(
            "zephyrscan_lifecycle_state{{state=\"{}\"}} {}\n",
            state.as_str(),
            u8::from(state == current)
        ));
    }

    out.push_str("# HELP zephyrscan_slo_alerts_total SLO breach alerts by objective.\n");
    out.push_str("# TYPE zephyrscan_slo_alerts_total counter\n");
    for (label, value) in [
        ("latency", o.latency_breaches.load(Ordering::Relaxed)),
        ("error_rate", o.error_rate_breaches.load(Ordering::Relaxed)),
        ("block_rate", o.block_rate_breaches.load(Ordering::Relaxed)),
    ] {
        counter(
            &mut out,
            "zephyrscan_slo_alerts_total",
            &[("objective", label)],
            value,
        );
    }

    // Rule distribution. A rising `rejected` counter means the fleet is no
    // longer taking rule updates — which in practice means nodes are drifting
    // apart in what they can detect, so it is worth alerting on.
    let rd = crate::pipeline::rule_dist::stats();
    out.push_str("# HELP zephyrscan_rule_dist_total Rule distribution attempts by outcome.\n");
    out.push_str("# TYPE zephyrscan_rule_dist_total counter\n");
    for (label, value) in [
        ("installed", rd.installed.load(Ordering::Relaxed)),
        ("up_to_date", rd.up_to_date.load(Ordering::Relaxed)),
        ("rejected", rd.rejected.load(Ordering::Relaxed)),
        ("fetch_failed", rd.fetch_failed.load(Ordering::Relaxed)),
    ] {
        counter(
            &mut out,
            "zephyrscan_rule_dist_total",
            &[("outcome", label)],
            value,
        );
    }

    out.push_str(
        "# HELP zephyrscan_rule_dist_sequence Sequence of the installed distributed rule set.\n",
    );
    out.push_str("# TYPE zephyrscan_rule_dist_sequence gauge\n");
    out.push_str(&format!(
        "zephyrscan_rule_dist_sequence {}\n",
        crate::pipeline::rule_dist::installed_sequence()
    ));

    out
}

/// Append a single counter line.
fn counter(out: &mut String, name: &str, labels: &[(&str, &str)], value: u64) {
    out.push_str(name);
    if !labels.is_empty() {
        out.push('{');
        for (i, (k, v)) in labels.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(k);
            out.push_str("=\"");
            out.push_str(v);
            out.push('"');
        }
        out.push('}');
    }
    out.push_str(&format!(" {value}\n"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{Engine, Finding, Severity};

    fn report(verdict: Verdict, action: Action, elapsed_ms: u64) -> ScanReport {
        ScanReport {
            id: "m1".into(),
            verdict,
            score: 0.0,
            findings: vec![Finding::new(Engine::Rule, "r", Severity::Info, "m")],
            elapsed_ms,
            cached: false,
            action,
            shadowed: action == Action::Monitor && verdict == Verdict::Malicious,
            explain: None,
            coverage: Vec::new(),
        }
    }

    /// Positive: recording a scan increments the relevant counters.
    #[test]
    fn record_increments_counters() {
        let m = Metrics::default();
        m.record(&report(Verdict::Malicious, Action::Block, 12), false);
        m.record(&report(Verdict::Clean, Action::Allow, 3), true);
        assert_eq!(m.scans_total(), 2);
        assert_eq!(m.verdict_count(Verdict::Malicious), 1);
        assert_eq!(m.verdict_count(Verdict::Clean), 1);
        assert_eq!(m.cache_hits(), 1);
    }

    /// Positive: the Prometheus render contains expected metric names and
    /// labels.
    #[test]
    fn render_contains_metrics() {
        let m = Metrics::default();
        m.record(&report(Verdict::Malicious, Action::Block, 1200), false);
        let text = m.render_prometheus();
        assert!(text.contains("zephyrscan_scans_total 1"));
        assert!(text.contains("zephyrscan_verdict_total{verdict=\"malicious\"} 1"));
        assert!(text.contains("zephyrscan_action_total{action=\"block\"} 1"));
        assert!(text.contains("zephyrscan_scan_duration_ms_bucket{le=\"2500\"} 1"));
        assert!(text.contains("zephyrscan_scan_duration_ms_count 1"));
    }

    /// Negative: a fresh registry renders zeroed metrics (no panics).
    #[test]
    fn empty_registry_renders() {
        let m = Metrics::default();
        let text = m.render_prometheus();
        assert!(text.contains("zephyrscan_scans_total 0"));
        assert!(text.contains("zephyrscan_scan_duration_ms_count 0"));
    }

    /// Regression (R7): one bucket per sample. Rendering accumulates, so
    /// with N samples the +Inf bucket must equal N and le=10000 must never
    /// exceed it — the old also-cumulative recording double-counted.
    #[test]
    fn histogram_plus_inf_equals_count() {
        let m = Metrics::default();
        let mk = |ms: u64| crate::pipeline::ScanReport {
            id: "r".into(),
            verdict: crate::pipeline::Verdict::Clean,
            score: 0.0,
            findings: vec![],
            elapsed_ms: ms,
            cached: false,
            action: crate::pipeline::Action::Allow,
            shadowed: false,
            explain: None,
            coverage: Vec::new(),
        };
        for ms in [1u64, 7, 30, 200, 3_000, 40_000] {
            m.record(&mk(ms), false);
        }
        let rendered = m.render_prometheus();
        let inf = rendered
            .lines()
            .find(|l| {
                l.trim_start()
                    .starts_with("zephyrscan_scan_duration_ms_bucket")
                    && l.contains("+Inf")
            })
            .and_then(|l| l.rsplit(' ').next())
            .and_then(|v| v.parse::<u64>().ok())
            .expect("+Inf bucket present");
        let le10k = rendered
            .lines()
            .find(|l| {
                l.trim_start()
                    .starts_with("zephyrscan_scan_duration_ms_bucket")
                    && l.contains("10000")
            })
            .and_then(|l| l.rsplit(' ').next())
            .and_then(|v| v.parse::<u64>().ok())
            .expect("le=10000 bucket present");
        assert_eq!(inf, 6, "+Inf must equal the sample count");
        assert!(
            le10k <= inf,
            "le=10000 ({le10k}) must not exceed +Inf ({inf})"
        );
    }

    /// Boundary: a huge latency lands only in the +Inf / highest buckets.
    #[test]
    fn latency_buckets_are_cumulative() {
        let m = Metrics::default();
        m.record(&report(Verdict::Clean, Action::Allow, 999_999), false);
        let text = m.render_prometheus();
        // The +Inf bucket must be 1; the 10s bucket is 0.
        assert!(text.contains("zephyrscan_scan_duration_ms_bucket{le=\"+Inf\"} 1"));
        assert!(text.contains("zephyrscan_scan_duration_ms_bucket{le=\"10000\"} 0"));
    }
}
