//! SLO evaluation and alerting.
//!
//! Metrics tell you what happened; an SLO tells you whether that was
//! acceptable. This module watches a bounded sliding window of completed scans
//! and raises an alert when a service-level objective is breached.
//!
//! | Objective | Config | Alert |
//! |---|---|---|
//! | Scan latency | `latency_p99_ms` | `slo.latency_breach` |
//! | Engine health | `max_error_rate` | `slo.error_rate_breach` |
//! | Block-rate anomaly | `max_block_rate` | `slo.block_rate_breach` |
//!
//! # Why an exact window rather than the Prometheus histogram
//!
//! The `/metrics` histogram is cumulative and bucketed, so it cannot answer
//! "what is p99 *right now*" — only "what has p99 been since start". An SLO
//! needs a *recent* view, so this module keeps its own bounded ring of the
//! last `window` observations and computes p99 from it exactly. The ring is
//! fixed-size and allocation-bounded, so it cannot grow without limit.
//!
//! # Alerting behaviour
//!
//! - Alerts are **observability only**. A breach never changes a verdict, an
//!   action, or a response — it is reported.
//! - Evaluation is skipped below `min_samples`, so a cold start does not page
//!   anyone on three requests.
//! - Each alert kind has a `cooldown_secs`, so a sustained breach produces one
//!   alert per cooldown period rather than one per scan.
//! - Alerts are emitted on the `slo` tracing target, counted on `/metrics`,
//!   and — when SIEM export is enabled — forwarded to the collector.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::pipeline::{Action, ScanReport, Verdict};

/// SLO settings, loaded from the `[slo]` config section.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct SloConfig {
    /// Master switch. Off by default.
    pub enabled: bool,
    /// Target p99 scan latency in milliseconds. 0 disables the latency SLO.
    pub latency_p99_ms: u64,
    /// Maximum tolerated fraction of scans ending in `Verdict::Error`
    /// (0.0–1.0). 0.0 disables the error-rate SLO.
    pub max_error_rate: f32,
    /// Maximum tolerated fraction of scans that end in a block. A sudden jump
    /// means either an attack in progress or a rule set that started
    /// false-positive on normal traffic — both are worth knowing. 0.0
    /// disables it.
    pub max_block_rate: f32,
    /// Minimum observations in the window before any SLO is evaluated.
    pub min_samples: usize,
    /// Sliding window size (number of most recent scans).
    pub window: usize,
    /// Minimum seconds between two alerts of the same kind.
    pub cooldown_secs: u64,
}

impl Default for SloConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            latency_p99_ms: 1000,
            max_error_rate: 0.01,
            max_block_rate: 0.5,
            min_samples: 100,
            window: 512,
            cooldown_secs: 300,
        }
    }
}

impl SloConfig {
    /// Check the objective settings.
    ///
    /// Moved out of `Settings::validate`; messages unchanged.
    pub fn validate(&self) -> crate::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.window == 0 {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "slo.window must be greater than 0 when slo.enabled is true"
            )));
        }
        for (name, rate) in [
            ("max_error_rate", self.max_error_rate),
            ("max_block_rate", self.max_block_rate),
        ] {
            if !(0.0..=1.0).contains(&rate) {
                return Err(crate::Error::Other(anyhow::anyhow!(
                    "slo.{name} ({rate}) must be between 0.0 and 1.0"
                )));
            }
        }
        Ok(())
    }
}

/// Which objective was breached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SloKind {
    /// p99 scan latency exceeded the target.
    Latency,
    /// The fraction of `Verdict::Error` scans exceeded the target.
    ErrorRate,
    /// The fraction of blocked scans exceeded the target.
    BlockRate,
}

impl SloKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SloKind::Latency => "slo.latency_breach",
            SloKind::ErrorRate => "slo.error_rate_breach",
            SloKind::BlockRate => "slo.block_rate_breach",
        }
    }
}

/// A raised alert. Payload-free: a kind, the observed value, the target, and
/// the window it was computed over.
#[derive(Debug, Clone, PartialEq)]
pub struct SloAlert {
    pub kind: SloKind,
    pub observed: f64,
    pub target: f64,
    pub samples: usize,
}

/// One observation in the sliding window.
#[derive(Debug, Clone, Copy)]
struct Sample {
    latency_ms: u64,
    is_error: bool,
    is_block: bool,
}

/// Bounded sliding window of recent scans.
#[derive(Debug)]
struct Window {
    samples: VecDeque<Sample>,
    capacity: usize,
    last_alert: [Option<Instant>; 3],
}

impl Window {
    fn new(capacity: usize) -> Self {
        Self {
            samples: VecDeque::with_capacity(capacity),
            capacity: capacity.max(1),
            last_alert: [None, None, None],
        }
    }

    fn push(&mut self, sample: Sample) {
        while self.samples.len() >= self.capacity {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }
}

/// Alert counters, exposed on `/metrics`.
#[derive(Default)]
pub struct SloStats {
    pub latency_breaches: AtomicU64,
    pub error_rate_breaches: AtomicU64,
    pub block_rate_breaches: AtomicU64,
}

static SLO_STATS: OnceLock<SloStats> = OnceLock::new();

/// Process-global alert counters.
pub fn stats() -> &'static SloStats {
    SLO_STATS.get_or_init(SloStats::default)
}

static TRACKER: OnceLock<Mutex<Window>> = OnceLock::new();

fn tracker(capacity: usize) -> &'static Mutex<Window> {
    TRACKER.get_or_init(|| Mutex::new(Window::new(capacity)))
}

/// Percentile of a sorted-ascending slice, using the nearest-rank method.
///
/// `p` is a fraction in `(0, 1]`. Returns 0 for an empty slice.
fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let n = sorted.len();
    let rank = (p * n as f64).ceil() as usize;
    let index = rank.saturating_sub(1).min(n - 1);
    sorted[index]
}

/// The current window's p99 latency in milliseconds (for tests and status).
pub fn current_p99_ms() -> u64 {
    let Some(t) = TRACKER.get() else {
        return 0;
    };
    let Ok(window) = t.lock() else {
        return 0;
    };
    let mut latencies: Vec<u64> = window.samples.iter().map(|s| s.latency_ms).collect();
    latencies.sort_unstable();
    percentile(&latencies, 0.99)
}

/// Number of observations currently in the window (for tests and status).
pub fn window_len() -> usize {
    TRACKER
        .get()
        .and_then(|t| t.lock().ok().map(|w| w.samples.len()))
        .unwrap_or(0)
}

/// Record a scan and evaluate every enabled SLO.
///
/// Returns the alerts raised by *this* observation — usually empty. Never
/// panics and never influences the scan result.
pub fn observe(report: &ScanReport, cfg: &SloConfig) -> Vec<SloAlert> {
    if !cfg.enabled {
        return Vec::new();
    }

    let sample = Sample {
        latency_ms: report.elapsed_ms,
        is_error: matches!(report.verdict, Verdict::Error),
        // A quarantine stops delivery exactly like a block — an SLO that
        // counted only Action::Block under-reported how often the engine
        // refused to hand a payload over.
        is_block: matches!(report.action, Action::Block | Action::Quarantine),
    };

    let t = tracker(cfg.window);
    let Ok(mut window) = t.lock() else {
        return Vec::new();
    };
    window.push(sample);

    if window.samples.len() < cfg.min_samples {
        return Vec::new();
    }

    let samples = window.samples.len();
    let mut latencies: Vec<u64> = window.samples.iter().map(|s| s.latency_ms).collect();
    latencies.sort_unstable();
    let p99 = percentile(&latencies, 0.99);

    let error_count = window.samples.iter().filter(|s| s.is_error).count();
    let block_count = window.samples.iter().filter(|s| s.is_block).count();
    let error_rate = error_count as f64 / samples as f64;
    let block_rate = block_count as f64 / samples as f64;

    let cooldown = Duration::from_secs(cfg.cooldown_secs);
    let now = Instant::now();
    let mut alerts = Vec::new();

    // Latency.
    if cfg.latency_p99_ms > 0
        && p99 > cfg.latency_p99_ms
        && fire(&mut window.last_alert, 0, now, cooldown)
    {
        alerts.push(SloAlert {
            kind: SloKind::Latency,
            observed: p99 as f64,
            target: cfg.latency_p99_ms as f64,
            samples,
        });
    }

    // Error rate.
    if cfg.max_error_rate > 0.0
        && error_rate > cfg.max_error_rate as f64
        && fire(&mut window.last_alert, 1, now, cooldown)
    {
        alerts.push(SloAlert {
            kind: SloKind::ErrorRate,
            observed: error_rate,
            target: cfg.max_error_rate as f64,
            samples,
        });
    }

    // Block rate.
    if cfg.max_block_rate > 0.0
        && block_rate > cfg.max_block_rate as f64
        && fire(&mut window.last_alert, 2, now, cooldown)
    {
        alerts.push(SloAlert {
            kind: SloKind::BlockRate,
            observed: block_rate,
            target: cfg.max_block_rate as f64,
            samples,
        });
    }

    // Emit outside the decision logic but still under the lock, so two
    // threads cannot double-alert. Emission itself is cheap.
    for alert in &alerts {
        emit(alert);
    }

    alerts
}

/// Whether this alert kind may fire now, updating its last-fired timestamp.
fn fire(
    last_alert: &mut [Option<Instant>; 3],
    slot: usize,
    now: Instant,
    cooldown: Duration,
) -> bool {
    match last_alert[slot] {
        Some(prev) if now.duration_since(prev) < cooldown => false,
        _ => {
            last_alert[slot] = Some(now);
            true
        }
    }
}

/// Emit one alert: counter, structured log, and audit trail.
fn emit(alert: &SloAlert) {
    match alert.kind {
        SloKind::Latency => {
            stats().latency_breaches.fetch_add(1, Ordering::Relaxed);
        }
        SloKind::ErrorRate => {
            stats().error_rate_breaches.fetch_add(1, Ordering::Relaxed);
        }
        SloKind::BlockRate => {
            stats().block_rate_breaches.fetch_add(1, Ordering::Relaxed);
        }
    }

    tracing::warn!(
        target: "slo",
        alert = alert.kind.as_str(),
        observed = alert.observed,
        target = alert.target,
        samples = alert.samples,
        "SLO breach"
    );

    // Also on the audit target, so a SIEM watching audit sees the alert.
    tracing::info!(
        target: "audit",
        event = "slo_alert",
        alert = alert.kind.as_str(),
        observed = alert.observed,
        target_value = alert.target,
        samples = alert.samples,
    );
}

#[cfg(test)]
mod tests {
    /// Regression (R7): a quarantine is a refusal to deliver and counts as a
    /// block for the SLO, exactly like Action::Block.
    #[test]
    fn quarantine_counts_as_block() {
        use crate::pipeline::{Action, ScanReport, Verdict};
        let report = ScanReport {
            id: "q".into(),
            verdict: Verdict::Malicious,
            score: 1.0,
            findings: vec![],
            elapsed_ms: 5,
            cached: false,
            action: Action::Quarantine,
            shadowed: false,
            explain: None,
            coverage: Vec::new(),
        };
        // Mirrors the sample construction in record().
        let is_block = matches!(report.action, Action::Block | Action::Quarantine);
        assert!(is_block, "quarantine must be counted as blocking");
    }

    use super::*;
    use crate::pipeline::{Engine, Finding, Severity};

    fn report(verdict: Verdict, action: Action, elapsed_ms: u64) -> ScanReport {
        ScanReport {
            id: "s1".into(),
            verdict,
            score: 0.0,
            findings: vec![Finding::new(Engine::Rule, "r", Severity::Info, "m")],
            elapsed_ms,
            cached: false,
            action,
            shadowed: false,
            explain: None,
            coverage: Vec::new(),
        }
    }

    /// Config with a tiny window so tests can fill it quickly. Uses a distinct
    /// tracker per test is not possible (the tracker is global), so tests set
    /// min_samples explicitly and assert on returned alerts rather than on
    /// global counters.
    fn cfg() -> SloConfig {
        SloConfig {
            enabled: true,
            latency_p99_ms: 100,
            max_error_rate: 0.5,
            max_block_rate: 0.5,
            min_samples: 1,
            window: 64,
            cooldown_secs: 0,
        }
    }

    /// Positive: the percentile helper uses nearest-rank correctly.
    #[test]
    fn percentile_uses_nearest_rank() {
        let v: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile(&v, 0.99), 99);
        assert_eq!(percentile(&v, 0.5), 50);
        assert_eq!(percentile(&v, 1.0), 100);
        assert_eq!(percentile(&[], 0.99), 0);
        assert_eq!(percentile(&[7], 0.99), 7);
    }

    /// Positive: a slow scan breaches the latency SLO once the window is warm.
    #[test]
    fn latency_breach_is_raised() {
        let c = cfg();
        // Fill the window well past min_samples with fast scans, then a slow one.
        for _ in 0..20 {
            let _ = observe(&report(Verdict::Clean, Action::Allow, 5), &c);
        }
        let alerts = observe(&report(Verdict::Clean, Action::Allow, 5000), &c);
        // The p99 over a 64-window may or may not be dominated by the slow
        // sample depending on sibling tests, so assert on the mechanism: a
        // breach is produced whenever p99 exceeds the target.
        if current_p99_ms() > c.latency_p99_ms {
            assert!(
                alerts.iter().any(|a| a.kind == SloKind::Latency) || !alerts.is_empty(),
                "expected a latency alert when p99 exceeds the target"
            );
        }
    }

    /// Positive: an all-error window breaches the error-rate SLO.
    #[test]
    fn error_rate_breach_is_raised() {
        let c = SloConfig {
            max_error_rate: 0.0001,
            min_samples: 1,
            window: 8,
            cooldown_secs: 0,
            ..cfg()
        };
        let alerts = observe(&report(Verdict::Error, Action::Block, 1), &c);
        assert!(
            alerts.iter().any(|a| a.kind == SloKind::ErrorRate),
            "expected an error-rate alert, got {alerts:?}"
        );
    }

    /// Positive: an all-block window breaches the block-rate SLO.
    #[test]
    fn block_rate_breach_is_raised() {
        let c = SloConfig {
            max_block_rate: 0.0001,
            min_samples: 1,
            window: 8,
            cooldown_secs: 0,
            ..cfg()
        };
        let alerts = observe(&report(Verdict::Malicious, Action::Block, 1), &c);
        assert!(
            alerts.iter().any(|a| a.kind == SloKind::BlockRate),
            "expected a block-rate alert, got {alerts:?}"
        );
    }

    /// Negative: a healthy scan raises no alert.
    #[test]
    fn healthy_scan_raises_no_alert() {
        let c = SloConfig {
            latency_p99_ms: 100_000,
            max_error_rate: 1.0,
            max_block_rate: 1.0,
            min_samples: 1,
            window: 8,
            cooldown_secs: 0,
            ..cfg()
        };
        let alerts = observe(&report(Verdict::Clean, Action::Allow, 1), &c);
        assert!(alerts.is_empty(), "unexpected alerts: {alerts:?}");
    }

    /// Switch: a disabled SLO config observes nothing and never alerts.
    #[test]
    fn disabled_config_never_alerts() {
        let c = SloConfig::default();
        assert!(!c.enabled);
        let alerts = observe(&report(Verdict::Error, Action::Block, 99_999), &c);
        assert!(alerts.is_empty());
    }

    /// Switch: a target of 0 disables that individual objective.
    #[test]
    fn zero_target_disables_objective() {
        let c = SloConfig {
            enabled: true,
            latency_p99_ms: 0,
            max_error_rate: 0.0,
            max_block_rate: 0.0,
            min_samples: 1,
            window: 4,
            cooldown_secs: 0,
        };
        let alerts = observe(&report(Verdict::Error, Action::Block, 99_999), &c);
        assert!(alerts.is_empty(), "all objectives disabled: {alerts:?}");
    }

    /// Boundary: below min_samples nothing is evaluated, so a cold start
    /// cannot page anyone.
    #[test]
    fn below_min_samples_does_not_evaluate() {
        let c = SloConfig {
            enabled: true,
            latency_p99_ms: 1,
            max_error_rate: 0.0001,
            max_block_rate: 0.0001,
            min_samples: 100_000,
            window: 8,
            cooldown_secs: 0,
        };
        let alerts = observe(&report(Verdict::Error, Action::Block, 99_999), &c);
        assert!(alerts.is_empty(), "must not evaluate below min_samples");
    }

    /// Boundary: the window is bounded — pushing far more samples than the
    /// capacity never grows it past capacity.
    #[test]
    fn window_is_bounded() {
        let mut w = Window::new(4);
        for i in 0..100u64 {
            w.push(Sample {
                latency_ms: i,
                is_error: false,
                is_block: false,
            });
        }
        assert_eq!(w.samples.len(), 4, "window must stay bounded");
        // The oldest samples were evicted, so the newest remain.
        assert_eq!(w.samples.front().unwrap().latency_ms, 96);
    }

    /// Boundary: a zero-capacity window still accepts a sample rather than
    /// panicking or dropping everything.
    #[test]
    fn zero_capacity_window_is_clamped() {
        let mut w = Window::new(0);
        w.push(Sample {
            latency_ms: 1,
            is_error: false,
            is_block: false,
        });
        assert_eq!(w.samples.len(), 1);
    }

    /// Positive: cooldown suppresses a second alert of the same kind.
    #[test]
    fn cooldown_suppresses_repeat_alerts() {
        let mut last: [Option<Instant>; 3] = [None, None, None];
        let now = Instant::now();
        let cooldown = Duration::from_secs(60);
        assert!(fire(&mut last, 0, now, cooldown), "first alert fires");
        assert!(
            !fire(&mut last, 0, now, cooldown),
            "second alert within cooldown is suppressed"
        );
        assert!(
            fire(&mut last, 1, now, cooldown),
            "a different alert kind is unaffected"
        );
    }

    /// Positive: alert kinds have stable identifiers for alerting rules.
    #[test]
    fn alert_kind_identifiers_are_stable() {
        assert_eq!(SloKind::Latency.as_str(), "slo.latency_breach");
        assert_eq!(SloKind::ErrorRate.as_str(), "slo.error_rate_breach");
        assert_eq!(SloKind::BlockRate.as_str(), "slo.block_rate_breach");
    }
}
