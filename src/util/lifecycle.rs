//! Process lifecycle: startup, readiness, draining and shutdown.
//!
//! A gateway is deployed by replacing one process with another, and that only
//! works if the outgoing instance stops receiving traffic *before* it stops
//! accepting connections. Three distinct things are involved, and conflating
//! them is what causes dropped requests during every deploy:
//!
//! | Probe | Question it answers | Endpoint |
//! |---|---|---|
//! | **Liveness** | Is this process alive, or should it be restarted? | `GET /health` |
//! | **Readiness** | Should this instance receive traffic right now? | `GET /ready` |
//!
//! `/health` answers "yes" as long as the process is running — including while
//! it is shutting down, which is correct: restarting a draining instance would
//! make things worse. `/ready` answers "no" the moment a shutdown begins, so a
//! load balancer takes the instance out of the pool while it is still able to
//! serve.
//!
//! # The rolling-upgrade sequence
//!
//! ```text
//! SIGTERM
//!    │
//!    ├─ 1. state → Draining        /ready starts returning 503
//!    │
//!    ├─ 2. sleep drain_delay       the load balancer notices and stops routing
//!    │                             (endpoint removal is asynchronous — closing
//!    │                             the listener immediately means requests are
//!    │                             still in flight towards a closed socket)
//!    │
//!    ├─ 3. stop accepting new connections, let in-flight requests finish
//!    │
//!    └─ 4. after grace_timeout, exit regardless — a stuck scan must not
//!                                hold the process open until SIGKILL
//! ```
//!
//! # Fail-closed note
//!
//! Draining is an *availability* state, not a scanning decision. In-flight
//! scans run to completion and return their real verdict; nothing is waved
//! through because the process is shutting down.

use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

/// Where the process is in its lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum LifecycleState {
    /// Initialising: config parsed, listeners not yet serving.
    Starting = 0,
    /// Serving traffic. The only state in which `/ready` reports ready.
    Ready = 1,
    /// Shutdown requested: finishing in-flight work, accepting nothing new.
    Draining = 2,
    /// Listeners closed and in-flight work finished.
    Stopped = 3,
}

impl LifecycleState {
    /// Stable identifier for probes, logs and metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            LifecycleState::Starting => "starting",
            LifecycleState::Ready => "ready",
            LifecycleState::Draining => "draining",
            LifecycleState::Stopped => "stopped",
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            1 => LifecycleState::Ready,
            2 => LifecycleState::Draining,
            3 => LifecycleState::Stopped,
            _ => LifecycleState::Starting,
        }
    }
}

/// Lifecycle tracker. Counters are lock-free and safe to touch from the
/// request hot path.
#[derive(Debug)]
pub struct Lifecycle {
    state: AtomicU8,
    /// Requests currently being served, used to report drain progress.
    in_flight: AtomicU64,
    /// Set once a drain has been requested, so a repeated signal is idempotent.
    drain_requested: AtomicU8,
    /// Config-reload generation. Bumped by a SIGHUP (or any other trigger) and
    /// watched by the reload task, so "please reload" is a counter rather than
    /// a channel that can be full, absent or dropped.
    reload_generation: AtomicU64,
    /// Reloads that succeeded, and reloads that were refused. Surfaced so an
    /// operator can tell "nothing has changed" from "your edit was rejected" —
    /// without this, a rejected config and no config change look identical.
    reloads_applied: AtomicU64,
    reloads_rejected: AtomicU64,
}

impl Default for Lifecycle {
    fn default() -> Self {
        Self::new()
    }
}

impl Lifecycle {
    /// A fresh tracker in [`LifecycleState::Starting`].
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(LifecycleState::Starting as u8),
            in_flight: AtomicU64::new(0),
            drain_requested: AtomicU8::new(0),
            reload_generation: AtomicU64::new(0),
            reloads_applied: AtomicU64::new(0),
            reloads_rejected: AtomicU64::new(0),
        }
    }

    /// Current state.
    pub fn state(&self) -> LifecycleState {
        LifecycleState::from_u8(self.state.load(Ordering::SeqCst))
    }

    /// Whether the instance should receive traffic.
    pub fn is_ready(&self) -> bool {
        self.state() == LifecycleState::Ready
    }

    /// Move to [`LifecycleState::Ready`], but only from `Starting`.
    ///
    /// Returns `false` when the transition did not happen — in particular, a
    /// process that was told to drain during startup must not then announce
    /// itself ready, or a slow start would re-advertise an instance that is
    /// already shutting down.
    pub fn mark_ready(&self) -> bool {
        self.state
            .compare_exchange(
                LifecycleState::Starting as u8,
                LifecycleState::Ready as u8,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
    }

    /// Begin draining. Idempotent — repeated SIGTERMs are harmless.
    ///
    /// Returns `true` only for the call that actually started the drain, so
    /// the shutdown sequence runs once even if several signals arrive.
    pub fn begin_drain(&self) -> bool {
        self.drain_requested.store(1, Ordering::SeqCst);
        loop {
            let current = self.state.load(Ordering::SeqCst);
            if current == LifecycleState::Stopped as u8 {
                // Already stopped; there is nothing left to drain.
                return false;
            }
            if current == LifecycleState::Draining as u8 {
                return false;
            }
            if self
                .state
                .compare_exchange(
                    current,
                    LifecycleState::Draining as u8,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_ok()
            {
                return true;
            }
        }
    }

    /// Whether a drain has been requested (even if the state has since
    /// advanced to `Stopped`).
    pub fn drain_requested(&self) -> bool {
        self.drain_requested.load(Ordering::SeqCst) == 1
    }

    /// Resolve once a drain has been requested.
    ///
    /// Used to arm the shutdown grace period at the moment the drain actually
    /// begins. Awaiting on a flag rather than on a timer started at process
    /// start is what keeps the grace period meaningful: a server that has been
    /// up for longer than `shutdown_grace_ms` must not treat every ordinary
    /// SIGTERM as a grace-period expiry.
    ///
    /// Polls rather than using a condvar because this runs exactly once, on the
    /// shutdown path, where a 10 ms granularity is far below any configured
    /// grace period and the simplicity is worth more than the wakeup latency.
    pub async fn wait_for_drain(&self) {
        while !self.drain_requested() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// Move to [`LifecycleState::Stopped`]. Terminal.
    pub fn mark_stopped(&self) {
        self.state
            .store(LifecycleState::Stopped as u8, Ordering::SeqCst);
    }

    /// Enter a request. Returns a guard that leaves it on drop.
    pub fn enter(self: &std::sync::Arc<Self>) -> InFlightGuard {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        InFlightGuard {
            lifecycle: std::sync::Arc::clone(self),
        }
    }

    /// Requests currently being served.
    pub fn in_flight(&self) -> u64 {
        self.in_flight.load(Ordering::SeqCst)
    }

    // ─── config reload signalling ────────────────────────────────────────

    /// Ask for a configuration reload.
    ///
    /// Bumps a generation counter rather than sending on a channel. A channel
    /// can be full, can be absent, and a `try_send` that fails silently loses
    /// the request; a counter cannot lose one, because the watcher compares
    /// against the generation it last handled rather than consuming a message.
    /// Ten SIGHUPs in a row therefore cause one reload attempt, not ten.
    pub fn request_reload(&self) -> u64 {
        self.reload_generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Current reload generation.
    pub fn reload_generation(&self) -> u64 {
        self.reload_generation.load(Ordering::SeqCst)
    }

    /// Resolve once the reload generation moves past `seen`.
    ///
    /// Polled at the same 10 ms granularity as [`Self::wait_for_drain`]: this
    /// runs in a background task where a wakeup measured in milliseconds is
    /// irrelevant next to how often anyone edits a config file.
    pub async fn wait_for_reload(&self, seen: u64) -> u64 {
        loop {
            let now = self.reload_generation();
            if now > seen {
                return now;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// Record that a reloaded configuration was accepted and applied.
    pub fn record_reload_applied(&self) {
        self.reloads_applied.fetch_add(1, Ordering::SeqCst);
    }

    /// Record that a reload was refused, and the running configuration kept.
    pub fn record_reload_rejected(&self) {
        self.reloads_rejected.fetch_add(1, Ordering::SeqCst);
    }

    /// How many reloads have been applied / refused.
    pub fn reload_counts(&self) -> (u64, u64) {
        (
            self.reloads_applied.load(Ordering::SeqCst),
            self.reloads_rejected.load(Ordering::SeqCst),
        )
    }
}

/// Decrements the in-flight counter when a request finishes.
pub struct InFlightGuard {
    lifecycle: std::sync::Arc<Lifecycle>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.lifecycle.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

static GLOBAL: OnceLock<std::sync::Arc<Lifecycle>> = OnceLock::new();

/// The process-global lifecycle tracker.
pub fn global() -> std::sync::Arc<Lifecycle> {
    GLOBAL
        .get_or_init(|| std::sync::Arc::new(Lifecycle::new()))
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every test uses a LOCAL tracker rather than the global one, so tests
    // running in parallel cannot interfere with each other.

    /// Positive: the normal path is starting → ready → draining → stopped.
    #[test]
    fn normal_lifecycle_transitions() {
        let lc = Lifecycle::new();
        assert_eq!(lc.state(), LifecycleState::Starting);
        assert!(!lc.is_ready());

        assert!(lc.mark_ready(), "starting → ready must succeed");
        assert_eq!(lc.state(), LifecycleState::Ready);
        assert!(lc.is_ready());

        assert!(lc.begin_drain(), "ready → draining must succeed");
        assert_eq!(lc.state(), LifecycleState::Draining);
        assert!(!lc.is_ready(), "a draining instance is not ready");

        lc.mark_stopped();
        assert_eq!(lc.state(), LifecycleState::Stopped);
        assert!(!lc.is_ready());
    }

    /// Negative: a drain requested during startup must not be undone by a
    /// late mark_ready — that would re-advertise an instance already shutting
    /// down.
    #[test]
    fn ready_cannot_override_a_requested_drain() {
        let lc = Lifecycle::new();
        assert!(lc.begin_drain(), "starting → draining is legal");
        assert!(!lc.mark_ready(), "must not become ready while draining");
        assert_eq!(lc.state(), LifecycleState::Draining);
        assert!(!lc.is_ready());
    }

    /// Boundary: repeated drain requests are idempotent and only the first
    /// reports that it started the drain.
    #[test]
    fn drain_is_idempotent() {
        let lc = Lifecycle::new();
        lc.mark_ready();
        assert!(lc.begin_drain());
        assert!(!lc.begin_drain(), "second drain must report false");
        assert!(!lc.begin_drain());
        assert!(lc.drain_requested());
        assert_eq!(lc.state(), LifecycleState::Draining);
    }

    /// Boundary: draining an already-stopped process does nothing.
    #[test]
    fn draining_after_stop_is_a_noop() {
        let lc = Lifecycle::new();
        lc.mark_stopped();
        assert!(!lc.begin_drain(), "nothing left to drain");
        assert_eq!(lc.state(), LifecycleState::Stopped);
    }

    /// Boundary: mark_ready is refused once stopped.
    #[test]
    fn stopped_is_terminal() {
        let lc = Lifecycle::new();
        lc.mark_ready();
        lc.mark_stopped();
        assert!(!lc.mark_ready(), "stopped → ready must be refused");
        assert_eq!(lc.state(), LifecycleState::Stopped);
    }

    /// Positive: the in-flight counter tracks requests and the guard releases
    /// them on drop.
    #[test]
    fn in_flight_counter_tracks_guards() {
        let lc = std::sync::Arc::new(Lifecycle::new());
        assert_eq!(lc.in_flight(), 0);
        {
            let _a = lc.enter();
            let _b = lc.enter();
            assert_eq!(lc.in_flight(), 2);
        }
        assert_eq!(lc.in_flight(), 0, "guards must release on drop");
    }

    /// Positive: state identifiers are stable, since probes and alerting
    /// rules match on them.
    #[test]
    fn state_identifiers_are_stable() {
        assert_eq!(LifecycleState::Starting.as_str(), "starting");
        assert_eq!(LifecycleState::Ready.as_str(), "ready");
        assert_eq!(LifecycleState::Draining.as_str(), "draining");
        assert_eq!(LifecycleState::Stopped.as_str(), "stopped");
    }

    /// Boundary: an out-of-range stored value decodes to Starting rather than
    /// panicking — a corrupted byte must not take the probe down.
    #[test]
    fn unknown_state_decodes_to_starting() {
        assert_eq!(LifecycleState::from_u8(200), LifecycleState::Starting);
    }

    // ─── wait_for_drain (shutdown grace period) ──────────────────────────

    /// Positive: wait_for_drain resolves promptly once a drain is requested.
    #[tokio::test]
    async fn wait_for_drain_resolves_once_draining() {
        let lc = std::sync::Arc::new(Lifecycle::new());
        lc.mark_ready();
        assert!(!lc.drain_requested());

        let waiter = {
            let lc = std::sync::Arc::clone(&lc);
            tokio::spawn(async move { lc.wait_for_drain().await })
        };

        lc.begin_drain();

        tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("wait_for_drain must resolve once draining")
            .expect("waiter task must not panic");
    }

    /// Boundary: wait_for_drain resolves immediately when the drain was already
    /// requested before it was called — the shutdown path must never block on a
    /// signal that has already arrived.
    #[tokio::test]
    async fn wait_for_drain_resolves_when_already_draining() {
        let lc = Lifecycle::new();
        lc.mark_ready();
        lc.begin_drain();
        tokio::time::timeout(std::time::Duration::from_secs(1), lc.wait_for_drain())
            .await
            .expect("must not wait when the drain has already been requested");
    }

    /// Regression: wait_for_drain does NOT resolve while the process is merely
    /// running. This is what keeps the grace period honest — the shutdown grace
    /// timer is armed when the drain begins, so a server up for longer than
    /// `shutdown_grace_ms` must not have its drain deadline already expired.
    /// Timing the grace period from process start made every ordinary SIGTERM on
    /// a long-lived process log a spurious "grace period expired" warning.
    #[tokio::test]
    async fn wait_for_drain_does_not_resolve_while_serving() {
        let lc = Lifecycle::new();
        lc.mark_ready();

        let resolved =
            tokio::time::timeout(std::time::Duration::from_millis(200), lc.wait_for_drain()).await;

        assert!(
            resolved.is_err(),
            "wait_for_drain must stay pending while the instance is only serving"
        );
        assert!(!lc.drain_requested());
        assert!(lc.is_ready(), "state must be untouched by a pending wait");
    }
}
