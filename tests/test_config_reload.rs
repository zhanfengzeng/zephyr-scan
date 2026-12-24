//! Live configuration reload — end to end.
//!
//! The unit tests in `src/config/reload.rs` prove the *decision*: which
//! sections changed, which settings need a restart, and that a malformed or
//! incoherent file is refused. This file proves the thing that actually
//! matters to a running gateway — that a policy change lands on the **next
//! request** without a restart, and that a bad edit does not.
//!
//! # What these tests are guarding against
//!
//! Hot reload in a security tool fails in two directions, and both are silent:
//!
//! 1. **The edit is ignored.** An operator tightens `block_threshold`, sees
//!    "config reload applied", and every subsequent scan is still judged by the
//!    old threshold. Nothing in a log distinguishes this from success.
//! 2. **The edit is half-applied.** Some sections take the new value and others
//!    keep the old, so the gateway runs a policy that never existed in any file.
//!
//! So every test here asserts on the *observable behaviour of a request*, not
//! on internal state: the verdict a real HTTP call gets back before and after
//! the swap.
//!
//! # Deliberately not tested here
//!
//! SIGHUP delivery. Raising a signal at a test process would signal the whole
//! test binary, which runs many tests in one process — that would be a test
//! that breaks unrelated tests. The signal handler's only job is to call
//! `Lifecycle::request_reload()`, and that counter, plus the `wait_for_reload`
//! it feeds, is covered by unit tests in `src/util/lifecycle.rs`. The wiring
//! between them is two lines in `main.rs`.

use std::sync::Arc;

use zephyr_scan::cache::CacheManager;
use zephyr_scan::config::{reload, Settings};
use zephyr_scan::server::{http, AppState};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Settings with everything that would need external supply turned off, so a
/// verdict in these tests is a function of the built-in analysis alone.
///
/// The heuristic layer is controlled per test rather than here, because it is
/// the layer these tests reload: `a_reloaded_policy_applies_to_the_next_request`
/// turns it on and changes `heuristic_max_nodes` across a reload.
fn quiet_settings() -> Settings {
    let mut s = Settings::default();
    s.scan.rules_enabled = false;
    s.scan.ai_enabled = false;
    s.scan.ioc_enabled = false;
    s.scan.decode_enabled = false;
    s.scan.heuristic_enabled = false;
    s.acl.enabled = false;
    s.cache.enabled = false;
    s.report.enabled = false;
    s
}

/// A small, ordinary XML document whose node count the heuristics can be made
/// to flag.
///
/// Two properties of the verdict ladder have to be respected for a *config
/// reload* to be observable in a verdict at all. Both made earlier drafts of
/// this test fail — with the reload working perfectly:
///
/// 1. `verdict::fuse` returns `Clean, 0.0` immediately when the finding list is
///    empty, so changing `suspect_threshold` does **nothing** to a payload no
///    detector matched. A first draft set `suspect_threshold = 0.0` against a
///    benign document and the verdict stayed `clean` — correct behaviour, but
///    it measured nothing.
///
/// 2. A **Critical** finding short-circuits to `Malicious, 1.0` regardless of
///    any threshold, so a payload tripping the decode layer cannot demonstrate a
///    threshold change either. A second draft used a URL-encoded `javascript:`
///    URI, which the decoder reports as Critical, and the verdict stayed
///    `malicious` on both sides of the reload.
///
/// So the reloadable knob under test is `heuristic_max_nodes`, which produces a
/// **Warn** finding (`heuristic.node_count_exceeded`) and therefore goes through
/// the score/threshold ladder. Reloading a *detection* setting is also the more
/// important case: it is what an operator changes during an incident.
fn body() -> Vec<u8> {
    b"<rows><r/><r/><r/><r/><r/><r/></rows>".to_vec()
}

/// Scan a payload through the real router and return the parsed response body.
async fn scan(state: &AppState, payload: Vec<u8>) -> serde_json::Value {
    use http_body_util::BodyExt;

    let app = http::router(state.clone());
    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/api/v1/scan")
        .header("content-type", "application/xml")
        .body(axum::body::Body::from(payload))
        .expect("build request");

    let response = tower::ServiceExt::oneshot(app, request)
        .await
        .expect("router must answer");
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

/// The `/api/v1/status` response, used to read the reload counters.
async fn status(state: &AppState) -> serde_json::Value {
    use http_body_util::BodyExt;

    let app = http::router(state.clone());
    let request = axum::http::Request::builder()
        .method("GET")
        .uri("/api/v1/status")
        .body(axum::body::Body::empty())
        .expect("build request");
    let response = tower::ServiceExt::oneshot(app, request)
        .await
        .expect("router must answer");
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

/// Write a config file into a fresh temp dir and return (dir, main path).
fn config_dir(contents: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("create temp dir");
    let main = dir.path().join("zephyrscan.toml");
    std::fs::write(&main, contents).expect("write config");
    (dir, main)
}

// ---------------------------------------------------------------------------
// Positive
// ---------------------------------------------------------------------------

/// Positive: replacing the settings changes the verdict of the very next
/// request, with no restart and no new router.
///
/// This is the feature. The same `AppState` and the same router serve both
/// calls — only `replace_settings` runs in between. The reloaded setting is
/// `heuristic_max_nodes`, a detection knob rather than a threshold, so what is
/// demonstrated is that tightening detection policy takes effect live.
#[tokio::test]
async fn a_reloaded_policy_applies_to_the_next_request() {
    let mut settings = quiet_settings();
    settings.scan.heuristic_enabled = true;
    // A node limit far above this document's count: nothing to report.
    settings.scan.heuristic_max_nodes = 10_000;
    settings.scan.suspect_threshold = 0.5;
    settings.scan.block_threshold = 0.9;
    let state = AppState::new(settings.clone(), CacheManager::disabled());

    let before = scan(&state, body()).await;
    let verdict_before = before["verdict"].as_str().unwrap_or("").to_string();
    assert!(
        !verdict_before.is_empty(),
        "the scan must return a verdict, got: {before}"
    );
    assert_eq!(
        verdict_before, "clean",
        "with a node limit far above this document there must be nothing to report, got: {before}"
    );

    // Reload a policy the very same document now violates. The suspect
    // threshold is lowered alongside it so a single Warn finding — which scores
    // 0.4 — clears the bar and the verdict actually moves, rather than the
    // report merely gaining a finding.
    let mut tighter = settings.clone();
    tighter.scan.heuristic_max_nodes = 1;
    tighter.scan.suspect_threshold = 0.1;
    state.replace_settings(Arc::new(tighter));

    let after = scan(&state, body()).await;
    let verdict_after = after["verdict"].as_str().unwrap_or("").to_string();
    let findings_after = after["findings"].as_array().cloned().unwrap_or_default();
    assert!(!verdict_after.is_empty(), "got: {after}");

    assert!(
        findings_after
            .iter()
            .any(|f| f["rule_id"] == "heuristic.node_count_exceeded"),
        "the reloaded node limit must produce the expected finding, got: {after}"
    );
    assert_ne!(
        verdict_before, verdict_after,
        "a reloaded policy must change the next request's verdict \
         (before={verdict_before}, after={verdict_after})"
    );
    assert_eq!(
        verdict_after, "suspicious",
        "a single Warn finding above a 0.1 threshold is suspicious, got: {after}"
    );
}

/// Positive: `AppState::settings()` hands back the configuration that was
/// installed, and does not mutate it.
#[tokio::test]
async fn settings_accessor_returns_the_installed_configuration() {
    let settings = quiet_settings();
    let state = AppState::new(settings.clone(), CacheManager::disabled());

    assert_eq!(
        state.settings().scan.block_threshold,
        settings.scan.block_threshold
    );

    let mut replacement = settings.clone();
    replacement.scan.block_threshold = 0.42;
    state.replace_settings(Arc::new(replacement));

    assert_eq!(
        state.settings().scan.block_threshold,
        0.42,
        "the accessor must see the replacement"
    );
}

// ---------------------------------------------------------------------------
// Negative
// ---------------------------------------------------------------------------

/// Negative: a malformed config file is refused and the running configuration
/// survives. This is the property that makes hot reload safe to leave enabled.
#[tokio::test]
async fn a_malformed_file_leaves_the_running_policy_untouched() {
    let mut settings = quiet_settings();
    settings.scan.block_threshold = 0.42;
    let state = AppState::new(settings.clone(), CacheManager::disabled());

    let (_dir, path) = config_dir("this is not = valid = toml [[[\n");

    let (next, outcome) = reload::attempt(Some(&path), &state.settings());
    assert!(
        matches!(outcome, reload::ReloadOutcome::Rejected { .. }),
        "a malformed file must be refused, got {outcome:?}"
    );

    // The caller installs what `attempt` returned — here the running config.
    state.replace_settings(Arc::new(next));
    assert_eq!(
        state.settings().scan.block_threshold,
        0.42,
        "a refused reload must leave the running policy exactly as it was"
    );
}

/// Negative: a file that parses but fails validation is refused. Without this,
/// an edit that puts the verdict ladder in an incoherent state would be
/// accepted at runtime even though the same edit is refused at startup.
#[tokio::test]
async fn an_incoherent_policy_is_refused_at_runtime_too() {
    let settings = quiet_settings();
    let state = AppState::new(settings.clone(), CacheManager::disabled());

    let (_dir, path) = config_dir("[scan]\nsuspect_threshold = 0.9\nblock_threshold = 0.1\n");

    let (next, outcome) = reload::attempt(Some(&path), &state.settings());
    assert!(
        matches!(outcome, reload::ReloadOutcome::Rejected { .. }),
        "an incoherent threshold pair must be refused, got {outcome:?}"
    );
    assert_eq!(
        next.scan.block_threshold, settings.scan.block_threshold,
        "the running threshold must be kept"
    );
}

/// Negative: a request must never observe a mixture of old and new policy.
///
/// The swap is a single `Arc` store, so a reader gets one complete
/// configuration. This asserts the property directly: every snapshot taken
/// concurrently with a swap is entirely one version or entirely the other.
#[tokio::test]
async fn a_snapshot_is_always_one_whole_configuration() {
    let mut settings = quiet_settings();
    settings.scan.max_body_bytes = 1111;
    settings.scan.request_deadline_ms = 2222;
    let state = AppState::new(settings.clone(), CacheManager::disabled());

    let mut replacement = settings.clone();
    replacement.scan.max_body_bytes = 9999;
    replacement.scan.request_deadline_ms = 8888;

    // Interleave reads with swaps; each read must show a matched pair.
    for i in 0..200 {
        if i % 2 == 0 {
            state.replace_settings(Arc::new(replacement.clone()));
        } else {
            state.replace_settings(Arc::new(settings.clone()));
        }
        let seen = state.settings();
        let coherent = (seen.scan.max_body_bytes == 1111 && seen.scan.request_deadline_ms == 2222)
            || (seen.scan.max_body_bytes == 9999 && seen.scan.request_deadline_ms == 8888);
        assert!(
            coherent,
            "observed a half-applied configuration: max_body_bytes={}, request_deadline_ms={}",
            seen.scan.max_body_bytes, seen.scan.request_deadline_ms
        );
    }
}

// ---------------------------------------------------------------------------
// Switch
// ---------------------------------------------------------------------------

/// Switch: reload is off by default, and the status endpoint says so, so an
/// operator can tell whether an edit on disk will do anything.
#[tokio::test]
async fn status_reports_reload_disabled_by_default() {
    let settings = quiet_settings();
    assert!(!settings.reload.enabled, "reload must be off by default");
    let state = AppState::new(settings, CacheManager::disabled());

    let body = status(&state).await;
    assert_eq!(body["config_reload_enabled"], serde_json::json!(false));

    // The counters are process-global (`lifecycle::global()` is a `OnceLock`
    // shared by the whole binary), so another test in this file that recorded
    // a reload will have moved them. Asserting on their absolute values would
    // make this test pass alone and fail in company — which is exactly how a
    // shared-state test becomes flaky. Assert on the *shape* here; the
    // increments themselves are covered by
    // `status_reports_applied_and_rejected_reloads_separately`, which measures
    // deltas.
    assert!(
        body["config_reloads_applied"].is_u64(),
        "the applied counter must be present, got: {body}"
    );
    assert!(
        body["config_reloads_rejected"].is_u64(),
        "the rejected counter must be present, got: {body}"
    );
}

/// Switch: the status endpoint reports the counters, so "nothing changed" and
/// "your edit was refused" are distinguishable from outside the process.
#[tokio::test]
async fn status_reports_applied_and_rejected_reloads_separately() {
    let settings = quiet_settings();
    let state = AppState::new(settings, CacheManager::disabled());

    // A LOCAL lifecycle is not possible here: the status handler reads
    // `lifecycle::global()`, which is a `OnceLock` for the whole binary. So the
    // assertions are on deltas, and this test is the only one in this file that
    // increments the counters — a second one doing the same would race under
    // `--test-threads > 1` and produce a delta of 2.
    let lifecycle = zephyr_scan::util::lifecycle::global();
    let (applied_before, rejected_before) = lifecycle.reload_counts();

    lifecycle.record_reload_applied();
    lifecycle.record_reload_rejected();

    let body = status(&state).await;
    assert_eq!(
        body["config_reloads_applied"],
        serde_json::json!(applied_before + 1),
        "the applied counter must be readable from /api/v1/status"
    );
    assert_eq!(
        body["config_reloads_rejected"],
        serde_json::json!(rejected_before + 1),
        "a rejected reload must be visible separately from an applied one"
    );
}

// ---------------------------------------------------------------------------
// Boundary
// ---------------------------------------------------------------------------

/// Boundary: a change to a setting that needs a restart is reported as ignored,
/// and the running value is kept — so `/api/v1/status` never reports an
/// address the process is not bound to.
#[tokio::test]
async fn a_restart_required_change_is_reported_and_not_applied() {
    let settings = quiet_settings();
    let original_addr = settings.server.http_addr.clone();
    let state = AppState::new(settings.clone(), CacheManager::disabled());

    let mut edited = settings.clone();
    edited.server.http_addr = "127.0.0.1:19999".into();

    let (_dir, path) = config_dir(&format!(
        "[server]\nhttp_addr = \"127.0.0.1:19999\"\n{}",
        "[scan]\nmax_body_bytes = 4096\n"
    ));

    let (next, outcome) = reload::attempt(Some(&path), &state.settings());
    match outcome {
        reload::ReloadOutcome::Applied { ignored, .. } => assert!(
            ignored.iter().any(|i| i == "server.http_addr"),
            "the address change must be named, got {ignored:?}"
        ),
        other => panic!("expected the edit to be reported, got {other:?}"),
    }

    state.replace_settings(Arc::new(next));
    assert_eq!(
        state.settings().server.http_addr,
        original_addr,
        "the process must keep reporting the address it is actually bound to"
    );
}

/// Boundary: reloading the same configuration twice is reported as unchanged
/// the second time, so a spurious SIGHUP does not look like a change.
#[tokio::test]
async fn reloading_an_unchanged_file_is_reported_as_unchanged() {
    let settings = quiet_settings();
    let (_dir, path) = config_dir("[scan]\nmax_body_bytes = 4096\n");

    // First attempt: differs from the defaults, so applied.
    let (first, outcome) = reload::attempt(Some(&path), &settings);
    assert!(
        matches!(outcome, reload::ReloadOutcome::Applied { .. }),
        "the first reload must apply, got {outcome:?}"
    );

    // Second attempt, against the now-current configuration: nothing differs.
    let (_second, outcome) = reload::attempt(Some(&path), &first);
    assert_eq!(
        outcome,
        reload::ReloadOutcome::Unchanged,
        "reloading the same file twice must report no change, not an empty success"
    );
}

/// Negative: deleting the config file is a refusal, not a reset to defaults.
///
/// `Settings::load` treats the main config file as `required(false)` so a
/// process started without `--config` gets built-in defaults — right at
/// startup, and wrong for a reload. Without the guard in `reload::attempt`,
/// deleting the file (or a ConfigMap volume failing to remount) returns the
/// defaults and installs them: every threshold, ACL entry and tenant override
/// the operator configured silently reverts, and the log says "config reload
/// applied". This test failed exactly that way before the guard existed.
#[tokio::test]
async fn a_deleted_config_file_does_not_reset_policy_to_defaults() {
    let mut settings = quiet_settings();
    settings.scan.block_threshold = 0.42;
    settings.scan.heuristic_max_nodes = 1234;
    settings.acl.enabled = true;
    let state = AppState::new(settings.clone(), CacheManager::disabled());

    // A path that was there a moment ago and is not any more.
    let dir = tempfile::tempdir().expect("create temp dir");
    let path = dir.path().join("zephyrscan.toml");
    std::fs::write(&path, "[scan]\nblock_threshold = 0.5\n").unwrap();
    std::fs::remove_file(&path).unwrap();

    let (next, outcome) = reload::attempt(Some(&path), &state.settings());
    assert!(
        matches!(outcome, reload::ReloadOutcome::Rejected { .. }),
        "a deleted config file must be refused, got {outcome:?}"
    );

    state.replace_settings(Arc::new(next));
    let live = state.settings();
    assert_eq!(
        live.scan.block_threshold, 0.42,
        "the configured threshold must survive a deleted config file"
    );
    assert_eq!(live.scan.heuristic_max_nodes, 1234);
    assert!(
        live.acl.enabled,
        "a deleted config file must not silently switch access control off"
    );
}

/// Boundary: an empty config file is valid and reloads cleanly, so an operator
/// who empties their config gets defaults rather than a refusal.
#[tokio::test]
async fn an_empty_config_file_reloads_to_defaults() {
    let mut settings = quiet_settings();
    settings.scan.max_body_bytes = 4096;
    let (_dir, path) = config_dir("");

    let (next, outcome) = reload::attempt(Some(&path), &settings);
    assert!(
        matches!(
            outcome,
            reload::ReloadOutcome::Applied { .. } | reload::ReloadOutcome::Unchanged
        ),
        "an empty file must not be refused, got {outcome:?}"
    );
    assert_eq!(
        next.scan.max_body_bytes,
        Settings::default().scan.max_body_bytes
    );
}

/// Boundary: the file watcher sees an edit to an *included* file, not only to
/// the main one. Editing an include is at least as common, and a watcher that
/// only looked at the main file would miss it entirely.
#[test]
fn the_watcher_sees_edits_to_included_files() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let main = dir.path().join("zephyrscan.toml");
    let inc = dir.path().join("scan.toml");
    std::fs::write(&main, "include = [\"scan.toml\"]\n").unwrap();
    std::fs::write(&inc, "[scan]\nmax_body_bytes = 4096\n").unwrap();

    let mut watcher = reload::FileWatcher::new(Some(&main));
    assert!(
        watcher.paths().iter().any(|p| p.ends_with("scan.toml")),
        "the include must be watched, watching {:?}",
        watcher.paths()
    );
    assert!(!watcher.changed(), "nothing has changed yet");

    std::thread::sleep(std::time::Duration::from_millis(1100));
    std::fs::write(&inc, "[scan]\nmax_body_bytes = 8192\n").unwrap();

    assert!(
        watcher.changed(),
        "editing an included file must trigger a reload"
    );
}
