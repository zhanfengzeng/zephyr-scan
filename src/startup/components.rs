//! Detection components: rules, IOC, AI, sandbox and the distribution channels.
//!
//! Each function initializes exactly one thing. They all follow the same shape —
//! check whether it is enabled, try to bring it up, log success or a warning —
//! because that shape is what makes the fail-closed/degrade distinction visible
//! at a glance instead of buried in a 700-line function.
//!
//! None of these returns an error except where a failure genuinely must stop the
//! process. The two that do are called out in their own documentation.

use zephyr_scan::config::Settings;
use zephyr_scan::Result;

/// Set the process-wide settings that other components read before they act.
///
/// Both of these must happen before anything that audits or that scans, which is
/// why they are grouped and called first:
///
/// * the audit-chain key, so every subsequent audit record is signed with the
///   operator's key rather than a default;
/// * the imported-rule observe mode, so imported findings are recorded rather
///   than blocking from the very first scan.
pub fn init_process_globals(settings: &Settings) {
    // P0-A: audit chain key from deployment config.
    zephyr_scan::util::audit_chain::init_global_chain(settings.audit.chain_key.as_bytes());

    // E4: observe mode from live config (default ON — imported rules record,
    // they do not block, until the operator escalates trust).
    zephyr_scan::pipeline::rules::set_observe_mode(settings.scan.imported_rules_observe);
}

/// Load the YARA rule corpus, and start hot reload if configured.
///
/// A corpus that fails to compile is a deployment error, so it is reported at
/// WARN and the engine falls back to the built-in rule set rather than silently
/// running with weaker rules *and saying nothing*. Failing the process outright
/// would be defensible too; the current contract is to degrade and be loud
/// about it, and this preserves that.
///
/// # Errors
///
/// Returns an error only if the engine compiled but could not be installed as
/// the global engine, which means the process would serve with no rules at all
/// while claiming otherwise.
pub fn init_rules(settings: &Settings, hot_reload_task: HotReloadSpawner) -> Result<()> {
    if !settings.scan.rules_enabled {
        return Ok(());
    }

    let scan_timeout =
        zephyr_scan::pipeline::rules::timeout_from_ms(settings.scan.rules_scan_timeout_ms);

    // V1: the imported third-party library joins under its opt-in —
    // fault-tolerant compile, real scan cost, off by default.
    let engine_result = if settings.scan.rules_imported_enabled {
        let imported = settings.scan.rules_dir.join("imported");
        zephyr_scan::pipeline::rules::RuleEngine::from_curated_plus_imported(
            &settings.scan.rules_dir,
            &imported,
        )
    } else {
        zephyr_scan::pipeline::rules::RuleEngine::from_dir(&settings.scan.rules_dir)
    };

    match engine_result {
        Ok(engine) => {
            let engine = engine.with_scan_timeout(scan_timeout);
            tracing::info!(
                rules = engine.rule_count(),
                files = engine.sources().len(),
                dir = %settings.scan.rules_dir.display(),
                scan_timeout_ms = settings.scan.rules_scan_timeout_ms,
                "yara-x rule engine loaded"
            );
            zephyr_scan::pipeline::rules::init_global(engine)?;
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                dir = %settings.scan.rules_dir.display(),
                "yara-x rule engine unavailable; falling back to built-in rules"
            );
        }
    }

    if settings.scan.rules_hot_reload {
        let rules_dir = settings.scan.rules_dir.clone();
        let ioc_dir = settings.scan.ioc_dir.clone();
        let interval = settings.scan.rules_reload_interval_secs;
        let rules_use_imported = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
            settings.scan.rules_imported_enabled,
        ));
        hot_reload_task(rules_dir, ioc_dir, interval, rules_use_imported);
        tracing::info!(interval_secs = interval, "YARA rules hot-reload enabled");
    }

    Ok(())
}

/// Spawns the rule hot-reload task.
///
/// Passed in rather than called directly so this module does not need to know
/// how the reload task is implemented, and so the decision "should hot reload
/// start" can be exercised without a running runtime.
pub type HotReloadSpawner =
    fn(std::path::PathBuf, std::path::PathBuf, u64, std::sync::Arc<std::sync::atomic::AtomicBool>);

/// Load the IOC hash blocklist and string indicators.
///
/// An additive signal: a missing corpus means no matches, never a startup
/// failure.
pub fn init_ioc(settings: &Settings) {
    if !settings.scan.ioc_enabled {
        return;
    }
    let count = zephyr_scan::pipeline::ioc::load_global(&settings.scan.ioc_dir);
    let strings = zephyr_scan::pipeline::ioc::load_string_iocs(&settings.scan.ioc_dir);
    tracing::info!(
        hashes = count,
        string_iocs = strings,
        dir = %settings.scan.ioc_dir.display(),
        "IOC blocklist loaded"
    );
}

/// Load the L2 ONNX model.
///
/// A model that fails to load must not fail open — the pipeline records the
/// failure and runs degraded, and says so.
///
/// # Errors
///
/// Only if the analyzer loaded but could not be installed globally.
pub fn init_ai(settings: &Settings) -> Result<()> {
    if !settings.scan.ai_enabled {
        return Ok(());
    }
    match zephyr_scan::pipeline::analyzer::Analyzer::load(
        &settings.scan.model_path,
        settings.scan.ai_threshold,
    ) {
        Ok(analyzer) => {
            tracing::info!(
                model = %settings.scan.model_path.display(),
                threshold = analyzer.threshold(),
                "AI analyzer loaded"
            );
            zephyr_scan::pipeline::analyzer::init_global(analyzer)?;
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                model = %settings.scan.model_path.display(),
                "AI model unavailable; running degraded"
            );
        }
    }
    Ok(())
}

/// Initialize the sandbox analyzer (optional, L3).
///
/// # Errors
///
/// Only if the client was built but could not be installed globally.
pub fn init_sandbox(settings: &Settings) -> Result<()> {
    if !settings.sandbox.enabled {
        return Ok(());
    }
    match zephyr_scan::pipeline::sandbox::HttpSandboxClient::new(&settings.sandbox) {
        Ok(sandbox) => {
            tracing::info!(
                backend = %settings.sandbox.backend,
                endpoint = %settings.sandbox.endpoint,
                "sandbox analyzer initialized"
            );
            zephyr_scan::pipeline::sandbox::init_global(Box::new(sandbox))?;
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                backend = %settings.sandbox.backend,
                "sandbox analyzer unavailable"
            );
        }
    }
    Ok(())
}

/// Start the verified rule and model distribution channels.
///
/// Both are no-ops unless enabled. They share a trust scheme — per-file
/// SHA-256, HMAC over the canonical manifest, and a monotonic sequence — and
/// both refuse to install anything that fails a check, keeping what is running.
///
/// Rule distribution is a detection-disablement channel, so the startup line
/// names whether signatures are required rather than leaving it implicit.
pub fn init_distribution(settings: &Settings) {
    if settings.rules_dist.enabled {
        tracing::info!(
            source = settings.rules_dist.source.as_str(),
            require_signature = settings.rules_dist.require_signature,
            allow_downgrade = settings.rules_dist.allow_downgrade,
            "rule distribution enabled"
        );
        zephyr_scan::pipeline::rule_dist::start(settings.rules_dist.clone());
    }

    if settings.model_dist.enabled {
        tracing::info!(
            source = settings.model_dist.source.as_str(),
            install_dir = %settings.model_dist.install_dir.display(),
            model = %settings.model_dist.model_name,
            "model distribution enabled"
        );
        zephyr_scan::pipeline::model_dist::start(
            settings.model_dist.clone(),
            settings.scan.ai_threshold,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A spawner that records that it was called, without needing a runtime.
    fn never_spawned(
        _rules: std::path::PathBuf,
        _ioc: std::path::PathBuf,
        _interval: u64,
        _imported: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        panic!("the hot-reload task must not be spawned when rules_enabled is false");
    }

    /// Switch: with rules disabled, nothing is loaded and no task is spawned.
    #[test]
    fn disabled_rules_load_nothing_and_spawn_nothing() {
        let mut settings = Settings::default();
        settings.scan.rules_enabled = false;
        settings.scan.rules_hot_reload = true; // would otherwise spawn

        init_rules(&settings, never_spawned).expect("disabled rules cannot fail");
    }

    /// Switch: the AI analyzer is skipped entirely when disabled.
    #[test]
    fn disabled_ai_is_skipped() {
        let mut settings = Settings::default();
        settings.scan.ai_enabled = false;
        // Point at something that does not exist: it must not even be read.
        settings.scan.model_path = std::path::PathBuf::from("/nonexistent/model.onnx");
        init_ai(&settings).expect("a disabled analyzer cannot fail");
    }

    /// Switch: the sandbox is skipped when disabled.
    #[test]
    fn disabled_sandbox_is_skipped() {
        let mut settings = Settings::default();
        settings.sandbox.enabled = false;
        init_sandbox(&settings).expect("a disabled sandbox cannot fail");
    }

    /// Switch: IOC loading is skipped when disabled, so a missing directory is
    /// never touched.
    #[test]
    fn disabled_ioc_is_skipped() {
        let mut settings = Settings::default();
        settings.scan.ioc_enabled = false;
        settings.scan.ioc_dir = std::path::PathBuf::from("/nonexistent/hashes");
        init_ioc(&settings);
    }

    /// Positive: process globals are set from the configuration, so a later
    /// audit record is signed with the configured key and imported rules obey
    /// the configured observe mode.
    #[test]
    fn process_globals_follow_the_configuration() {
        let mut settings = Settings::default();
        settings.audit.chain_key = "operator-key".into();
        settings.scan.imported_rules_observe = false;
        init_process_globals(&settings);

        // Observe mode is readable back; the default is ON, so setting it
        // false must actually take effect rather than being silently ignored.
        assert!(
            !zephyr_scan::pipeline::rules::observe_mode(),
            "imported_rules_observe = false must reach the engine"
        );

        settings.scan.imported_rules_observe = true;
        init_process_globals(&settings);
        assert!(zephyr_scan::pipeline::rules::observe_mode());
    }

    /// Switch: distribution is a no-op when disabled, which is the default —
    /// neither channel starts a background task.
    #[test]
    fn disabled_distribution_starts_nothing() {
        let settings = Settings::default();
        assert!(
            !settings.rules_dist.enabled,
            "rule distribution is off by default"
        );
        assert!(
            !settings.model_dist.enabled,
            "model distribution is off by default"
        );
        init_distribution(&settings);
    }
}
