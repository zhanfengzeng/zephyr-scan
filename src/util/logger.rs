//! Structured logging setup.
//!
//! Two formats are supported: JSON for production ingestion, and a compact
//! pretty format for local development.
//!
//! # Redaction
//!
//! Payload bytes must never reach the log. Log identifiers, sizes, verdicts
//! and rule ids — never content. See `docs/architecture.md`.

use crate::config::{LogFormat, LoggingConfig};

/// Install the global `tracing` subscriber.
///
/// Safe to call once; subsequent calls are ignored so tests can run in the
/// same process.
pub fn init(cfg: &LoggingConfig) {
    let filter = tracing_subscriber::EnvFilter::try_new(&cfg.level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));

    let result = match cfg.format {
        LogFormat::Json => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .flatten_event(true)
            .with_current_span(false)
            .try_init(),
        LogFormat::Pretty => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(true)
            .try_init(),
    };

    // Already initialized by an earlier call — not an error.
    let _ = result;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_is_idempotent() {
        let cfg = LoggingConfig::default();
        init(&cfg);
        init(&cfg);
    }

    #[test]
    fn bad_level_falls_back_to_info() {
        let cfg = LoggingConfig {
            format: LogFormat::Pretty,
            level: "!!!not-a-filter!!!".into(),
        };
        init(&cfg);
    }
}
