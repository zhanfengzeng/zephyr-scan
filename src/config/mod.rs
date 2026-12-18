//! Configuration loading.
//!
//! Layered, lowest precedence first:
//!
//! 1. Built-in defaults ([`Settings::default`]).
//! 2. A TOML file (`conf/zephyrscan.toml` by default).
//! 3. Environment variables prefixed `ZEPHYR_`, using `__` as the nesting
//!    separator — e.g. `ZEPHYR_SCAN__MAX_BODY_BYTES=1048576`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::Result;

/// Fully resolved runtime configuration.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Settings {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub scan: ScanConfig,
    #[serde(default)]
    pub llm: LlmConfig,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
}

/// Network listener settings.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Address the HTTP management/scan API binds to.
    pub http_addr: String,
    /// Address the ICAP listener binds to.
    pub icap_addr: String,
    /// Maximum concurrent in-flight scans.
    pub max_concurrency: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            http_addr: "0.0.0.0:8080".into(),
            icap_addr: "0.0.0.0:1344".into(),
            max_concurrency: 256,
        }
    }
}

/// Scan-pipeline behaviour.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ScanConfig {
    /// Hard cap on payload size. Anything larger is rejected outright.
    pub max_body_bytes: usize,
    /// Run the pre-check stage. Off means payloads go straight to parsing.
    pub precheck_enabled: bool,
    /// Pre-check: reject payloads whose sniffed type contradicts the declared
    /// Content-Type.
    pub precheck_type_sniff: bool,
    /// Pre-check: reject XML documents declaring DTD entities.
    pub precheck_bomb_guard: bool,
    /// Run the L1 rule engine.
    pub rules_enabled: bool,
    /// Directory containing `*.yar` rule files, loaded by the yara-x backend.
    pub rules_dir: PathBuf,
    /// Run the L2 AI analyzer. Requires a loaded model.
    pub ai_enabled: bool,
    /// Malicious probability at or above which the AI layer flags a payload.
    pub ai_threshold: f32,
    /// Score at or above which a payload is [`Verdict::Malicious`].
    ///
    /// [`Verdict::Malicious`]: crate::pipeline::Verdict::Malicious
    pub block_threshold: f32,
    /// Score at or above which a payload is [`Verdict::Suspicious`].
    ///
    /// [`Verdict::Suspicious`]: crate::pipeline::Verdict::Suspicious
    pub suspect_threshold: f32,
    /// Path to the ONNX model, used when `ai_enabled`.
    pub model_path: PathBuf,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: 32 * 1024 * 1024,
            precheck_enabled: true,
            precheck_type_sniff: true,
            precheck_bomb_guard: true,
            rules_enabled: true,
            rules_dir: PathBuf::from("rules"),
            ai_enabled: false,
            ai_threshold: 0.5,
            block_threshold: 0.8,
            suspect_threshold: 0.3,
            model_path: PathBuf::from("models/zephyrscan-v1.onnx"),
        }
    }
}

/// LLM (L3) deep-semantic analysis settings.
///
/// L3 is opt-in and slow (seconds). It exists for zero-day threats and
/// social-engineering content that pattern matching cannot catch.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct LlmConfig {
    /// Enable L3 analysis. Off by default.
    pub enabled: bool,
    /// OpenAI-compatible chat-completions endpoint.
    pub endpoint: String,
    /// API key. Read from `ZEPHYR_LLM__API_KEY` in preference to the file.
    pub api_key: String,
    /// Model name passed to the endpoint.
    pub model: String,
    /// Request timeout in seconds.
    pub timeout_secs: u64,
    /// Maximum characters of extracted text sent to the model.
    pub max_input_chars: usize,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: "https://api.openai.com/v1/chat/completions".into(),
            api_key: String::new(),
            model: "gpt-4o-mini".into(),
            timeout_secs: 30,
            max_input_chars: 8000,
        }
    }
}

/// Cache settings.
///
/// Two layers: Redis (L1) and a persistence store (L2). Reads walk L1 → L2
/// and backfill on an L2 hit. Writes fan out to both.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct CacheConfig {
    /// Master switch. Off means no caching at all.
    pub enabled: bool,
    /// Key prefix, so several deployments can share one Redis.
    pub key_prefix: String,
    /// L1 — Redis.
    pub redis: RedisConfig,
    /// L2 — persistence store. `None` disables the layer.
    pub persistence: Option<PersistenceConfig>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            key_prefix: "zephyr".into(),
            redis: RedisConfig::default(),
            persistence: None,
        }
    }
}

/// Redis (L1) settings.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RedisConfig {
    /// Redis connection string, e.g. `redis://127.0.0.1:6379`.
    pub url: String,
    /// How long a cached entry stays valid, in seconds.
    pub ttl_secs: u64,
}

impl Default for RedisConfig {
    fn default() -> Self {
        Self {
            url: "redis://127.0.0.1:6379".into(),
            ttl_secs: 3600,
        }
    }
}

/// Persistence store (L2) settings.
///
/// Exactly one backend type is active — MongoDB or a relational database.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct PersistenceConfig {
    /// Backend type: `postgres`, `mysql`, or `mongodb`.
    #[serde(rename = "type")]
    pub backend_type: PersistenceType,
    /// Connection string.
    pub url: String,
    /// Table (relational) or collection (MongoDB) name.
    pub table: String,
    /// How long an entry stays valid, in seconds. 0 means never expire.
    pub ttl_secs: u64,
}

impl Default for PersistenceConfig {
    fn default() -> Self {
        Self {
            backend_type: PersistenceType::Postgres,
            url: String::new(),
            table: "scan_cache".into(),
            ttl_secs: 0,
        }
    }
}

/// Which persistence backend to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PersistenceType {
    Postgres,
    Mysql,
    Mongodb,
}

/// Logging settings.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct LoggingConfig {
    /// `json` for structured output, `pretty` for local development.
    pub format: LogFormat,
    /// `tracing` env-filter directive, e.g. `info,zephyr_scan=debug`.
    pub level: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            format: LogFormat::Json,
            level: "info".into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Json,
    Pretty,
}

impl Settings {
    /// Load settings from an optional TOML file, then apply env overrides.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let mut builder = ::config::Config::builder();

        if let Some(path) = path {
            builder = builder.add_source(::config::File::from(path).required(false));
        }

        builder = builder.add_source(
            ::config::Environment::with_prefix("ZEPHYR")
                .prefix_separator("_")
                .separator("__"),
        );

        let raw = builder.build()?;

        // Deserialize over the defaults so a partial file still yields a
        // complete Settings. A malformed file is a hard error — silently
        // falling back to defaults would be dangerous in a security tool.
        // `try_deserialize` consumes the Config, so clone it for the
        // missing-table check that follows.
        let mut settings: Settings = raw.clone().try_deserialize()?;
        settings.apply_defaults_for_missing(&raw);
        settings.validate()?;
        Ok(settings)
    }

    /// Reject configurations that would produce nonsensical behaviour.
    fn validate(&self) -> Result<()> {
        if self.scan.suspect_threshold > self.scan.block_threshold {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "scan.suspect_threshold ({}) must not exceed scan.block_threshold ({})",
                self.scan.suspect_threshold,
                self.scan.block_threshold
            )));
        }
        if self.scan.max_body_bytes == 0 {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "scan.max_body_bytes must be greater than 0"
            )));
        }
        if self.server.max_concurrency == 0 {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "server.max_concurrency must be greater than 0"
            )));
        }
        Ok(())
    }

    /// The `config` crate replaces whole tables rather than merging them, so
    /// any table absent from the file is restored from the defaults here.
    fn apply_defaults_for_missing(&mut self, raw: &::config::Config) {
        if raw.get_table("server").is_err() {
            self.server = ServerConfig::default();
        }
        if raw.get_table("scan").is_err() {
            self.scan = ScanConfig::default();
        }
        if raw.get_table("llm").is_err() {
            self.llm = LlmConfig::default();
        }
        if raw.get_table("cache").is_err() {
            self.cache = CacheConfig::default();
        }
        if raw.get_table("logging").is_err() {
            self.logging = LoggingConfig::default();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let s = Settings::default();
        assert!(s.validate().is_ok());
        assert!(s.scan.rules_enabled);
        assert!(!s.scan.ai_enabled);
    }

    #[test]
    fn inverted_thresholds_are_rejected() {
        let mut s = Settings::default();
        s.scan.suspect_threshold = 0.9;
        s.scan.block_threshold = 0.5;
        assert!(s.validate().is_err());
    }

    #[test]
    fn zero_body_limit_is_rejected() {
        let mut s = Settings::default();
        s.scan.max_body_bytes = 0;
        assert!(s.validate().is_err());
    }

    #[test]
    fn missing_file_falls_back_to_defaults() {
        let s = Settings::load(Some(Path::new("conf/does-not-exist.toml"))).unwrap();
        assert_eq!(s.scan.max_body_bytes, ScanConfig::default().max_body_bytes);
    }
}
