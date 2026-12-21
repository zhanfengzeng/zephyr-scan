//! 配置加载。
//!
//! 分层，优先级从低到高：
//!
//! 1. 内置默认值（[`Settings::default`]）。
//! 2. TOML 文件（默认 `conf/zephyrscan.toml`）。
//! 3. 以 `ZEPHYR_` 为前缀的环境变量，用 `__` 作为嵌套分隔符 ——
//!    例如 `ZEPHYR_SCAN__MAX_BODY_BYTES=1048576`。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::Result;

/// 完全解析后的运行时配置。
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

/// 网络监听器设置。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ServerConfig {
    /// HTTP 管理/扫描 API 绑定的地址。
    pub http_addr: String,
    /// ICAP 监听器绑定的地址。
    pub icap_addr: String,
    /// 最大并发扫描数。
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

/// 预检阶段自身出错时的处理策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PrecheckErrorPolicy {
    /// 跳过预检，放行给引擎裁决。引擎仍然会扫描载荷。
    Skip,
    /// 直接拒绝载荷。用于要求严格 fail-closed 的部署。
    Reject,
}

impl Default for PrecheckErrorPolicy {
    fn default() -> Self {
        Self::Skip
    }
}

/// 扫描管线行为。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ScanConfig {
    /// 载荷大小硬上限。超过则直接拒绝。
    pub max_body_bytes: usize,
    /// 运行预检阶段。关闭则载荷直接进入解析。
    pub precheck_enabled: bool,
    /// 预检：拒绝嗅探类型与声明的 Content-Type 矛盾的载荷。
    pub precheck_type_sniff: bool,
    /// 预检：拒绝声明 DTD 实体的 XML 文档。
    pub precheck_bomb_guard: bool,
    /// 预检：允许的格式白名单。为空则不限制。
    /// 可选值：`xml`、`hl7`、`json`。
    pub precheck_allowed_types: Vec<String>,
    /// 预检：单次预检的超时预算（毫秒）。超时则跳过剩余检查，
    /// 放行给引擎（不拦截）。0 表示不限时。
    pub precheck_timeout_ms: u64,
    /// 预检：预检自身出错时的处理策略。
    /// `skip` 放行给引擎，`reject` 直接拒绝。
    pub precheck_on_error: PrecheckErrorPolicy,
    /// 运行 L1 规则引擎。
    pub rules_enabled: bool,
    /// 包含 `*.yar` 规则文件的目录，由 yara-x 后端加载。
    pub rules_dir: PathBuf,
    /// 运行 L2 AI 分析器。需要已加载的模型。
    pub ai_enabled: bool,
    /// 达到或超过此恶意概率时 AI 层标记载荷。
    pub ai_threshold: f32,
    /// 达到或超过此分数时载荷为 [`Verdict::Malicious`]。
    ///
    /// [`Verdict::Malicious`]: crate::pipeline::Verdict::Malicious
    pub block_threshold: f32,
    /// 达到或超过此分数时载荷为 [`Verdict::Suspicious`]。
    ///
    /// [`Verdict::Suspicious`]: crate::pipeline::Verdict::Suspicious
    pub suspect_threshold: f32,
    /// ONNX 模型路径，`ai_enabled` 时使用。
    pub model_path: PathBuf,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: 32 * 1024 * 1024,
            precheck_enabled: true,
            precheck_type_sniff: true,
            precheck_bomb_guard: true,
            precheck_allowed_types: vec![],
            precheck_timeout_ms: 5000,
            precheck_on_error: PrecheckErrorPolicy::Skip,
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

/// LLM（L3）深度语义分析设置。
///
/// L3 可选且慢（秒级）。用于规则匹配无法捕获的零日威胁和社工内容。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct LlmConfig {
    /// 启用 L3 分析。默认关闭。
    pub enabled: bool,
    /// OpenAI 兼容的 chat-completions 端点。
    pub endpoint: String,
    /// API 密钥。优先从 `ZEPHYR_LLM__API_KEY` 读取。
    pub api_key: String,
    /// 传递给端点的模型名。
    pub model: String,
    /// 请求超时（秒）。
    pub timeout_secs: u64,
    /// 发送给模型的提取文本最大字符数。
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

/// 缓存设置。
///
/// 两层：Redis（L1）和持久化存储（L2）。读取走 L1 → L2，
/// L2 命中时回填 L1。写入扇出到两层。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct CacheConfig {
    /// 总开关。关闭则完全不缓存。
    pub enabled: bool,
    /// 键前缀，让多个部署可以共享一个 Redis。
    pub key_prefix: String,
    /// L1 —— Redis。
    pub redis: RedisConfig,
    /// L2 —— 持久化存储。`None` 禁用该层。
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

/// Redis（L1）设置。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RedisConfig {
    /// Redis 连接字符串，例如 `redis://127.0.0.1:6379`。
    pub url: String,
    /// 缓存条目有效期（秒）。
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

/// 持久化存储（L2）设置。
///
/// 只激活一种后端类型 —— MongoDB 或关系型数据库。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct PersistenceConfig {
    /// 后端类型：`postgres`、`mysql` 或 `mongodb`。
    #[serde(rename = "type")]
    pub backend_type: PersistenceType,
    /// 连接字符串。
    pub url: String,
    /// 表名（关系型）或集合名（MongoDB）。
    pub table: String,
    /// 条目有效期（秒）。0 表示永不过期。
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

/// 使用哪种持久化后端。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PersistenceType {
    Postgres,
    Mysql,
    Mongodb,
}

/// 日志设置。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct LoggingConfig {
    /// `json` 用于结构化输出，`pretty` 用于本地开发。
    pub format: LogFormat,
    /// `tracing` env-filter 指令，例如 `info,zephyr_scan=debug`。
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
    /// 从可选的 TOML 文件加载设置，然后应用环境变量覆盖。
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

        // 在默认值之上反序列化，让部分文件仍能产出完整的 Settings。
        // 格式错误的文件是硬错误 —— 在安全工具中静默回退到默认值
        // 是危险的。`try_deserialize` 会消费 Config，所以克隆它
        // 用于后续的缺失表检查。
        let mut settings: Settings = raw.clone().try_deserialize()?;
        settings.apply_defaults_for_missing(&raw);
        settings.validate()?;
        Ok(settings)
    }

    /// 拒绝会产生无意义行为的配置。
    fn validate(&self) -> Result<()> {
        if self.scan.suspect_threshold > self.scan.block_threshold {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "scan.suspect_threshold（{}）不能超过 scan.block_threshold（{}）",
                self.scan.suspect_threshold,
                self.scan.block_threshold
            )));
        }
        if self.scan.max_body_bytes == 0 {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "scan.max_body_bytes 必须大于 0"
            )));
        }
        if self.server.max_concurrency == 0 {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "server.max_concurrency 必须大于 0"
            )));
        }
        Ok(())
    }

    /// `config` crate 会替换整个表而非合并，所以文件中缺失的表
    /// 在这里从默认值恢复。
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
