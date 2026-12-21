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
    #[serde(default)]
    pub report: ReportConfig,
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
    /// 运行启发式分析（L1.5）。关闭则仅依赖规则匹配和 AI 推理。
    pub heuristic_enabled: bool,
    /// 启发式分析：最大允许嵌套深度。超过则告警。
    pub heuristic_max_depth: usize,
    /// 启发式分析：最大允许节点数。超过则告警。
    pub heuristic_max_nodes: usize,
    /// 启发式分析：字段值熵值阈值。超过则告警（高熵 = 可能编码/混淆）。
    pub heuristic_entropy_threshold: f64,
    /// 启发式分析：最大允许字段值长度（字节）。超过则告警。
    pub heuristic_max_field_len: usize,
    /// 流式接收：首次尝试判定的窗口大小（KB）。
    /// 收到足够数据后即尝试判定，不等待完整文件。
    pub stream_window_kb: usize,
    /// 流式接收：是否允许早期判定。
    /// `true`（默认）：收到足够数据就判定，命中即返回，不等待完整文件。
    /// `false`：始终等待完整文件，确保不遗漏尾部威胁。
    pub stream_early_verdict: bool,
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
            heuristic_enabled: true,
            heuristic_max_depth: 20,
            heuristic_max_nodes: 100_000,
            heuristic_entropy_threshold: 4.5,
            heuristic_max_field_len: 4096,
            stream_window_kb: 64,
            stream_early_verdict: true,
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

/// 日志输出目标。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogOutput {
    /// 仅输出到 stdout。容器部署推荐。
    Stdout,
    /// 仅输出到文件。传统部署推荐。
    File,
    /// 同时输出到 stdout 和文件。
    Both,
}

impl Default for LogOutput {
    fn default() -> Self {
        Self::Stdout
    }
}

/// 日志轮转策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RotationPolicy {
    /// 按天轮转。
    Daily,
    /// 按小时轮转。
    Hourly,
    /// 按文件大小轮转。
    Size,
}

impl Default for RotationPolicy {
    fn default() -> Self {
        Self::Daily
    }
}

/// 日志文件输出设置。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct LogFileConfig {
    /// 日志文件路径。目录不存在时自动创建。
    pub path: PathBuf,
    /// 启用日志轮转。关闭则日志持续追加到同一文件，永不轮转。
    pub rotation_enabled: bool,
    /// 轮转策略：`daily`、`hourly` 或 `size`。仅 `rotation_enabled = true` 时生效。
    pub rotation: RotationPolicy,
    /// 按大小轮转时的单文件上限（MB）。仅 `rotation = "size"` 时生效。
    pub max_size_mb: u64,
    /// 保留历史日志文件数。超过时删除最旧的。0 表示不限。
    pub max_files: u32,
    /// 历史日志保留天数。0 表示不限。
    pub max_age_days: u32,
    /// 是否用 gzip 压缩历史日志文件。仅 `rotation_enabled = true` 时生效。
    pub compress: bool,
}

impl Default for LogFileConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("/var/log/zephyr-scan/zephyr-scan.log"),
            rotation_enabled: true,
            rotation: RotationPolicy::Daily,
            max_size_mb: 100,
            max_files: 30,
            max_age_days: 90,
            compress: true,
        }
    }
}

/// 日志设置。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct LoggingConfig {
    /// `json` 用于结构化输出，`pretty` 用于本地开发。
    pub format: LogFormat,
    /// `tracing` env-filter 指令，例如 `info,zephyr_scan=debug`。
    pub level: String,
    /// 输出目标：`stdout`、`file` 或 `both`。
    pub output: LogOutput,
    /// 文件输出设置。`output` 为 `stdout` 时忽略。
    pub file: LogFileConfig,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            format: LogFormat::Json,
            level: "info".into(),
            output: LogOutput::Stdout,
            file: LogFileConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Json,
    Pretty,
}

/// 报表配置。
///
/// 报表功能记录每次扫描的元数据（不含载荷内容），支持命令行和 HTTP API 查询。
/// 需要持久化存储才能查询到历史数据 —— 复用 `cache.persistence` 连接。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ReportConfig {
    /// 是否暴露报表 HTTP API。默认关闭。
    pub api_enabled: bool,
    /// 数据保留天数。0 表示永久保留。
    pub retention_days: u32,
}

impl Default for ReportConfig {
    fn default() -> Self {
        Self {
            api_enabled: false,
            retention_days: 90,
        }
    }
}

impl Settings {
    /// 从可选的 TOML 文件加载设置，然后应用环境变量覆盖。
    ///
    /// 支持在主配置文件中通过 `include` 键引入外部 TOML 文件：
    ///
    /// ```toml
    /// # 引入其他配置文件（路径相对于主配置文件）
    /// include = ["cache.toml", "logging.toml"]
    /// ```
    ///
    /// 合并优先级（从低到高）：
    /// 1. 引入的文件（按声明顺序，后面的覆盖前面的）
    /// 2. 主配置文件（覆盖引入文件）
    /// 3. 环境变量 `ZEPHYR_*`（最高优先级）
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let mut builder = ::config::Config::builder();

        if let Some(path) = path {
            // 先加载主文件，提取 include 列表。
            let include_paths = extract_includes(path)?;

            // 引入的文件优先级低于主文件，所以先添加。
            for inc in &include_paths {
                let resolved = resolve_include_path(path, inc);
                builder = builder.add_source(::config::File::from(resolved).required(false));
            }

            // 主文件覆盖引入文件。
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

/// 从主配置文件提取 `include` 列表。
///
/// 文件不存在或解析失败时返回空列表（不致命 —— 主文件可能不存在）。
fn extract_includes(path: &Path) -> Result<Vec<String>> {
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return Ok(vec![]),
    };

    let value: toml::Value = match content.parse() {
        Ok(v) => v,
        Err(e) => {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "配置文件 {} 解析失败：{e}",
                path.display()
            )));
        }
    };

    let includes = value
        .get("include")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    Ok(includes)
}

/// 将引入路径解析为绝对路径。
///
/// 相对路径相对于主配置文件的目录。
fn resolve_include_path(main_path: &Path, include: &str) -> PathBuf {
    let inc = Path::new(include);
    if inc.is_absolute() {
        inc.to_path_buf()
    } else {
        main_path
            .parent()
            .unwrap_or(Path::new("."))
            .join(inc)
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

    #[test]
    fn include_merges_external_config() {
        let dir = std::env::temp_dir().join("zephyr_include_test");
        std::fs::create_dir_all(&dir).unwrap();

        // 被引入的文件
        let inc_path = dir.join("inc.toml");
        std::fs::write(
            &inc_path,
            "[server]\nmax_concurrency = 128\n",
        )
        .unwrap();

        // 主文件
        let main_path = dir.join("main.toml");
        std::fs::write(
            &main_path,
            "include = [\"inc.toml\"]\n[scan]\nmax_body_bytes = 1024\n",
        )
        .unwrap();

        let s = Settings::load(Some(&main_path)).unwrap();
        // 引入文件生效
        assert_eq!(s.server.max_concurrency, 128);
        // 主文件生效
        assert_eq!(s.scan.max_body_bytes, 1024);
        // 未配置的字段保持默认值
        assert!(s.scan.rules_enabled);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn main_file_overrides_included() {
        let dir = std::env::temp_dir().join("zephyr_include_override_test");
        std::fs::create_dir_all(&dir).unwrap();

        let inc_path = dir.join("inc.toml");
        std::fs::write(
            &inc_path,
            "[server]\nmax_concurrency = 128\nhttp_addr = \"0.0.0.0:9090\"\n",
        )
        .unwrap();

        let main_path = dir.join("main.toml");
        std::fs::write(
            &main_path,
            "include = [\"inc.toml\"]\n[server]\nmax_concurrency = 256\n",
        )
        .unwrap();

        let s = Settings::load(Some(&main_path)).unwrap();
        // 主文件覆盖引入文件
        assert_eq!(s.server.max_concurrency, 256);
        // 引入文件中主文件未覆盖的字段仍然生效
        assert_eq!(s.server.http_addr, "0.0.0.0:9090");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resolve_include_relative_to_main() {
        let main = Path::new("/etc/zephyr/main.toml");
        let resolved = resolve_include_path(main, "cache.toml");
        assert_eq!(resolved, PathBuf::from("/etc/zephyr/cache.toml"));
    }

    #[test]
    fn resolve_include_absolute() {
        let main = Path::new("/etc/zephyr/main.toml");
        let resolved = resolve_include_path(main, "/etc/other/cache.toml");
        assert_eq!(resolved, PathBuf::from("/etc/other/cache.toml"));
    }
}
