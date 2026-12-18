//! 结构化日志设置。
//!
//! 支持两种格式：JSON 用于生产环境采集，紧凑的 pretty 格式用于本地开发。
//!
//! # 脱敏
//!
//! 载荷字节绝不能进入日志。记录标识符、大小、判定和规则 ID ——
//! 绝不记录内容。参见 `docs/architecture.md`。

use crate::config::{LogFormat, LoggingConfig};

/// 安装全局 `tracing` 订阅器。
///
/// 可安全调用一次；后续调用被忽略，让测试可以在同一进程中运行。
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

    // 已被之前的调用初始化 —— 不是错误。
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
