//! ZephyrScan —— AI 驱动的内容安全扫描引擎。
//!
//! crate 分为五个顶层模块：
//!
//! * [`server`] —— ICAP 和 HTTP 前端，接收扫描请求。
//! * [`pipeline`] —— 分阶段扫描管线（预检 → 解析 → 分析 → 规则 → 判定）。
//! * [`cache`] —— 扫描结果缓存，支持多级存储。
//! * [`report`] —— 扫描报表，记录元数据并提供查询接口。
//! * [`config`] / [`util`] —— 配置加载与结构化日志。
//!
//! # 故障关闭（Fail-closed）
//!
//! 每个阶段都返回 [`Result`]。任一阶段出错时，管线产出
//! [`Verdict::Error`](pipeline::Verdict::Error)，调用方**必须**将其视为拦截。
//! 参见 [`pipeline::ScanReport::is_blocking`]。

pub mod cache;
pub mod config;
pub mod pipeline;
pub mod report;
pub mod server;
pub mod util;

/// crate 级别的结果类型别名。
pub type Result<T> = std::result::Result<T, Error>;

/// 顶层错误类型。
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("配置错误：{0}")]
    Config(#[from] ::config::ConfigError),

    #[error("IO 错误：{0}")]
    Io(#[from] std::io::Error),

    #[error("解析错误：{0}")]
    Parse(String),

    #[error("预检拒绝输入：{0}")]
    Rejected(String),

    #[error("缓存错误：{0}")]
    Cache(String),

    #[error(transparent)]
    Other(#[from] anyhow::Error),
}
