//! 扫描报表 —— 记录扫描元数据并提供查询接口。
//!
//! 报表功能记录每次扫描的元数据（不含载荷内容），支持：
//!
//! - **命令行查询**：`zephyr-scan report`
//! - **HTTP API**：`GET /api/v1/report/*`（需 `report.api_enabled = true`）
//!
//! # 存储
//!
//! 复用 `cache.persistence` 的数据库连接（PostgreSQL / MySQL）。
//! 首次使用时自动创建 `scan_records` 表。
//!
//! # 隐私
//!
//! **载荷内容绝不存储。** 仅记录元数据：格式、判定、发现数、耗时等。

pub mod collector;
pub mod store;

use serde::{Deserialize, Serialize};

/// 单条扫描记录。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRecord {
    /// 扫描 ID。
    pub id: String,
    /// 扫描时间戳（UTC ISO 8601）。
    pub timestamp: String,
    /// 扫描来源（`icap` / `http`）。
    pub source: String,
    /// 载荷格式（`xml` / `hl7` / `json` / `unknown`）。
    pub format: String,
    /// 判定结果（`clean` / `suspicious` / `malicious` / `error`）。
    pub verdict: String,
    /// 综合评分。
    pub score: f32,
    /// 发现数。
    pub finding_count: usize,
    /// 触发的规则 ID（逗号分隔）。
    pub rule_ids: String,
    /// 是否命中缓存。
    pub cache_hit: bool,
    /// 是否被预检拒绝。
    pub precheck_rejected: bool,
    /// 耗时（毫秒）。
    pub elapsed_ms: u64,
    /// 载荷大小（字节）。
    pub body_size: usize,
}

/// 汇总统计。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportSummary {
    /// 统计起始时间。
    pub from: String,
    /// 统计结束时间。
    pub to: String,
    /// 总扫描次数。
    pub total_scans: u64,
    /// 各判定计数。
    pub verdicts: VerdictCounts,
    /// 缓存命中次数。
    pub cache_hits: u64,
    /// 缓存命中率。
    pub cache_hit_rate: f64,
    /// 预检拒绝次数。
    pub precheck_rejections: u64,
    /// 各格式计数。
    pub formats: FormatCounts,
    /// 各引擎触发计数。
    pub engines: EngineCounts,
    /// 触发最多的规则（前 10）。
    pub top_rules: Vec<RuleCount>,
    /// 耗时统计。
    pub latency: LatencyStats,
    /// 平均载荷大小（字节）。
    pub avg_body_size: f64,
    /// 总扫描字节数。
    pub total_bytes: u64,
}

/// 判定计数。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VerdictCounts {
    pub clean: u64,
    pub suspicious: u64,
    pub malicious: u64,
    pub error: u64,
}

/// 格式计数。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FormatCounts {
    pub xml: u64,
    pub hl7: u64,
    pub json: u64,
    pub unknown: u64,
}

/// 引擎触发计数。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EngineCounts {
    pub precheck: u64,
    pub parser: u64,
    pub rule: u64,
    pub heuristic: u64,
    pub ai: u64,
}

/// 规则触发计数。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleCount {
    pub rule_id: String,
    pub count: u64,
}

/// 耗时统计。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LatencyStats {
    /// 平均耗时（毫秒）。
    pub avg_ms: f64,
    /// 最小耗时（毫秒）。
    pub min_ms: u64,
    /// 最大耗时（毫秒）。
    pub max_ms: u64,
    /// P50 耗时（毫秒）。
    pub p50_ms: u64,
    /// P95 耗时（毫秒）。
    pub p95_ms: u64,
    /// P99 耗时（毫秒）。
    pub p99_ms: u64,
}

/// 趋势数据点（按小时/天）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrendPoint {
    /// 时间点（小时/天）。
    pub bucket: String,
    /// 总扫描次数。
    pub total: u64,
    /// 恶意判定次数。
    pub malicious: u64,
    /// 可疑判定次数。
    pub suspicious: u64,
    /// 缓存命中次数。
    pub cache_hits: u64,
}
