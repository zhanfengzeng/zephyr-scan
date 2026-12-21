//! Scan reporting — records scan metadata and provides query interfaces.
//!
//! Reporting records metadata for each scan (no payload content), supporting:
//!
//! - **CLI query**: `zephyr-scan report`
//! - **HTTP API**: `GET /api/v1/report/*` (requires `report.api_enabled = true`)
//!
//! # Storage
//!
//! Reuses the `cache.persistence` database connection (PostgreSQL / MySQL).
//! Automatically creates the `scan_records` table on first use.
//!
//! # Privacy
//!
//! **Payload content is never stored.** Only metadata is recorded: format,
//! verdict, finding count, latency, etc.

pub mod collector;
pub mod store;

use serde::{Deserialize, Serialize};

/// A single scan record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRecord {
    /// Scan ID.
    pub id: String,
    /// Scan timestamp (UTC ISO 8601).
    pub timestamp: String,
    /// Scan source (`icap` / `http`).
    pub source: String,
    /// Payload format (`xml` / `hl7` / `json` / `unknown`).
    pub format: String,
    /// Verdict (`clean` / `suspicious` / `malicious` / `error`).
    pub verdict: String,
    /// Composite score.
    pub score: f32,
    /// Finding count.
    pub finding_count: usize,
    /// Triggered rule IDs (comma-separated).
    pub rule_ids: String,
    /// Whether the cache was hit.
    pub cache_hit: bool,
    /// Whether the precheck rejected the payload.
    pub precheck_rejected: bool,
    /// Elapsed time (milliseconds).
    pub elapsed_ms: u64,
    /// Payload size (bytes).
    pub body_size: usize,
}

/// Summary statistics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportSummary {
    /// Start of the statistics period.
    pub from: String,
    /// End of the statistics period.
    pub to: String,
    /// Total number of scans.
    pub total_scans: u64,
    /// Counts by verdict.
    pub verdicts: VerdictCounts,
    /// Number of cache hits.
    pub cache_hits: u64,
    /// Cache hit rate.
    pub cache_hit_rate: f64,
    /// Number of precheck rejections.
    pub precheck_rejections: u64,
    /// Counts by format.
    pub formats: FormatCounts,
    /// Counts by engine.
    pub engines: EngineCounts,
    /// Most-triggered rules (top 10).
    pub top_rules: Vec<RuleCount>,
    /// Latency statistics.
    pub latency: LatencyStats,
    /// Average payload size (bytes).
    pub avg_body_size: f64,
    /// Total bytes scanned.
    pub total_bytes: u64,
}

/// Verdict counts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VerdictCounts {
    pub clean: u64,
    pub suspicious: u64,
    pub malicious: u64,
    pub error: u64,
}

/// Format counts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FormatCounts {
    pub xml: u64,
    pub hl7: u64,
    pub json: u64,
    pub unknown: u64,
}

/// Engine trigger counts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EngineCounts {
    pub precheck: u64,
    pub parser: u64,
    pub rule: u64,
    pub heuristic: u64,
    pub ai: u64,
}

/// Rule trigger count.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleCount {
    pub rule_id: String,
    pub count: u64,
}

/// Latency statistics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LatencyStats {
    /// Average latency (milliseconds).
    pub avg_ms: f64,
    /// Minimum latency (milliseconds).
    pub min_ms: u64,
    /// Maximum latency (milliseconds).
    pub max_ms: u64,
    /// P50 latency (milliseconds).
    pub p50_ms: u64,
    /// P95 latency (milliseconds).
    pub p95_ms: u64,
    /// P99 latency (milliseconds).
    pub p99_ms: u64,
}

/// Trend data point (hourly/daily).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrendPoint {
    /// Time bucket (hour/day).
    pub bucket: String,
    /// Total scans.
    pub total: u64,
    /// Malicious verdict count.
    pub malicious: u64,
    /// Suspicious verdict count.
    pub suspicious: u64,
    /// Cache hit count.
    pub cache_hits: u64,
}
