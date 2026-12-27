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

fn default_tenant() -> String {
    "default".to_string()
}

/// A single scan record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRecord {
    /// Scan ID.
    pub id: String,
    /// Scan timestamp (UTC ISO 8601).
    pub timestamp: String,
    /// Tenant the scan was attributed to (P1-4). Records written before
    /// the field existed deserialize as `"default"` — matching how ICAP and
    /// unscoped HTTP traffic has always been attributed.
    #[serde(default = "default_tenant")]
    pub tenant: String,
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
    /// Highest severity across findings (`info` / `warn` / `critical` / `none`).
    pub max_severity: String,
    /// Engines that contributed findings (comma-separated).
    pub engines: String,
    /// Payload SHA-256 (hex). Used to correlate identical payloads.
    pub payload_hash: String,
    /// Verdict explanation as compact JSON (V2): contributing evidence
    /// with weights, layer outcomes, suppression list. Absent on records
    /// written before the field existed.
    #[serde(default)]
    pub explain: Option<String>,
    #[serde(default)]
    pub coverage: Option<String>,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record() -> ScanRecord {
        ScanRecord {
            id: "scan-42".to_string(),
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            tenant: "default".to_string(),
            source: "http".to_string(),
            format: "xml".to_string(),
            verdict: "suspicious".to_string(),
            score: 0.7,
            finding_count: 2,
            rule_ids: "rule.a,rule.b".to_string(),
            cache_hit: false,
            precheck_rejected: false,
            elapsed_ms: 12,
            body_size: 2048,
            max_severity: "critical".to_string(),
            engines: "ai,rule".to_string(),
            payload_hash: "deadbeef".to_string(),
            explain: None,
            coverage: None,
        }
    }

    /// Positive: new fields survive a full JSON round-trip.
    #[test]
    fn scan_record_new_fields_round_trip() {
        let record = sample_record();
        let json = serde_json::to_string(&record).expect("serialize");
        let back: ScanRecord = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(back.max_severity, "critical");
        assert_eq!(back.engines, "ai,rule");
        assert_eq!(back.payload_hash, "deadbeef");
    }

    /// Positive: new fields appear in the serialized form under their names.
    #[test]
    fn scan_record_serializes_new_field_names() {
        let value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&sample_record()).unwrap()).unwrap();
        assert_eq!(value["max_severity"], "critical");
        assert_eq!(value["engines"], "ai,rule");
        assert_eq!(value["payload_hash"], "deadbeef");
    }

    /// Boundary: empty optional strings serialize and deserialize cleanly.
    #[test]
    fn scan_record_empty_new_fields_round_trip() {
        let mut record = sample_record();
        record.max_severity = "none".to_string();
        record.engines = String::new();
        record.payload_hash = String::new();

        let back: ScanRecord =
            serde_json::from_str(&serde_json::to_string(&record).unwrap()).unwrap();
        assert_eq!(back.max_severity, "none");
        assert!(back.engines.is_empty());
        assert!(back.payload_hash.is_empty());
    }

    /// Boundary: a legacy record without the new fields fails to deserialize
    /// (documents that the schema is strict — the store handles the DB migration
    /// with `DEFAULT ''` columns).
    #[test]
    fn scan_record_missing_new_fields_is_rejected() {
        let legacy = serde_json::json!({
            "id": "scan-1",
            "timestamp": "2026-01-01T00:00:00Z",
            "source": "http",
            "format": "xml",
            "verdict": "clean",
            "score": 0.0,
            "finding_count": 0,
            "rule_ids": "",
            "cache_hit": false,
            "precheck_rejected": false,
            "elapsed_ms": 1,
            "body_size": 0
        });
        assert!(serde_json::from_value::<ScanRecord>(legacy).is_err());
    }
}
