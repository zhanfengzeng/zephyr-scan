//! ZephyrScan — a content-security scanning engine for gateways.
//!
//! Speaks ICAP and HTTP natively, parses XML/HL7/JSON documents and common
//! binary containers, and layers YARA rules, structural heuristics, ONNX
//! inference and optional LLM/sandbox analysis into one fail-closed verdict
//! with CDR (content disarm and reconstruction) on top.
//!
//! The crate is organized into five top-level modules:
//!
//! * [`server`] — ICAP and HTTP frontends that receive scan requests.
//! * [`pipeline`] — Staged scan pipeline (precheck → parse → analyze → rules → verdict).
//! * [`cache`] — Scan result cache with multi-level storage.
//! * [`report`] — Scan reporting with metadata recording and querying.
//! * [`acl`] / [`rbac`] / [`tenant`] — Access control: IP and API-key
//!   filtering, role-based permissions, and per-tenant policy isolation.
//! * [`config`] / [`util`] — Configuration loading and structured logging.
//!
//! # Fail-closed
//!
//! Every stage returns [`Result`]. On error the pipeline produces
//! [`Verdict::Error`](pipeline::Verdict::Error), which the caller **must** treat
//! as blocking. See [`pipeline::ScanReport::is_blocking`].

pub mod acl;
pub mod cache;
pub mod config;
pub mod pipeline;
pub mod rbac;
pub mod report;
pub mod server;
pub mod tenant;
pub mod util;

/// Crate-level result type alias.
pub type Result<T> = std::result::Result<T, Error>;

/// Top-level error type.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("config error: {0}")]
    Config(#[from] ::config::ConfigError),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("parse error: {0}")]
    Parse(String),

    #[error("precheck rejected input: {0}")]
    Rejected(String),

    #[error("cache error: {0}")]
    Cache(String),

    #[error(transparent)]
    Other(#[from] anyhow::Error),
}
