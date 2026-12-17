//! ZephyrScan — AI-powered content security scanning engine.
//!
//! The crate is split into four top-level concerns:
//!
//! * [`server`] — ICAP and HTTP front ends that accept scan requests.
//! * [`pipeline`] — the staged scan pipeline (pre-check → parse → analyze → rules → verdict).
//! * [`cache`] — scan-result caching backed by Redis.
//! * [`config`] / [`util`] — configuration loading and structured logging.
//!
//! # Fail-closed
//!
//! Every stage returns [`Result`]. If any stage errors, the pipeline yields
//! [`Verdict::Error`](pipeline::Verdict::Error), which callers MUST treat as a
//! block. See [`pipeline::ScanReport::is_blocking`].

pub mod cache;
pub mod config;
pub mod pipeline;
pub mod server;
pub mod util;

/// Crate-wide result alias.
pub type Result<T> = std::result::Result<T, Error>;

/// Top-level error type.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("configuration error: {0}")]
    Config(#[from] ::config::ConfigError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("parse error: {0}")]
    Parse(String),

    #[error("pre-check rejected input: {0}")]
    Rejected(String),

    #[error("cache error: {0}")]
    Cache(String),

    #[error(transparent)]
    Other(#[from] anyhow::Error),
}
