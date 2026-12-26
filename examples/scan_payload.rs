//! Minimal synchronous scan: POST a payload and print the verdict.
//!
//! Run with: `cargo run --example scan_payload`

use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    // A minimal XXE-shaped payload; swap in any bytes.
    let payload =
        br#"<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>"#;

    // In-process: no server needed — this is the same entry point the
    // ICAP/HTTP frontends call.
    let cfg = zephyr_scan::config::Settings::default().scan;
    let req = zephyr_scan::pipeline::ScanRequest::new(
        zephyr_scan::pipeline::Source::Http,
        Some("application/xml".to_string()),
        bytes::Bytes::copy_from_slice(payload),
    );
    let report = zephyr_scan::pipeline::run(&req, &cfg);

    println!("verdict: {:?}", report.verdict);
    println!("action:  {:?}", report.action);
    for f in &report.findings {
        println!("  [{:?}] {} ({:?})", f.engine, f.rule_id, f.severity);
    }
    Ok(())
}
