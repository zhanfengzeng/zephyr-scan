//! Fuzz target: the full scan pipeline over arbitrary bytes.
//!
//! The engine sits in front of a gateway and parses untrusted documents for
//! a living, so the public entry point must never panic — only ever return
//! a verdict. Invariants checked implicitly by completing:
//!
//! - no panic / no abort on any byte sequence,
//! - resource limits engage rather than exploding (the corpus carries
//!   nested and oversized inputs in `fuzz/corpus/scan_payload` when found),
//! - the fail-closed contract holds: whatever the bytes, `run` answers.

#![no_main]

use libfuzzer_sys::fuzz_target;

const CONTENT_TYPES: [Option<&str>; 4] = [
    Some("application/xml"),
    Some("application/json"),
    Some("application/hl7-v2"),
    None,
];

fuzz_target!(|data: &[u8]| {
    // First byte selects the declared content type; the rest is the payload.
    let (ct, payload) = match data.split_first() {
        Some((sel, rest)) => (CONTENT_TYPES[(*sel % CONTENT_TYPES.len() as u8) as usize], rest),
        None => (None, &data[..]),
    };

    let cfg = zephyr_scan::config::ScanConfig::default();
    let req = zephyr_scan::pipeline::ScanRequest::new(
        zephyr_scan::pipeline::Source::Http,
        ct.map(|s| s.to_string()),
        bytes::Bytes::copy_from_slice(payload),
    );
    let report = zephyr_scan::pipeline::run(&req, &cfg);

    // Fail-closed contract: a verdict always comes back, and a blocking
    // verdict must carry a blocking action.
    assert!(matches!(
        report.verdict,
        zephyr_scan::pipeline::Verdict::Clean
            | zephyr_scan::pipeline::Verdict::Suspicious
            | zephyr_scan::pipeline::Verdict::Malicious
            | zephyr_scan::pipeline::Verdict::Error
    ));
    if report.is_blocking() {
        assert!(report.action != zephyr_scan::pipeline::Action::Allow);
    }
});
