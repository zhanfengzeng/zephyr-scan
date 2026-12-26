//! Fuzz target: PDF analysis over arbitrary bytes (P2-6).
//!
//! `pdf::analyze` walks raw keyword regions, zlib streams bounded by
//! `/Length` or `endstream`, ASCIIHex streams and name-escape
//! normalisation — all directly attacker-controlled. The contract: it
//! answers with findings, never panics, and never decompresses past
//! `pdf_max_decompressed_bytes`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let cfg = zephyr_scan::config::ScanConfig::default();
    let _findings = zephyr_scan::pipeline::pdf::analyze(data, &cfg);
});
