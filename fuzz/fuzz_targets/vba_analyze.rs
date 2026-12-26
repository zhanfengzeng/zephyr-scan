//! Fuzz target: VBA/Office macro analysis over arbitrary bytes (P2-6).
//!
//! `vba::analyze` runs the MS-OVBA decompressor over every candidate
//! container offset (0x01 byte) under a byte budget and a wall-clock cap —
//! the time-capped scan from P1-3. The contract: no panic on any byte
//! sequence, and the wall-clock budget is respected even for inputs
//! engineered to maximise re-decompression.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let cfg = zephyr_scan::config::ScanConfig::default();
    let _findings = zephyr_scan::pipeline::vba::analyze(data, &cfg);
});
