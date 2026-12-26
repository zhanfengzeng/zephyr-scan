//! Fuzz target: structural archive heuristics over arbitrary bytes (P2-6).
//!
//! `archive_heuristic::analyze` walks RAR4 fixed-layout headers and RAR5
//! vint header chains (the structural encryption detection from P2-4) over
//! untrusted bytes. The contract: the header walks always terminate and
//! never panic, whatever the byte sequence.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let cfg = zephyr_scan::config::ScanConfig::default();
    let _findings = zephyr_scan::pipeline::archive_heuristic::analyze(data, &cfg);
});
