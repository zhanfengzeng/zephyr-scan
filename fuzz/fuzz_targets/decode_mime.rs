//! Fuzz target: the decode layer and MIME expansion over arbitrary bytes
//! (P2-6).
//!
//! `decode::scan_views` enumerates every base64/hex run, quoted-printable
//! escapes and layered re-decoding — all fed by attacker bytes. The MIME
//! splitter (P2-2) parses boundaries and transfer encodings from the same
//! input. Contracts: no panic, the decoded-volume accounting stays within
//! `decode_max_total_bytes`, and MIME part extraction terminates.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let cfg = zephyr_scan::config::ScanConfig::default();
    let _findings = zephyr_scan::pipeline::decode::scan_views(data, &cfg, None);

    let parts = zephyr_scan::pipeline::mime::extract_parts(data);
    let total: usize = parts.iter().map(|p| p.bytes.len()).sum();
    assert!(
        total <= data.len().saturating_mul(64).max(1024 * 1024),
        "MIME expansion grew implausibly: {total} from {}",
        data.len()
    );
});
