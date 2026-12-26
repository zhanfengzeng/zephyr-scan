//! Fuzz target: archive unpacking over arbitrary bytes.
//!
//! The unpack layer is the engine's bomb-guard surface — it decodes
//! untrusted ZIP/TAR/GZIP/7z containers under explicit size caps. All four
//! unpackers run over every input; the assertion is the contract: each one
//! answers, never panics, and its decompressed-byte accounting never
//! exceeds the configured budget. This
//! target feeds it arbitrary bytes (and, when the fuzzer evolves them into
//! plausible archive headers, mutated real archives from the corpus) and
//! checks the contract: it always answers, never panics, and the
//! decompressed-byte accounting never exceeds the configured budget.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let cfg = zephyr_scan::config::ScanConfig::default();

    let zip = zephyr_scan::pipeline::unpack::unpack_zip(data, &cfg);
    let budget = cfg.binary_unpack_max_total_bytes;
    assert!(
        zip.total_decompressed <= budget,
        "zip unpack exceeded its declared budget: {} > {budget}",
        zip.total_decompressed
    );

    let tar = zephyr_scan::pipeline::unpack::unpack_tar(data, &cfg);
    assert!(
        tar.total_decompressed <= budget,
        "tar unpack exceeded its declared budget: {} > {budget}",
        tar.total_decompressed
    );

    let gz = zephyr_scan::pipeline::unpack::unpack_gzip(data, &cfg);
    assert!(
        gz.total_decompressed <= budget,
        "gzip unpack exceeded its declared budget: {} > {budget}",
        gz.total_decompressed
    );

    let sevenz = zephyr_scan::pipeline::unpack::unpack_7z(data, &cfg);
    assert!(
        sevenz.total_decompressed <= budget,
        "7z unpack exceeded its declared budget: {} > {budget}",
        sevenz.total_decompressed
    );
});
