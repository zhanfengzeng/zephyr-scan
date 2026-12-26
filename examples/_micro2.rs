fn main() {
    let body = std::fs::read("/tmp/bench10mb.xml").unwrap();
    let ioc = std::path::PathBuf::from("./zephyr-scan-signatures/hashes");
    // Full set (same call main.rs makes).
    let n = zephyr_scan::pipeline::rules::reload_global(
        std::path::Path::new("./zephyr-scan-signatures/yara"),
        &ioc,
    )
    .unwrap();
    println!("rules loaded: {n}");
    let t = std::time::Instant::now();
    let f = zephyr_scan::pipeline::rules::match_all(&body);
    println!("full match_all 10MB: {:?} ({} findings)", t.elapsed(), f.len());

    let m = zephyr_scan::pipeline::rules::reload_global(
        std::path::Path::new("./zephyr-scan-signatures/yara/documents"),
        &ioc,
    )
    .unwrap();
    println!("documents-only rules: {m}");
    let t = std::time::Instant::now();
    let _ = zephyr_scan::pipeline::rules::match_all(&body);
    println!("documents-only 10MB: {:?}", t.elapsed());

    let m = zephyr_scan::pipeline::rules::reload_global(
        std::path::Path::new("./zephyr-scan-signatures/yara/imported"),
        &ioc,
    )
    .unwrap();
    println!("imported-only rules: {m}");
    let t = std::time::Instant::now();
    let _ = zephyr_scan::pipeline::rules::match_all(&body);
    println!("imported-only 10MB: {:?}", t.elapsed());
}
