fn main() {
    let body = std::fs::read("/tmp/bench10mb.xml").unwrap();
    let ioc = std::path::PathBuf::from("./zephyr-scan-signatures/hashes");
    // Install with NO timeout first (what micro2 effectively did).
    let e = zephyr_scan::pipeline::rules::RuleEngine::from_dir(
        std::path::Path::new("./zephyr-scan-signatures/yara"),
    )
    .unwrap();
    let n = e.rule_count();
    zephyr_scan::pipeline::rules::install_global_engine(e).unwrap();
    println!("rules: {n} (timeout=None)");
    let t = std::time::Instant::now();
    let _ = zephyr_scan::pipeline::rules::match_all(&body);
    println!("timeout=None 10MB: {:?}", t.elapsed());

    // Now WITH the example-config timeout — same rule set.
    let e = zephyr_scan::pipeline::rules::RuleEngine::from_dir(
        std::path::Path::new("./zephyr-scan-signatures/yara"),
    )
    .unwrap()
    .with_scan_timeout(Some(std::time::Duration::from_millis(1000)));
    zephyr_scan::pipeline::rules::install_global_engine(e).unwrap();
    println!("(timeout=1000ms)");
    let t = std::time::Instant::now();
    let f = zephyr_scan::pipeline::rules::match_all(&body);
    println!("timeout=1000ms 10MB: {:?} ({} findings)", t.elapsed(), f.len());
    let t = std::time::Instant::now();
    let f = zephyr_scan::pipeline::rules::match_all(&body);
    println!("timeout=1000ms 10MB (2nd): {:?} ({} findings)", t.elapsed(), f.len());
}
