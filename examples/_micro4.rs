#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let body = std::fs::read("/tmp/bench10mb.xml").unwrap();
    let ioc = std::path::PathBuf::from("./zephyr-scan-signatures/hashes");
    let e = zephyr_scan::pipeline::rules::RuleEngine::from_dir(
        std::path::Path::new("./zephyr-scan-signatures/yara"),
    )
    .unwrap()
    .with_scan_timeout(Some(std::time::Duration::from_millis(1000)));
    zephyr_scan::pipeline::rules::install_global_engine(e).unwrap();
    println!("engine installed (1000ms timeout)");

    // Direct call on this thread.
    let b = body.clone();
    let t = std::time::Instant::now();
    let _ = zephyr_scan::pipeline::rules::match_all(&b);
    println!("direct match_all: {:?}", t.elapsed());

    // Via spawn_blocking, like the server does.
    let b2 = body.clone();
    let t = std::time::Instant::now();
    let h = tokio::task::spawn_blocking(move || zephyr_scan::pipeline::rules::match_all(&b2));
    let f = h.await.unwrap();
    println!("spawn_blocking match_all: {:?} ({} findings)", t.elapsed(), f.len());

    // Full pipeline via run_blocking (exactly the server path).
    let req = zephyr_scan::pipeline::ScanRequest::new(
        zephyr_scan::pipeline::Source::Http,
        Some("application/xml".into()),
        body.clone().into(),
    );
    let cfg = zephyr_scan::config::ScanConfig::default();
    let t = std::time::Instant::now();
    let rep = zephyr_scan::pipeline::run_blocking(req, cfg).await;
    println!("run_blocking: {:?} verdict={:?} ids={:?}", t.elapsed(), rep.verdict,
        rep.findings.iter().map(|f| f.rule_id.as_str()).collect::<Vec<_>>());
    println!("report elapsed_ms: {}", rep.elapsed_ms);
}
