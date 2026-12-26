fn main() {
    let body = std::fs::read("/tmp/bench10mb.xml").unwrap();
    let settings = zephyr_scan::config::Settings::load(Some(std::path::Path::new("conf/zephyrscan.toml.example"))).unwrap();
    let cfg = settings.scan;
    println!("decode_enabled={} max_layers={} max_total={} heuristic_entropy={}",
        cfg.decode_enabled, cfg.decode_max_layers, cfg.decode_max_total_bytes, cfg.heuristic_entropy_threshold);

    let req = zephyr_scan::pipeline::ScanRequest::new(
        zephyr_scan::pipeline::Source::Http,
        Some("application/xml".into()),
        body.clone().into(),
    );
    let t = std::time::Instant::now();
    let rep = zephyr_scan::pipeline::run(&req, &cfg);
    println!("run(example cfg): {:?} verdict={:?} ids={:?}", t.elapsed(), rep.verdict,
        rep.findings.iter().map(|f| f.rule_id.as_str()).collect::<Vec<_>>());
}
