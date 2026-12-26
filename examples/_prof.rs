fn main() {
    let body = std::fs::read("/tmp/bench10mb.xml").unwrap();
    let settings = zephyr_scan::config::Settings::load(Some(std::path::Path::new(
        "conf/zephyrscan.toml.example",
    )))
    .unwrap();
    let cfg = settings.scan;
    let req = zephyr_scan::pipeline::ScanRequest::new(
        zephyr_scan::pipeline::Source::Http,
        Some("application/xml".into()),
        body.into(),
    );
    // warm
    let _ = zephyr_scan::pipeline::run(&req, &cfg);
    let t = std::time::Instant::now();
    let rep = zephyr_scan::pipeline::run(&req, &cfg);
    println!("run: {:?} ({} findings)", t.elapsed(), rep.findings.len());
    // component timings
    let b = std::fs::read("/tmp/bench10mb.xml").unwrap();
    let t = std::time::Instant::now();
    let h = zephyr_scan::cache::hash_payload(&b);
    println!("sha256(10MB): {:?} = {}", t.elapsed(), &h[..8]);
    let t = std::time::Instant::now();
    let lower: Vec<u8> = b.iter().map(|c| c.to_ascii_lowercase()).collect();
    println!("lowercase(10MB): {:?} ({} bytes)", t.elapsed(), lower.len());
    let t = std::time::Instant::now();
    let _ = zephyr_scan::pipeline::precheck::check(&req, &cfg);
    println!("precheck: {:?}", t.elapsed());
    let t = std::time::Instant::now();
    let p = zephyr_scan::pipeline::parser::parse(&req).unwrap();
    println!(
        "parser: {:?} text={}MB",
        t.elapsed(),
        p.text.len() / 1048576
    );
    let t = std::time::Instant::now();
    let _ = zephyr_scan::pipeline::heuristic::analyze(&p, &cfg);
    println!("heuristic: {:?}", t.elapsed());
}
