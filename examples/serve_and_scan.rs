//! Start the engine as a library user would: your own axum handler calling
//! the pipeline, with the tenant-scoped config of your choice.
//!
//! Run with: `cargo run --example serve_and_scan`
//!
//! Note: this example wires the scan synchronously. For L3 (LLM/sandbox)
//! use `pipeline::run_deep` the way `src/server/http.rs` does.

use axum::{http::StatusCode, routing::post, Json, Router};
use serde_json::json;

#[tokio::main]
async fn main() {
    let app = Router::new().route("/scan", post(scan));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:8799")
        .await
        .unwrap();
    println!("listening on http://127.0.0.1:8799/scan");
    axum::serve(listener, app).await.unwrap();
}

async fn scan(body: String) -> Result<Json<serde_json::Value>, StatusCode> {
    let cfg = zephyr_scan::config::Settings::default().scan;
    let req = zephyr_scan::pipeline::ScanRequest::new(
        zephyr_scan::pipeline::Source::Http,
        Some("application/json".to_string()),
        bytes::Bytes::from(body),
    );
    let report = zephyr_scan::pipeline::run(&req, &cfg);
    Ok(Json(json!({
        "verdict": format!("{:?}", report.verdict),
        "action": format!("{:?}", report.action),
        "score": report.score,
    })))
}
