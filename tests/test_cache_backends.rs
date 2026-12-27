//! Real-backend integration tests for the cache and report layers (P1-7).
//!
//! These need live services and are skipped without the environment
//! variables; CI provides them as service containers (redis + postgres),
//! so every push exercises the layers the in-process mocks cannot reach:
//! SQL correctness, custom table names, TTL columns, tenant scoping.
//!
//! ```text
//! ZEPHYRSCAN_TEST_REDIS_URL=redis://127.0.0.1:6379/15 \
//! ZEPHYRSCAN_TEST_DB_URL=postgres://postgres:postgres@127.0.0.1:5432/zephyrscan_test \
//! cargo test --test test_cache_backends -- --ignored
//! ```
//!
//! The URLs must point at THROWAWAY instances — tests create and drop
//! tables/collections and flush the database they are given.

#![cfg(test)]

use std::sync::Arc;
use zephyr_scan::cache::relational::RelationalStore;
use zephyr_scan::cache::{CacheManager, CacheStore, CachedEntry};
use zephyr_scan::config::PersistenceConfig;
use zephyr_scan::pipeline::{ScanReport, Verdict};

fn sample_entry(marker: &str) -> CachedEntry {
    CachedEntry::new(
        format!("hash-{marker}"),
        ScanReport::failed("t", "integration", 1),
    )
}

// ── Redis (L1) ──────────────────────────────────────────────────────────

/// Round-trip a cached verdict through real Redis: set then get returns the
/// entry; a different key misses.
#[tokio::test]
#[ignore = "requires ZEPHYRSCAN_TEST_REDIS_URL pointing at a throwaway redis"]
async fn redis_round_trips_entries() {
    let Ok(url) = std::env::var("ZEPHYRSCAN_TEST_REDIS_URL") else {
        eprintln!("skipping: ZEPHYRSCAN_TEST_REDIS_URL not set");
        return;
    };
    let store = redis_connect(&url).await;

    let key = format!("itest:{}:roundtrip", std::process::id());
    let entry = sample_entry("redis");
    store.set(&key, &entry).await.expect("redis set");

    let back = store.get(&key).await.expect("redis get");
    let back = back.expect("entry must be present after set");
    assert_eq!(back.payload_hash, entry.payload_hash);
    assert_eq!(back.report.verdict, Verdict::Error);

    let miss = store
        .get(&format!("itest:{}:missing", std::process::id()))
        .await
        .expect("redis get on missing key must not error");
    assert!(miss.is_none());
}

// ── Relational (L2) ─────────────────────────────────────────────────────

fn pg_config(url: &str, table: &str, ttl: u64) -> PersistenceConfig {
    PersistenceConfig {
        backend_type: zephyr_scan::config::PersistenceType::Postgres,
        url: url.to_string(),
        table: table.to_string(),
        ttl_secs: ttl,
    }
}

/// P0-7 regression: a CUSTOM table name is used by reads and writes alike —
/// the schema used to be created under the configured name while the SQL
/// hardcoded `scan_cache`, so the whole layer silently never worked.
#[tokio::test]
#[ignore = "requires ZEPHYRSCAN_TEST_DB_URL pointing at a throwaway postgres"]
async fn relational_custom_table_round_trips() {
    let Ok(url) = std::env::var("ZEPHYRSCAN_TEST_DB_URL") else {
        eprintln!("skipping: ZEPHYRSCAN_TEST_DB_URL not set");
        return;
    };
    if !url.starts_with("postgres") {
        eprintln!("skipping: relational custom-table test targets postgres");
        return;
    }
    let table = format!("itest_custom_cache_{}", std::process::id());
    let store = RelationalStore::connect(&pg_config(&url, &table, 0))
        .await
        .expect("connect with custom table");

    let key = format!("itest:{}:custom", std::process::id());
    let entry = sample_entry("custom-table");
    store.set(&key, &entry).await.expect("set on custom table");

    let back = CacheStore::get(&store, &key)
        .await
        .expect("get on custom table");
    let back = back.expect("entry must be readable via the custom table");
    assert_eq!(back.payload_hash, entry.payload_hash);

    // Cleanup the throwaway table.
    sqlx_any_exec(&url, &format!("DROP TABLE IF EXISTS {table}")).await;
}

/// P1-5: with a TTL configured, entries stop being returned once expired.
/// Writes stamp `expires_at = NOW() + ttl`; the check uses the database's
/// own clock, so a 1-second TTL plus a short sleep suffices.
#[tokio::test]
#[ignore = "requires ZEPHYRSCAN_TEST_DB_URL pointing at a throwaway postgres"]
async fn relational_ttl_expires_entries() {
    let Ok(url) = std::env::var("ZEPHYRSCAN_TEST_DB_URL") else {
        eprintln!("skipping: ZEPHYRSCAN_TEST_DB_URL not set");
        return;
    };
    if !url.starts_with("postgres") {
        eprintln!("skipping: TTL test targets postgres");
        return;
    }
    let table = format!("itest_ttl_cache_{}", std::process::id());
    let store = RelationalStore::connect(&pg_config(&url, &table, 1))
        .await
        .expect("connect with ttl");

    let key = format!("itest:{}:ttl", std::process::id());
    store
        .set(&key, &sample_entry("ttl"))
        .await
        .expect("set with ttl");

    // Backdate the row past its expiry so the test does not depend on a
    // real 1-second sleep racing the sweep.
    sqlx_any_exec(
        &url,
        &format!(
            "UPDATE {table} SET expires_at = NOW() - INTERVAL '5 seconds' WHERE key = '{key}'"
        ),
    )
    .await;

    let gone = CacheStore::get(&store, &key).await.expect("get expired");
    assert!(gone.is_none(), "expired entry must not be served");

    sqlx_any_exec(&url, &format!("DROP TABLE IF EXISTS {table}")).await;
}

/// P1-6: the singleflight gate is live over a REAL manager (the unit tests
/// use mocks for the same semantics; this one proves the wiring).
#[tokio::test]
#[ignore = "requires ZEPHYRSCAN_TEST_REDIS_URL pointing at a throwaway redis"]
async fn manager_singleflight_gates_real_layers() {
    let Ok(url) = std::env::var("ZEPHYRSCAN_TEST_REDIS_URL") else {
        eprintln!("skipping: ZEPHYRSCAN_TEST_REDIS_URL not set");
        return;
    };
    let mgr = CacheManager::new(Some(redis_connect(&url).await), None);

    let key = format!("itest:{}:gate", std::process::id());
    let g1 = mgr.singleflight_gate(&key).await;
    assert!(g1.is_some());
    let contested = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        mgr.singleflight_gate(&key),
    )
    .await;
    assert!(contested.is_err(), "same key must wait");
    drop(g1);
}

// ── Report store: tenant scoping (P1-4) ─────────────────────────────────

/// Tenant A's summary must not count tenant B's records, and recent_scans
/// must filter likewise — the report API used to show every tenant's data
/// to any holder of the report permission.
#[tokio::test]
#[ignore = "requires ZEPHYRSCAN_TEST_DB_URL pointing at a throwaway postgres"]
async fn report_queries_are_tenant_scoped() {
    let Ok(url) = std::env::var("ZEPHYRSCAN_TEST_DB_URL") else {
        eprintln!("skipping: ZEPHYRSCAN_TEST_DB_URL not set");
        return;
    };
    if !url.starts_with("postgres") {
        eprintln!("skipping: report tenant test targets postgres");
        return;
    }
    let store = zephyr_scan::report::store::ReportStore::connect(&url)
        .await
        .expect("report connect");

    let marker = std::process::id();
    let rec = |tenant: &str, verdict: &str| zephyr_scan::report::ScanRecord {
        id: format!("itest-{marker}-{tenant}-{verdict}"),
        timestamp: chrono::Utc::now().to_rfc3339(),
        tenant: tenant.to_string(),
        source: "http".to_string(),
        format: "json".to_string(),
        verdict: verdict.to_string(),
        score: 0.5,
        finding_count: 0,
        rule_ids: String::new(),
        cache_hit: false,
        precheck_rejected: false,
        elapsed_ms: 1,
        body_size: 10,
        max_severity: "none".to_string(),
        explain: None,
        coverage: None,
        engines: String::new(),
        payload_hash: format!("hash-{marker}-{tenant}"),
    };

    store
        .insert(&rec("alpha", "malicious"))
        .await
        .expect("insert alpha");
    store
        .insert(&rec("alpha", "clean"))
        .await
        .expect("insert alpha 2");
    store
        .insert(&rec("beta", "malicious"))
        .await
        .expect("insert beta");

    let from = (chrono::Utc::now() - chrono::Duration::minutes(5)).to_rfc3339();
    let to = (chrono::Utc::now() + chrono::Duration::minutes(5)).to_rfc3339();

    let alpha = store
        .summary(&from, &to, "alpha")
        .await
        .expect("alpha summary");
    assert_eq!(alpha.total_scans, 2, "alpha sees only its own records");
    assert_eq!(alpha.verdicts.malicious, 1);

    let beta = store
        .summary(&from, &to, "beta")
        .await
        .expect("beta summary");
    assert_eq!(beta.total_scans, 1, "beta sees only its own records");

    let recent = store.recent_scans(10, "alpha").await.expect("alpha recent");
    assert!(recent.iter().all(|r| r.tenant == "alpha"));

    // Cleanup the throwaway rows.
    for tenant in ["alpha", "beta"] {
        sqlx_any_exec(
            &url,
            &format!("DELETE FROM scan_records WHERE id LIKE 'itest-{marker}-{tenant}-%'"),
        )
        .await;
    }
}

/// Connect to a throwaway Redis for the test.
async fn redis_connect(url: &str) -> Arc<dyn CacheStore> {
    let cfg = zephyr_scan::config::RedisConfig {
        url: url.to_string(),
        ..Default::default()
    };
    Arc::new(
        zephyr_scan::cache::redis::RedisStore::connect(&cfg)
            .await
            .expect("redis connect"),
    )
}

/// Execute raw SQL against the test database (cleanup / backdating helpers).
async fn sqlx_any_exec(url: &str, sql: &str) {
    let (sql, url) = (sql.to_string(), url.to_string());
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .map_err(|e| e.to_string())
        .expect("helper connect");
    sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
        .execute(&pool)
        .await
        .expect("helper exec");
}
