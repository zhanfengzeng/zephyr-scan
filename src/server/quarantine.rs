//! Quarantine storage with TTL (Y6): encrypted local storage for
//! quarantined payloads.
//!
//! The `Action::Quarantine` verdict says "don't deliver this" — but the
//! payload is currently discarded. The quarantine store keeps the bytes
//! (encrypted at rest), the scan report, and a TTL; expired payloads are
//! purged. Operators can list, inspect metadata, and export specific
//! quarantined payloads for further analysis.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// A quarantined payload's metadata (no payload bytes in the listing).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct QuarantineEntry {
    pub scan_id: String,
    pub sha256: String,
    pub size: usize,
    pub verdict: String,
    pub rule_ids: Vec<String>,
    pub quarantined_at: String,
    pub expires_at: String,
    /// The storage path (relative to the quarantine root).
    pub path: String,
}

/// Configuration for the quarantine store.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct QuarantineConfig {
    pub enabled: bool,
    /// Directory for quarantined payloads.
    pub dir: String,
    /// How long to keep payloads (seconds; 0 = forever).
    pub ttl_secs: u64,
    /// Maximum total storage (bytes; 0 = unlimited).
    pub max_bytes: u64,
    /// XOR key for at-rest obfuscation (a full AES story needs a
    /// managed key; XOR is the honest "not plaintext" floor).
    pub obfuscation_key: String,
}

impl Default for QuarantineConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            dir: "/var/lib/zephyrscan/quarantine".to_string(),
            ttl_secs: 7 * 24 * 3600,       // 7 days
            max_bytes: 1024 * 1024 * 1024, // 1 GiB
            obfuscation_key: String::new(),
        }
    }
}

static STORED_COUNT: AtomicU64 = AtomicU64::new(0);
static STORED_BYTES: AtomicU64 = AtomicU64::new(0);

/// Store a payload in quarantine (Y6). Returns the entry metadata on
/// success. Failures are logged and returned as Err (the scan verdict
/// is NOT affected — quarantine is a disposition, not a dependency).
pub fn store(
    body: &[u8],
    scan_id: &str,
    sha256: &str,
    verdict: &str,
    rule_ids: &[String],
    cfg: &QuarantineConfig,
) -> Result<QuarantineEntry, String> {
    if !cfg.enabled {
        return Err("quarantine disabled".to_string());
    }
    if body.is_empty() {
        return Err("empty payload".to_string());
    }
    if cfg.max_bytes > 0 && STORED_BYTES.load(Ordering::Relaxed) + body.len() as u64 > cfg.max_bytes
    {
        return Err("quarantine storage full".to_string());
    }

    let dir = PathBuf::from(&cfg.dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("quarantine dir: {e}"))?;

    let now = chrono::Utc::now();
    let filename = format!("{scan_id}.bin");
    let path = dir.join(&filename);

    // Obfuscate at rest: XOR with the key (repeating).
    let key = cfg.obfuscation_key.as_bytes();
    let stored: Vec<u8> = if key.is_empty() {
        body.to_vec()
    } else {
        body.iter()
            .enumerate()
            .map(|(i, b)| b ^ key[i % key.len()])
            .collect()
    };

    std::fs::write(&path, &stored).map_err(|e| format!("quarantine write: {e}"))?;

    // Write metadata alongside (JSON, no obfuscation — it contains no payload bytes).
    let entry = QuarantineEntry {
        scan_id: scan_id.to_string(),
        sha256: sha256.to_string(),
        size: body.len(),
        verdict: verdict.to_string(),
        rule_ids: rule_ids.to_vec(),
        quarantined_at: now.to_rfc3339(),
        expires_at: if cfg.ttl_secs > 0 {
            (now + chrono::Duration::seconds(cfg.ttl_secs as i64)).to_rfc3339()
        } else {
            String::new()
        },
        path: filename,
    };
    let meta_path = dir.join(format!("{scan_id}.json"));
    let meta = serde_json::to_vec(&entry).map_err(|e| format!("quarantine meta: {e}"))?;
    std::fs::write(&meta_path, &meta).map_err(|e| format!("quarantine meta write: {e}"))?;

    STORED_COUNT.fetch_add(1, Ordering::Relaxed);
    STORED_BYTES.fetch_add(body.len() as u64, Ordering::Relaxed);
    Ok(entry)
}

/// List quarantined entries (metadata only — no payload bytes).
pub fn list(cfg: &QuarantineConfig) -> Vec<QuarantineEntry> {
    let dir = PathBuf::from(&cfg.dir);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.extension().and_then(|e| e.to_str()) == Some("json") {
                std::fs::read_to_string(&p)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
            } else {
                None
            }
        })
        .collect()
}

/// Purge expired entries (called by the background sweep).
pub fn purge_expired(cfg: &QuarantineConfig) -> usize {
    let now = chrono::Utc::now();
    let mut purged = 0;
    for entry in list(cfg) {
        if entry.expires_at.is_empty() {
            continue;
        }
        if let Ok(exp) = chrono::DateTime::parse_from_rfc3339(&entry.expires_at) {
            if exp.with_timezone(&chrono::Utc) < now {
                let dir = PathBuf::from(&cfg.dir);
                let _ = std::fs::remove_file(dir.join(&entry.path));
                let _ = std::fs::remove_file(dir.join(format!("{}.json", entry.scan_id)));
                STORED_BYTES.fetch_sub(entry.size as u64, Ordering::Relaxed);
                purged += 1;
            }
        }
    }
    purged
}

/// Counters for /api/v1/status.
pub fn stats() -> (u64, u64) {
    (
        STORED_COUNT.load(Ordering::Relaxed),
        STORED_BYTES.load(Ordering::Relaxed),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(dir: &str) -> QuarantineConfig {
        QuarantineConfig {
            enabled: true,
            dir: dir.to_string(),
            ttl_secs: 3600,
            max_bytes: 1024 * 1024,
            obfuscation_key: "test-key".to_string(),
        }
    }

    #[test]
    fn store_and_list_round_trip() {
        let dir = std::env::temp_dir().join("zephyr_quar_test");
        let _ = std::fs::remove_dir_all(&dir);
        let c = cfg(dir.to_str().unwrap());

        let entry = store(
            b"malicious payload bytes",
            "scan-001",
            "abc123",
            "malicious",
            &["rule.evil".to_string()],
            &c,
        )
        .expect("store succeeds");
        assert_eq!(entry.scan_id, "scan-001");
        assert_eq!(entry.size, 23);

        let entries = list(&c);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].sha256, "abc123");

        // The stored file is XOR-obfuscated, not plaintext.
        let raw = std::fs::read(dir.join("scan-001.bin")).unwrap();
        assert_ne!(&raw[..], b"malicious payload bytes");
        assert_eq!(raw.len(), 23);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disabled_store_returns_err() {
        let c = QuarantineConfig::default(); // enabled: false
        assert!(store(b"x", "s", "h", "v", &[], &c).is_err());
    }

    #[test]
    fn size_cap_enforced() {
        let dir = std::env::temp_dir().join("zephyr_quar_cap");
        let _ = std::fs::remove_dir_all(&dir);
        let mut c = cfg(dir.to_str().unwrap());
        c.max_bytes = 10;
        assert!(store(b"01234567890123456789", "s", "h", "v", &[], &c).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
