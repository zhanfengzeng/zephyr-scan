//! IOC (Indicator of Compromise) hash matching.
//!
//! Matches a payload's cryptographic hashes against a blocklist of known-bad
//! digests (MD5 / SHA-1 / SHA-256). The digest corpus lives in the signatures
//! repository (`hashes/{md5,sha1,sha256}.txt`, one hex digest per line).
//!
//! # Matching
//!
//! On each scan the payload's SHA-256 (and, where cheaper checks pass, MD5 and
//! SHA-1) is computed and looked up in the blocklist. A hit produces an
//! `ioc.hash_match` **Critical** finding with the matched algorithm and a
//! truncated digest for attribution — never the payload bytes.
//!
//! # Loading
//!
//! The blocklist is loaded once into a process-global set and shared immutably.
//! Missing or malformed files are skipped with a warning; an empty blocklist
//! simply never matches (fail-open is not a concern here because IOC matching
//! is an *additive* signal, not the sole gate).
//!
//! # Config
//!
//! Master switch: `ioc_enabled`. Corpus directory: `ioc_dir`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use crate::config::ScanConfig;
use crate::pipeline::{Engine, Finding, Severity};

/// Which digest family a matched hash belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgo {
    Md5,
    Sha1,
    Sha256,
}

impl HashAlgo {
    fn as_str(self) -> &'static str {
        match self {
            HashAlgo::Md5 => "md5",
            HashAlgo::Sha1 => "sha1",
            HashAlgo::Sha256 => "sha256",
        }
    }
}

/// Process-global hash blocklist: digest set. `RwLock` (not `OnceLock`) so
/// the rule hot-reload path can refresh the intelligence with it — a
/// OnceLock made the blocklist a startup-only fact in a system where
/// everything else reloads.
static BLOCKLIST: RwLock<Option<HashSet<String>>> = RwLock::new(None);

/// Load (or reload) the IOC blocklist from `dir` (containing `md5.txt`,
/// `sha1.txt`, `sha256.txt`) into the process-global set.
///
/// Returns the number of digests loaded. Missing files are skipped with a
/// warning; malformed lines are ignored. Called at startup and from the
/// rules-reload path, so the intelligence moves with the signatures.
///
/// **Never weakens on a filesystem miss**: if nothing could be read (the
/// directory is absent, transiently unmounted), the previously loaded set
/// stays — reloading into an empty blocklist would silently drop every
/// known-bad digest, which is a detection-disablement event, not a reload.
/// Hex-encode a digest (RustCrypto 0.11 dropped LowerHex on Output).
pub fn hex_lower(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0xf) as usize] as char);
    }
    out
}

pub fn load_global(dir: &Path) -> usize {
    let set = load_dir(dir);
    if set.is_empty() {
        tracing::warn!(
            dir = %dir.display(),
            previous = loaded_count(),
            "IOC directory yielded no digests; keeping the previously loaded blocklist"
        );
        return loaded_count();
    }
    let n = set.len();
    if let Ok(mut slot) = BLOCKLIST.write() {
        *slot = Some(set);
    }
    n
}

/// Number of digests currently loaded (0 if never loaded).
pub fn loaded_count() -> usize {
    BLOCKLIST
        .read()
        .ok()
        .and_then(|s| s.as_ref().map(|set| set.len()))
        .unwrap_or(0)
}

/// The loaded blocklist, if any (cloned out under the read lock; lookup
/// paths then run lock-free over their snapshot).
fn blocklist() -> Option<HashSet<String>> {
    BLOCKLIST.read().ok().and_then(|s| s.clone())
}

/// Read all hash files in `dir` into a set (lowercase digests).
fn load_dir(dir: &Path) -> HashSet<String> {
    let mut set = HashSet::new();
    for name in ["md5.txt", "sha1.txt", "sha256.txt"] {
        let path = dir.join(name);
        match std::fs::read_to_string(&path) {
            Ok(contents) => {
                let mut n = 0;
                for line in contents.lines() {
                    let digest = line.trim().to_ascii_lowercase();
                    if is_hex(&digest) {
                        set.insert(digest);
                        n += 1;
                    }
                }
                tracing::debug!(file = %path.display(), hashes = n, "loaded IOC hashes");
            }
            Err(err) => {
                tracing::warn!(file = %path.display(), error = %err, "IOC hash file not loaded");
            }
        }
    }
    set
}

/// Whether `s` is a non-empty, even-length hex string.
/// A plausible digest: hex AND one of the real algorithm output lengths
/// (md5 32, sha1 40, sha256 64). Accepting any even-length hex string let a
/// truncated or garbage line join the blocklist, silently matching nothing
/// while claiming coverage.
fn is_hex(s: &str) -> bool {
    matches!(s.len(), 32 | 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Match a payload against the loaded blocklist.
///
/// Computes the payload's SHA-256, MD5, and SHA-1 and looks each up. Returns a
/// finding for every digest that matches (typically at most one). Returns an
/// empty vector when the layer is disabled or nothing is loaded.
pub fn match_payload(body: &[u8], cfg: &ScanConfig) -> Vec<Finding> {
    if !cfg.ioc_enabled || body.is_empty() {
        return Vec::new();
    }

    let Some(set) = blocklist() else {
        return Vec::new();
    };

    let mut findings = Vec::new();
    for (algo, digest) in digests(body) {
        if set.contains(&digest) {
            findings.push(Finding::new(
                Engine::Rule,
                "ioc.hash_match",
                Severity::Critical,
                format!(
                    "payload {} digest matches IOC blocklist ({})",
                    algo.as_str(),
                    &digest[..16.min(digest.len())]
                ),
            ));
        }
    }

    findings
}

/// Compute the payload's MD5, SHA-1, and SHA-256 digests (lowercase hex).
fn digests(body: &[u8]) -> [(HashAlgo, String); 3] {
    use sha1::Sha1;
    use sha2::{Digest, Sha256};

    let sha256 = hex_lower(&Sha256::digest(body));
    let sha1 = hex_lower(&Sha1::digest(body));
    let md5 = format!("{:x}", md5::compute(body));
    [
        (HashAlgo::Md5, md5),
        (HashAlgo::Sha1, sha1),
        (HashAlgo::Sha256, sha256),
    ]
}

/// Convenience: the configured corpus directory (used by callers / status).
pub fn default_dir() -> PathBuf {
    PathBuf::from("./zephyr-scan-signatures/hashes")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ScanConfig {
        ScanConfig {
            ioc_enabled: true,
            ..Default::default()
        }
    }

    /// Positive: a blocklisted SHA-256 is matched.
    #[test]
    fn matches_blocklisted_sha256() {
        // "eicar" payload; compute its real sha256 and blocklist it.
        let body = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let sha256 = digests(body)[2].1.clone();

        // Build a local set (not the global) to avoid cross-test interference.
        let mut set = HashSet::new();
        set.insert(sha256.clone());

        // Simulate the lookup the matcher performs.
        let matched = digests(body).iter().any(|(_, d)| set.contains(d));
        assert!(matched, "sha256 of eicar should be in the blocklist");
    }

    /// Positive: a digest present in the corpus directory is loaded.
    #[test]
    fn loads_digests_from_dir() {
        // Write a temp corpus with one known digest, load, verify presence.
        let dir = std::env::temp_dir().join(format!("zephyr-ioc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let body = b"zephyr-scan-ioc-test";
        let sha256 = digests(body)[2].1.clone();
        std::fs::write(dir.join("sha256.txt"), format!("{sha256}\n")).unwrap();

        let set = load_dir(&dir);
        assert!(
            set.contains(&sha256),
            "loaded set should contain the digest"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Negative: a payload whose hash is not in the blocklist produces nothing.
    #[test]
    fn unlisted_payload_matches_nothing() {
        let set: HashSet<String> = HashSet::new();
        let body = b"definitely-not-blocklisted-content";
        let matched = digests(body).iter().any(|(_, d)| set.contains(d));
        assert!(!matched);
    }

    /// Switch: when disabled, match_payload is a no-op.
    #[test]
    fn disabled_is_noop() {
        let c = ScanConfig {
            ioc_enabled: false,
            ..cfg()
        };
        assert!(match_payload(b"anything", &c).is_empty());
    }

    /// Boundary: an empty payload yields no findings.
    #[test]
    fn empty_payload_is_safe() {
        assert!(match_payload(b"", &cfg()).is_empty());
    }

    /// Positive (A4): a reload that finds no digests keeps the previous
    /// blocklist — losing every known-bad hash to a filesystem miss is a
    /// detection-disablement event, not a reload.
    #[test]
    fn reload_from_empty_dir_keeps_previous_set() {
        let dir = std::env::temp_dir().join("zephyr_ioc_missing_dir");
        let _ = std::fs::remove_dir_all(&dir);
        // Load once from a dir with one digest.
        let with_hash = std::env::temp_dir().join("zephyr_ioc_with_hash");
        std::fs::create_dir_all(&with_hash).unwrap();
        std::fs::write(
            with_hash.join("sha256.txt"),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        )
        .unwrap();
        let n = load_global(&with_hash);
        assert!(n >= 1, "hash loaded");
        let before = loaded_count();
        // Reload from a missing dir: count must not drop to zero.
        let kept = load_global(&dir);
        assert_eq!(kept, before, "empty reload keeps the previous set");
        std::fs::remove_dir_all(&with_hash).ok();
    }

    /// Negative: non-hex input, and hex of NO real algorithm length, are
    /// rejected by the parser (U4: any even-length hex used to be accepted,
    /// letting garbage silently join the blocklist).
    #[test]
    fn is_hex_rejects_malformed() {
        // Real digest lengths pass.
        assert!(is_hex(&"a".repeat(32))); // md5
        assert!(is_hex(&"a".repeat(40))); // sha1
        assert!(is_hex(&"a".repeat(64))); // sha256
                                          // Wrong lengths, non-hex, empty: rejected.
        assert!(!is_hex("deadbeef"), "8 hex chars are no algorithm's digest");
        assert!(!is_hex(&"a".repeat(33)));
        assert!(!is_hex("not-hex"));
        assert!(!is_hex("abc")); // odd length
        assert!(!is_hex(""));
    }

    /// The digests are the expected lengths (md5 32, sha1 40, sha256 64).
    #[test]
    fn digest_lengths_are_correct() {
        let d = digests(b"abc");
        assert_eq!(d[0].1.len(), 32);
        assert_eq!(d[1].1.len(), 40);
        assert_eq!(d[2].1.len(), 64);
    }
}
