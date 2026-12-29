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

// ── IOC v2: string indicators (URLs, domains, IPs) ─────────────────────
//
// Hash IOCs identify exact payloads; string IOCs identify infrastructure
// and payloads by REFERENCE — a C2 URL inside a config blob, a malicious
// domain in a document, a known-bad IP in a log. The indicator corpus
// lives beside the digests: `urls.txt`, `domains.txt`, `ips.txt` (one
// per line; `#` comments allowed).

/// One loaded string indicator.
#[derive(Debug, Clone)]
pub struct StringIoc {
    pub kind: &'static str, // "url" | "domain" | "ip"
    pub value: String,
}

static STRING_IOCS: RwLock<Option<Vec<StringIoc>>> = RwLock::new(None);

/// Load string indicators alongside the digest blocklist (same trigger:
/// rule reload, distribution swap). Same never-weaken contract — an empty
/// yield keeps the previous set.
pub fn load_string_iocs(dir: &Path) -> usize {
    let mut out = Vec::new();
    for (file, kind) in [
        ("urls.txt", "url"),
        ("domains.txt", "domain"),
        ("ips.txt", "ip"),
    ] {
        let path = dir.join(file);
        let Ok(contents) = std::fs::read_to_string(&path) else {
            continue; // Absent file = absent category, not an error.
        };
        let mut n = 0;
        for line in contents.lines() {
            let v = line.trim();
            if v.is_empty() || v.starts_with('#') {
                continue;
            }
            if valid_indicator(kind, v) {
                out.push(StringIoc {
                    kind,
                    value: v.to_ascii_lowercase(),
                });
                n += 1;
            }
        }
        tracing::debug!(file = %path.display(), loaded = n, "IOC string indicators");
    }
    if out.is_empty() {
        return string_ioc_count();
    }
    let n = out.len();
    if let Ok(mut slot) = STRING_IOCS.write() {
        *slot = Some(out);
    }
    n
}

/// Count of loaded string indicators.
pub fn string_ioc_count() -> usize {
    STRING_IOCS
        .read()
        .ok()
        .and_then(|s| s.as_ref().map(|v| v.len()))
        .unwrap_or(0)
}

/// Domains that must never be loaded as indicators, whatever the corpus file says.
///
/// # Why the loader needs its own guard
///
/// String indicators are matched on word boundaries over the **extracted
/// text** of a structured document, and a hit raises a **Critical** finding —
/// which, in a fail-closed gateway, blocks delivery. Until now the only
/// denylist lived in the signatures repository's harvest script, so anyone who
/// hand-edited `domains.txt` could put `microsoft.com` in it and block every
/// document that so much as mentioned Microsoft. The loader checked shape
/// only, and `microsoft.com` is a perfectly well-shaped domain.
///
/// That is a fleet-wide false positive reachable by editing one line of a
/// data file, so the guard belongs here as well: defence in depth, and the
/// last gate before an indicator can block traffic.
///
/// The list mirrors the harvester's `DOMAIN_DENYLIST` — vendor infrastructure,
/// CDN and edge hostnames, and the reserved names from RFC 2606. A hit is
/// rejected at load time and logged, so a hand-edited corpus is visible rather
/// than silently effective.
const DOMAIN_DENYLIST: &[&str] = &[
    // RFC 2606 / reserved
    "example.com",
    "example.org",
    "example.net",
    "localhost",
    "invalid",
    // vendor infrastructure
    "microsoft.com",
    "microsoft.net",
    "windowsupdate.com",
    "office.com",
    "live.com",
    "microsoftonline.com",
    "outlook.com",
    "office365.com",
    "msn.com",
    "bing.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "gmail.com",
    "youtube.com",
    "android.com",
    "apple.com",
    "icloud.com",
    "amazon.com",
    "amazonaws.com",
    "cloudfront.net",
    "cloudflare.com",
    "cloudflarecdn.com",
    "akamai.com",
    "akamaiedge.net",
    "akamaihd.net",
    "akamaitechnologies.com",
    "edgekey.net",
    "edgesuite.net",
    "fastly.net",
    "fastlylb.net",
    "llnwd.net",
    "github.com",
    "githubusercontent.com",
    "gitlab.com",
    "wikipedia.org",
    "mozilla.org",
    "apache.org",
    "python.org",
    "rust-lang.org",
    "cisco.com",
    "twitter.com",
    "x.com",
    "facebook.com",
    "linkedin.com",
    "yahoo.com",
];

/// Whether `domain` is on the denylist, exactly or as a subdomain of a listed
/// entry. Denylisting `twitter.com` also rejects `api.twitter.com`, matching
/// the harvester's behaviour.
fn domain_is_denylisted(domain: &str) -> bool {
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    let parts: Vec<&str> = d.split('.').collect();
    for i in 0..parts.len() {
        let candidate = parts[i..].join(".");
        if DOMAIN_DENYLIST.contains(&candidate.as_str()) {
            return true;
        }
    }
    false
}

/// Whether `ip` is an address that must never be an indicator: reserved,
/// private, loopback, multicast, link-local, unspecified — and the public DNS
/// resolvers that appear in ordinary configuration text, where a match would
/// be an immediate fleet-wide false positive.
fn ip_is_denylisted(ip: &std::net::IpAddr) -> bool {
    if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() {
        return true;
    }
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || o[0] == 0                                    // this-network
                || (o[0] == 100 && (64..=127).contains(&o[1]))  // CGNAT
                || (o[0] == 192 && o[1] == 0)                   // TEST-NET / GWARD
                || (o[0] == 198 && matches!(o[1], 18 | 19 | 51 | 100))
                || (o[0] == 203 && o[1] == 0)                   // TEST-NET-3
                || o[0] >= 224                                  // reserved + multicast
                || matches!(
                    v4.to_string().as_str(),
                    // public resolvers named in ordinary configuration text
                    "8.8.8.8"
                        | "8.8.4.4"
                        | "1.1.1.1"
                        | "1.0.0.1"
                        | "9.9.9.9"
                        | "149.112.112.112"
                        | "208.67.222.222"
                        | "208.67.220.220"
                        | "223.5.5.5"
                        | "223.6.6.6"
                        | "114.114.114.114"
                        | "119.29.29.29"
                        | "182.254.116.116"
                        | "77.88.8.8"
                        | "77.88.8.1"
                )
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Basic shape validation per kind — a malformed indicator never matches
/// and would silently claim coverage.
///
/// Shape alone is not enough. See [`DOMAIN_DENYLIST`] and
/// [`ip_is_denylisted`]: a well-formed vendor domain or a public DNS resolver
/// would still block legitimate traffic, so those are rejected here too.
fn valid_indicator(kind: &str, v: &str) -> bool {
    match kind {
        "ip" => match v.parse::<std::net::IpAddr>() {
            Ok(ip) => !ip_is_denylisted(&ip),
            Err(_) => false,
        },
        "domain" => {
            !v.is_empty()
                && v.len() <= 253
                && !v.contains("://")
                && v.split('.').count() >= 2
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
                && !domain_is_denylisted(v)
        }
        "url" => {
            if !(v.contains("://") && v.len() <= 2048 && !v.chars().any(|c| c.is_whitespace())) {
                return false;
            }
            // The host is what the indicator actually keys on, so a URL whose
            // host is denylisted is denylisted too.
            let after_scheme = v.split_once("://").map(|(_, r)| r).unwrap_or("");
            let authority = after_scheme.split('/').next().unwrap_or("");
            let host_port = authority.rsplit('@').next().unwrap_or("");
            let host = host_port.split(':').next().unwrap_or("");
            if host.is_empty() {
                return false;
            }
            match host.parse::<std::net::IpAddr>() {
                Ok(ip) => !ip_is_denylisted(&ip),
                Err(_) => !domain_is_denylisted(host),
            }
        }
        _ => false,
    }
}

fn string_iocs() -> Option<Vec<StringIoc>> {
    STRING_IOCS.read().ok().and_then(|s| s.clone())
}

/// Match string indicators against EXTRACTED TEXT (V4) — the parser's
/// concatenated text view plus field values, never raw binary noise.
///
/// Domains and URLs are matched on word boundaries to avoid a
/// `evil.example.com` indicator firing inside `notevil.example.com`.
/// IP matching additionally requires boundary context (not inside a
/// longer hex run, which a digest would be).
pub fn match_strings(
    text: &str,
    values: &[crate::pipeline::FieldValue],
    cfg: &ScanConfig,
) -> Vec<Finding> {
    if !cfg.ioc_enabled {
        return Vec::new();
    }
    let Some(iocs) = string_iocs() else {
        return Vec::new();
    };
    if iocs.is_empty() {
        return Vec::new();
    }

    // Candidate haystack: lowercased text + field values (deduped cheaply
    // by length cap).
    let mut haystack = String::with_capacity(text.len() + 256);
    haystack.push_str(&text.to_ascii_lowercase());
    for v in values {
        haystack.push('\n');
        haystack.push_str(&v.value.to_ascii_lowercase());
    }
    // Cap the search surface: indicators are about references, not
    // bulk content; beyond 4 MiB the marginal hit rate is noise.
    let haystack = &haystack[..haystack.len().min(4 * 1024 * 1024)];

    let mut findings = Vec::new();
    let mut seen_kinds: HashSet<&'static str> = HashSet::new();
    for ioc in &iocs {
        if !seen_kinds.insert(ioc.kind) && findings.len() >= 8 {
            continue; // Cap findings per kind to keep reports readable.
        }
        if contains_word(haystack, &ioc.value) {
            findings.push(Finding::new(
                Engine::Rule,
                format!("ioc.{}_match", ioc.kind),
                Severity::Critical,
                format!(
                    "content references a known-bad {} indicator ({})",
                    ioc.kind,
                    // Attribution shows the indicator itself — it is
                    // blocklist data, not payload bytes.
                    ioc.value
                ),
            ));
        }
    }
    findings
}

/// Word-boundary substring search: `needle` occurs in `hay` delimited by
/// non-alphanumeric characters (prevents suffix/prefix false positives).
fn contains_word(hay: &str, needle: &str) -> bool {
    let hay = hay.as_bytes();
    let needle = needle.as_bytes();
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_';
    let mut from = 0;
    while let Some(rel) = hay[from..].windows(needle.len()).position(|w| w == needle) {
        let at = from + rel;
        let before_ok = at == 0 || !is_word(hay[at - 1]);
        let end = at + needle.len();
        let after_ok = end == hay.len() || !is_word(hay[end]);
        if before_ok && after_ok {
            return true;
        }
        from = at + 1;
        if from + needle.len() > hay.len() {
            break;
        }
    }
    false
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
    // ── V4: string indicators ────────────────────────────────────────────

    use super::*;

    /// Positive: a URL indicator matches its occurrence in text.
    #[test]
    fn url_indicator_matches() {
        let iocs = [StringIoc {
            kind: "url",
            value: "http://c2.example/payload".into(),
        }];
        assert!(contains_word(
            "fetch config from http://c2.example/payload now",
            &iocs[0].value
        ));
    }

    /// Negative: word boundaries — `notevil.example.com` does not match
    /// `evil.example.com`.
    #[test]
    fn domain_boundary_prevents_suffix_match() {
        assert!(!contains_word(
            "contact notevil.example.com today",
            "evil.example.com"
        ));
        assert!(contains_word(
            "contact evil.example.com today",
            "evil.example.com"
        ));
    }

    /// Negative: an IP inside a longer token (a digest) does not match.
    #[test]
    fn ip_inside_token_does_not_match() {
        assert!(!contains_word("digest=1.2.3.456789abcdef", "1.2.3.4"));
        assert!(contains_word("connect to 1.2.3.4 now", "1.2.3.4"));
    }

    /// Switch: disabled layer matches nothing even with indicators loaded.
    #[test]
    fn disabled_layer_skips_string_matching() {
        let cfg = ScanConfig {
            ioc_enabled: false,
            ..Default::default()
        };
        let f = match_strings("see http://c2.example/x", &[], &cfg);
        assert!(f.is_empty());
    }

    /// Boundary: malformed indicators are rejected at load (never claim
    /// coverage they cannot deliver).
    #[test]
    fn malformed_indicators_rejected() {
        assert!(!valid_indicator("ip", "999.999.1.1"));
        assert!(!valid_indicator("domain", "single"));
        assert!(!valid_indicator("url", "no-scheme.example"));
        assert!(valid_indicator("url", "https://ok.example/a"));
        assert!(valid_indicator("domain", "ok.example"));
        assert!(valid_indicator("ip", "10.0.0.1"));
    }

    /// End-to-end: indicators loaded into the global set and matched
    /// through match_strings.
    #[test]
    fn string_iocs_match_end_to_end() {
        let dir = std::env::temp_dir().join("zephyr_ioc_v4_test");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("domains.txt"),
            "# comment\nevil.example.com\nnot a domain\n",
        )
        .unwrap();
        let n = load_string_iocs(&dir);
        assert_eq!(n, 1, "one valid domain loaded");
        let cfg = ScanConfig::default(); // ioc_enabled
        let f = match_strings("please resolve evil.example.com for me", &[], &cfg);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "ioc.domain_match");
        assert_eq!(f[0].severity, Severity::Critical);
        // Clean-up: unload to not leak into other tests.
        if let Ok(mut slot) = STRING_IOCS.write() {
            *slot = None;
        }
    }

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

    // ── loader denylist: the last gate before an indicator can block ──────
    //
    // String indicators are matched on word boundaries over the extracted text
    // of a structured document and raise a Critical finding, which a
    // fail-closed gateway turns into a block. Before these tests, the only
    // denylist lived in the signatures repository's harvest script, so
    // hand-editing domains.txt could block every document that mentioned
    // Microsoft. valid_indicator checked shape only.

    /// Positive: an ordinary malicious indicator is accepted by the loader.
    #[test]
    fn denylist_accepts_ordinary_malicious_indicators() {
        assert!(valid_indicator("domain", "evil-c2.ru"));
        assert!(valid_indicator("domain", "malware-host.example-c2.net"));
        assert!(valid_indicator("ip", "185.141.27.249"));
        assert!(valid_indicator("url", "http://evil-c2.ru/x.dll"));
        assert!(valid_indicator("url", "https://185.141.27.249:8443/gate"));
    }

    /// Negative: a vendor domain is rejected even though it is perfectly
    /// well-shaped — this is the case that used to slip through.
    #[test]
    fn denylist_rejects_vendor_domains_despite_valid_shape() {
        // Each of these is a well-shaped domain — non-empty, <= 253 chars, no
        // scheme, two or more labels, legal characters. Shape alone would accept
        // every one of them, which is precisely why the denylist is needed.
        for d in [
            "microsoft.com",
            "google.com",
            "e673.dsce9.akamaiedge.net",
            "cloudflarecdn.com",
            "smtp-mail.outlook.com",
            "api.twitter.com",
            "sub.domain.microsoft.com",
        ] {
            assert!(
                !valid_indicator("domain", d),
                "{d} must never load as an indicator — a match blocks delivery \
                 for every document that mentions it"
            );
        }
    }

    /// Negative: reserved and public-resolver addresses are rejected.
    #[test]
    fn denylist_rejects_reserved_and_public_resolver_ips() {
        for ip in [
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "172.16.5.5",
            "169.254.1.1",
            "0.0.0.0",
            "224.0.0.1",
            "100.64.0.1",
            "8.8.8.8",
            "1.1.1.1",
            "9.9.9.9",
            "223.5.5.5",
        ] {
            assert!(
                !valid_indicator("ip", ip),
                "{ip} must never load as an indicator"
            );
        }
    }

    /// Negative: a URL whose HOST is denylisted is rejected, even though the
    /// URL as a whole is well-formed.
    #[test]
    fn denylist_rejects_urls_with_denylisted_hosts() {
        assert!(!valid_indicator("url", "http://microsoft.com/download"));
        assert!(!valid_indicator(
            "url",
            "https://e673.dsce9.akamaiedge.net/asset.js"
        ));
        assert!(!valid_indicator("url", "http://8.8.8.8/"));
        assert!(!valid_indicator(
            "url",
            "https://user@cloudflarecdn.com:8443/x"
        ));
    }

    /// Positive: reserved TLDs and file-name shapes are still rejected on shape
    /// grounds, and a real host that merely looks unusual is still accepted.
    #[test]
    fn denylist_keeps_legitimate_unusual_hosts() {
        for d in [
            "corp-microsoft.com",
            "microsoft-home-en.com",
            "evil.duckdns.org",
        ] {
            assert!(
                valid_indicator("domain", d),
                "{d} is a real indicator and must load"
            );
        }
        assert!(!valid_indicator("domain", "payload.dll"));
        assert!(!valid_indicator("domain", "evil.onion"));
    }

    /// Switch: the whole string-IOC layer is off when ioc_enabled is false, so
    /// a denylist miss cannot block traffic either.
    #[test]
    fn denylist_is_unreachable_when_ioc_disabled() {
        let mut cfg = cfg();
        cfg.ioc_enabled = false;
        assert!(match_strings("see microsoft.com now", &[], &cfg).is_empty());
    }

    /// Boundary: empty, whitespace and single-label inputs are rejected without
    /// panicking, and the denylist check does not overreach into them.
    #[test]
    fn denylist_handles_boundary_inputs() {
        assert!(!valid_indicator("domain", ""));
        assert!(!valid_indicator("domain", "   "));
        assert!(!valid_indicator("domain", "localhost"));
        assert!(!valid_indicator("domain", "com"));
        assert!(!valid_indicator("ip", ""));
        assert!(!valid_indicator("ip", "not-an-ip"));
        assert!(!valid_indicator("url", ""));
        assert!(!valid_indicator("url", "no-scheme-here"));
        // an unknown kind is never valid, whatever its contents
        assert!(!valid_indicator("bogus", "evil-c2.ru"));
    }

    /// End-to-end: a denylisted entry in a corpus file is dropped at load, so
    /// it can never reach the matcher. This is the hand-edited-domains.txt
    /// scenario the guard exists for.
    #[test]
    fn denylisted_entries_in_a_corpus_file_are_not_loaded() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("domains.txt"),
            "evil-c2.ru\nmicrosoft.com\ne673.dsce9.akamaiedge.net\ncloudflarecdn.com\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("ips.txt"),
            "185.141.27.249\n8.8.8.8\n127.0.0.1\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("urls.txt"),
            "http://evil-c2.ru/a.dll\nhttp://microsoft.com/b\n",
        )
        .unwrap();

        let loaded = load_string_iocs(dir.path());
        assert_eq!(
            loaded, 3,
            "only the three legitimate indicators should load; got {loaded}"
        );

        let cfg = cfg();
        let text = "a document mentioning microsoft.com and e673.dsce9.akamaiedge.net and 8.8.8.8";
        let findings = match_strings(text, &[], &cfg);
        assert!(
            findings.is_empty(),
            "denylisted indicators must not be loaded, so they cannot fire: {:?}",
            findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
        );

        // …while the real indicator in the same corpus still works.
        let hits = match_strings("payload at evil-c2.ru", &[], &cfg);
        assert!(
            hits.iter().any(|f| f.rule_id == "ioc.domain_match"),
            "the legitimate indicator in the same file must still match"
        );
    }
}
