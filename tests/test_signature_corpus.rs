//! External signature-corpus regression tests.
//!
//! `zephyr-scan-signatures` is a separate repository that this engine loads at
//! startup. Two properties of it matter enough to assert:
//!
//! 1. **The hash blocklist is well-formed and large enough to be worth having.**
//!    `pipeline::ioc` silently ignores any line that is not exactly 32, 40 or 64
//!    hex characters. A corpus of garbage therefore loads "successfully" and
//!    matches nothing — coverage that exists only on paper. These tests assert
//!    the digests really are digests.
//!
//! 2. **The imported YARA tier actually compiles.** It is compiled
//!    fault-tolerantly, so a wholesale breakage (every file rejected) is
//!    indistinguishable from success unless something counts.
//!
//! Both are guarded by the same "is the checkout big enough" precondition the
//! existing rule tests use: this repository is gitignored and CI checks out the
//! signatures repository's default branch unpinned, so a partial checkout must
//! skip rather than fail on an assertion the checkout cannot support.
//!
//! # The four categories (AGENTS.md → Testing Requirements)
//!
//! Positive / Negative / Switch / Boundary are each represented below and named
//! in the doc comment of every test.

use std::path::{Path, PathBuf};

use zephyr_scan::config::ScanConfig;

/// Repository root, from Cargo.
fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The external signatures checkout, if present.
fn signatures_dir() -> PathBuf {
    repo_root().join("zephyr-scan-signatures")
}

fn hash_dir() -> PathBuf {
    signatures_dir().join("hashes")
}

fn curated_rules_dir() -> PathBuf {
    signatures_dir().join("yara")
}

fn imported_rules_dir() -> PathBuf {
    signatures_dir().join("yara").join("imported")
}

/// Minimum corpus size for the assertions below to be meaningful.
///
/// The shipped corpus is 220,217 digests; a partial or freshly-cloned-and-empty
/// checkout should skip, not fail.
const MIN_HASHES: usize = 1000;

/// The corpus size actually shipped, asserted so a silent truncation of the
/// blocklist is caught rather than discovered in production.
const SHIPPED_HASHES: usize = 200_000;

/// Minimum imported rule count. The shipped corpus is ~35.9k declared rules.
const MIN_IMPORTED_RULES: usize = 1000;

/// Read a hash file's data lines (comments and blanks stripped).
fn read_digests(path: &Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// True when a digest is exactly the right length and all hex.
fn is_well_formed(digest: &str) -> bool {
    matches!(digest.len(), 32 | 40 | 64) && digest.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Total digests across the three corpus files.
fn corpus_digests() -> Vec<String> {
    let mut all = Vec::new();
    for name in ["md5.txt", "sha1.txt", "sha256.txt"] {
        all.extend(read_digests(&hash_dir().join(name)));
    }
    all
}

/// Skip helper: is the checkout present AND large enough?
fn corpus_is_large_enough() -> bool {
    if !hash_dir().exists() {
        eprintln!(
            "skipping: {} is absent — zephyr-scan-signatures is a separate checkout",
            hash_dir().display()
        );
        return false;
    }
    let n = corpus_digests().len();
    if n < MIN_HASHES {
        eprintln!(
            "skipping: hash corpus has {n} digests, needs >= {MIN_HASHES} for these \
             assertions to mean anything"
        );
        return false;
    }
    true
}

fn imported_corpus_is_large_enough() -> bool {
    if !imported_rules_dir().exists() {
        eprintln!("skipping: {} is absent", imported_rules_dir().display());
        return false;
    }
    let files = count_yar_files(&imported_rules_dir());
    if files < 10 {
        eprintln!("skipping: imported tier has {files} .yar files, too small to assert on");
        return false;
    }
    true
}

fn count_yar_files(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut n = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            n += count_yar_files(&path);
        } else if path.extension().is_some_and(|e| e == "yar" || e == "yara") {
            n += 1;
        }
    }
    n
}

/// Serialises every test in this file that mutates the process-global IOC
/// blocklist.
///
/// `pipeline::ioc::load_global` replaces ONE `RwLock<Option<HashSet<String>>>`
/// for the whole process. Rust runs the tests in a binary across many threads
/// by default, so without this guard one test's `load_global(&tempdir)` lands
/// between another test's `load_global` and its `match_payload`, and the
/// assertion sees an empty blocklist. The suite then fails intermittently for a
/// reason that has nothing to do with the code under test — a flaky test is
/// worse than no test, because it teaches people to re-run until green.
///
/// Every test that calls `load_global`, or that depends on which blocklist is
/// currently installed, takes this guard for its whole body.
fn blocklist_guard() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    // A test that panics while holding the guard poisons the mutex; recover
    // rather than cascading an unrelated failure through the rest of the file.
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The digest of a trivial payload, for each algorithm.
///
/// # Why this exists
///
/// The first import of the hash corpus shipped 71 digests of trivial content —
/// `md5("0")`, `md5("1")`, `md5("80")`, `md5("443")` and so on. They came from
/// a genuine, reputable public feed. Because this engine is fail-closed and sits
/// in front of a gateway, a file containing only `443` would have raised a
/// Critical `ioc.hash_match` finding and been blocked from delivery.
///
/// A feed publishing such a digest is not a hypothetical: it happened here, on
/// the first import, from a source that was otherwise sound. So the property is
/// asserted rather than assumed.
fn digest_of(payload: &[u8]) -> [(&'static str, String); 3] {
    use sha1::Sha1;
    use sha2::{Digest, Sha256};
    [
        ("md5", format!("{:x}", md5::compute(payload))),
        ("sha1", {
            let mut h = Sha1::new();
            h.update(payload);
            zephyr_scan::pipeline::ioc::hex_lower(&h.finalize())
        }),
        ("sha256", {
            let mut h = Sha256::new();
            h.update(payload);
            zephyr_scan::pipeline::ioc::hex_lower(&h.finalize())
        }),
    ]
}

/// Trivial payloads whose digests must never appear in a malware blocklist.
///
/// Deliberately includes the exact values that were found in the corpus on
/// 2026-12-28, so this test fails if that specific regression ever returns.
fn trivial_payloads() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"\n".to_vec(),
        b"\r\n".to_vec(),
        b" ".to_vec(),
        b"true".to_vec(),
        b"false".to_vec(),
        b"null".to_vec(),
        b"yes".to_vec(),
        b"no".to_vec(),
    ];
    // single digits and small numbers, with and without a trailing newline
    for i in 0..2000u32 {
        out.push(i.to_string().into_bytes());
        out.push(format!("{i}\n").into_bytes());
    }
    // every single byte value
    for b in 0u8..=255 {
        out.push(vec![b]);
    }
    // the specific strings that were found in the shipped corpus
    out.push(b"443".to_vec());
    out.push(b"80".to_vec());
    out.push(b"0".to_vec());
    out.push(b"1".to_vec());
    out.push(b"127.0.0.1".to_vec());
    out
}

// ─────────────────────────────────────────────────────────────────────────
// POSITIVE — the shipped corpus is real, well-formed and loadable
// ─────────────────────────────────────────────────────────────────────────

/// POSITIVE: every digest in the shipped corpus is a well-formed MD5, SHA-1 or
/// SHA-256, and the corpus exceeds the size floor.
///
/// This is the assertion that stops "coverage on paper": `pipeline::ioc`
/// silently drops malformed lines, so without this a corpus could load with a
/// large reported count and match nothing.
#[test]
fn positive_hash_corpus_is_well_formed_and_large() {
    if !corpus_is_large_enough() {
        return;
    }

    let mut malformed: Vec<String> = Vec::new();
    let mut total = 0usize;
    for (name, expected_len) in [("md5.txt", 32usize), ("sha1.txt", 40), ("sha256.txt", 64)] {
        for digest in read_digests(&hash_dir().join(name)) {
            total += 1;
            if digest.len() != expected_len || !is_well_formed(&digest) {
                malformed.push(format!("{name}: {digest:?}"));
            }
        }
    }

    assert!(
        malformed.is_empty(),
        "{} malformed digest(s) in the shipped corpus; first few: {:?}",
        malformed.len(),
        &malformed[..malformed.len().min(5)]
    );
    assert!(
        total >= MIN_HASHES,
        "corpus has {total} digests, expected at least {MIN_HASHES}"
    );
}

/// POSITIVE: the engine's own IOC loader ingests the corpus and reports the
/// same count that is on disk — nothing is silently dropped.
#[test]
fn positive_ioc_loader_ingests_the_shipped_corpus() {
    let _guard = blocklist_guard();
    if !corpus_is_large_enough() {
        return;
    }

    let on_disk = corpus_digests()
        .into_iter()
        .map(|d| d.to_ascii_lowercase())
        .collect::<std::collections::HashSet<_>>()
        .len();

    let loaded = zephyr_scan::pipeline::ioc::load_global(&hash_dir());

    assert_eq!(
        loaded, on_disk,
        "the loader dropped digests that are well-formed on disk — a silently \
         shrinking blocklist is exactly the failure this test exists to catch"
    );
    assert!(
        zephyr_scan::pipeline::ioc::loaded_count() >= MIN_HASHES,
        "loaded_count() = {}, expected >= {MIN_HASHES}",
        zephyr_scan::pipeline::ioc::loaded_count()
    );
}

/// POSITIVE: a payload whose digest IS in the corpus produces an
/// `ioc.hash_match` finding, and the finding is Critical.
///
/// Proves the blocklist is live, not merely loaded. The control digest is
/// installed through the public loader path so the test does not need a real
/// malicious file on disk.
#[test]
fn positive_listed_payload_produces_hash_match_finding() {
    let _guard = blocklist_guard();
    let dir = tempfile::tempdir().unwrap();
    let payload: &[u8] = b"zephyr-scan ioc blocklist positive control";
    let md5_hex = format!("{:x}", md5::compute(payload));

    std::fs::write(dir.path().join("md5.txt"), format!("{md5_hex}\n")).unwrap();
    std::fs::write(dir.path().join("sha1.txt"), "").unwrap();
    std::fs::write(dir.path().join("sha256.txt"), "").unwrap();

    let loaded = zephyr_scan::pipeline::ioc::load_global(dir.path());
    assert_eq!(
        loaded, 1,
        "the control blocklist should load exactly one digest"
    );

    let cfg = ScanConfig::default();
    assert!(cfg.ioc_enabled, "IOC matching is expected on by default");

    let findings = zephyr_scan::pipeline::ioc::match_payload(payload, &cfg);
    assert_eq!(
        findings.len(),
        1,
        "expected exactly one ioc.hash_match finding"
    );
    assert_eq!(findings[0].rule_id, "ioc.hash_match");
    assert_eq!(
        findings[0].severity,
        zephyr_scan::pipeline::Severity::Critical,
        "an exact digest match is Critical by contract"
    );
}

/// POSITIVE: the imported third-party YARA tier compiles under the engine's
/// own loader and yields at least the floor number of rules.
#[test]
fn positive_imported_yara_tier_compiles() {
    if !imported_corpus_is_large_enough() {
        return;
    }

    let engine = zephyr_scan::pipeline::rules::RuleEngine::from_curated_plus_imported(
        &curated_rules_dir(),
        &imported_rules_dir(),
    )
    .expect("the imported tier must load; it is compiled fault-tolerantly");

    let manifest = engine.tier_manifest();
    let imported = manifest
        .iter()
        .find(|(tier, _, _)| *tier == zephyr_scan::pipeline::rules::RuleProvenance::Imported)
        .expect("an imported tier row must be present");

    assert!(
        imported.1 >= MIN_IMPORTED_RULES,
        "imported tier compiled {} rules, expected at least {MIN_IMPORTED_RULES}. \
         A fault-tolerant loader that rejects every file still returns Ok, so \
         this count is the only signal that the corpus is usable.",
        imported.1
    );
}

// ─────────────────────────────────────────────────────────────────────────
// NEGATIVE — no false positives, and malformed input is rejected
// ─────────────────────────────────────────────────────────────────────────

/// NEGATIVE: a benign payload is NOT flagged by the shipped corpus.
///
/// An exact-digest blocklist cannot false-positive on content, so the only way
/// this fails is if something non-digest-shaped leaked into the corpus or the
/// matcher is matching on the wrong key — both would block legitimate traffic
/// at the gateway, which is the expensive failure mode for this engine.
#[test]
fn negative_benign_payload_is_not_flagged_by_the_shipped_corpus() {
    let _guard = blocklist_guard();
    if !corpus_is_large_enough() {
        return;
    }
    zephyr_scan::pipeline::ioc::load_global(&hash_dir());

    let cfg = ScanConfig::default();
    let benign: &[&[u8]] = &[
        b"",
        b"Hello, this is an ordinary HL7 message segment.",
        br#"<?xml version="1.0"?><patient><name>Jane Doe</name></patient>"#,
        br#"{"resourceType":"Patient","id":"123","active":true}"#,
    ];
    for payload in benign {
        let findings = zephyr_scan::pipeline::ioc::match_payload(payload, &cfg);
        assert!(
            findings.is_empty(),
            "benign payload {:?} produced {} finding(s): {:?}",
            String::from_utf8_lossy(payload),
            findings.len(),
            findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
        );
    }
}

/// NEGATIVE: malformed digests are rejected by the loader rather than silently
/// accepted into the blocklist.
#[test]
fn negative_malformed_digests_are_rejected() {
    let _guard = blocklist_guard();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("md5.txt"),
        // too short, too long, non-hex, empty, and one real digest
        format!(
            "abc\n{}\nzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\n\n{}\n",
            "a".repeat(31),
            "b".repeat(32)
        ),
    )
    .unwrap();
    std::fs::write(dir.path().join("sha1.txt"), "").unwrap();
    std::fs::write(dir.path().join("sha256.txt"), "").unwrap();

    let loaded = zephyr_scan::pipeline::ioc::load_global(dir.path());
    assert_eq!(
        loaded, 1,
        "only the one well-formed 32-hex digest may be loaded; got {loaded}"
    );
}

/// NEGATIVE: the corpus files contain no duplicate digests. Duplicates inflate
/// a reported corpus size without adding detection, which is a quieter version
/// of the "coverage on paper" problem.
#[test]
fn negative_corpus_has_no_duplicate_digests() {
    if !corpus_is_large_enough() {
        return;
    }
    for name in ["md5.txt", "sha1.txt", "sha256.txt"] {
        let digests = read_digests(&hash_dir().join(name));
        let unique: std::collections::HashSet<_> =
            digests.iter().map(|d| d.to_ascii_lowercase()).collect();
        assert_eq!(
            digests.len(),
            unique.len(),
            "{name} contains {} duplicate digest(s)",
            digests.len() - unique.len()
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────
// SWITCH — behaviour when the feature is disabled
// ─────────────────────────────────────────────────────────────────────────

/// SWITCH: with `ioc_enabled = false`, a listed payload produces no findings.
///
/// The master switch must actually disable matching — otherwise an operator
/// who turned it off to shed latency would still be paying for it.
#[test]
fn switch_ioc_disabled_produces_no_findings() {
    let _guard = blocklist_guard();
    let dir = tempfile::tempdir().unwrap();
    let payload: &[u8] = b"zephyr-scan ioc switch control";
    let md5_hex = format!("{:x}", md5::compute(payload));
    std::fs::write(dir.path().join("md5.txt"), format!("{md5_hex}\n")).unwrap();
    std::fs::write(dir.path().join("sha1.txt"), "").unwrap();
    std::fs::write(dir.path().join("sha256.txt"), "").unwrap();
    zephyr_scan::pipeline::ioc::load_global(dir.path());

    let mut cfg = ScanConfig {
        ioc_enabled: true,
        ..Default::default()
    };
    assert_eq!(
        zephyr_scan::pipeline::ioc::match_payload(payload, &cfg).len(),
        1,
        "precondition: the payload is listed and matching is on"
    );

    cfg.ioc_enabled = false;
    assert!(
        zephyr_scan::pipeline::ioc::match_payload(payload, &cfg).is_empty(),
        "ioc_enabled = false must disable matching entirely"
    );
}

/// SWITCH: the imported tier is OFF by default in the shipped configuration.
///
/// This documents and locks the safety property the expansion relies on:
/// thousands of third-party rules must never join the compile, and must never
/// gain blocking authority, without the operator opting in.
#[test]
fn switch_imported_tier_is_disabled_by_default() {
    let cfg = ScanConfig::default();
    assert!(
        !cfg.rules_imported_enabled,
        "the imported third-party tier must be opt-in; turning it on by default \
         would silently change scan cost and verdict behaviour for every deployment"
    );
    assert!(
        cfg.imported_rules_observe,
        "imported rules must default to OBSERVE mode — a community rule's \
         severity = \"critical\" must not block traffic on its own word"
    );
    assert!(
        cfg.ioc_enabled,
        "the hash blocklist IS expected on by default; an exact digest match \
         cannot false-positive"
    );
}

/// SWITCH: in observe mode an imported rule's Critical severity is capped.
///
/// The trust boundary that makes it safe to ship 14k third-party rules in the
/// repository at all.
#[test]
fn switch_observe_mode_caps_imported_critical_severity() {
    let _guard = blocklist_guard();
    if !imported_corpus_is_large_enough() {
        return;
    }

    zephyr_scan::pipeline::rules::set_observe_mode(true);
    assert!(
        zephyr_scan::pipeline::rules::observe_mode(),
        "observe mode should be on after set_observe_mode(true)"
    );

    // An imported rule declaring severity = "critical" must not yield a
    // Critical finding while observe mode is on.
    let dir = tempfile::tempdir().unwrap();
    let curated = dir.path().join("yara");
    let imported = dir.path().join("yara").join("imported");
    std::fs::create_dir_all(&imported).unwrap();
    std::fs::write(
        curated.join("c.yar"),
        "rule curated_marker { meta: description = \"c\" severity = \"info\" strings: $a = \"ZEPHYR_OBSERVE_PROBE\" condition: $a }",
    )
    .unwrap();
    std::fs::write(
        imported.join("i.yar"),
        "rule imported_marker { meta: description = \"i\" severity = \"critical\" strings: $a = \"ZEPHYR_OBSERVE_PROBE\" condition: $a }",
    )
    .unwrap();

    let engine =
        zephyr_scan::pipeline::rules::RuleEngine::from_curated_plus_imported(&curated, &imported)
            .unwrap();
    let findings = engine.scan(b"ZEPHYR_OBSERVE_PROBE");
    let imported_finding = findings
        .iter()
        .find(|f| f.rule_id == "imported_marker")
        .expect("the imported rule should still fire");
    assert_ne!(
        imported_finding.severity,
        zephyr_scan::pipeline::Severity::Critical,
        "observe mode must cap an imported rule's Critical severity"
    );
}

// ─────────────────────────────────────────────────────────────────────────
// BOUNDARY — empty, oversized, missing and absent inputs
// ─────────────────────────────────────────────────────────────────────────

/// BOUNDARY: an empty payload produces no findings and does not panic.
#[test]
fn boundary_empty_payload_yields_no_findings() {
    let _guard = blocklist_guard();
    let cfg = ScanConfig::default();
    assert!(zephyr_scan::pipeline::ioc::match_payload(b"", &cfg).is_empty());
}

/// BOUNDARY: a missing corpus directory neither panics nor disarms an already
/// loaded blocklist.
///
/// `ioc::load_global` deliberately keeps the previously loaded set when the
/// directory yields no digests and returns the PREVIOUS count (see the warning
/// it logs: "IOC directory yielded no digests; keeping the previously loaded
/// blocklist"). That is the correct fail-closed choice: a transiently missing
/// or unreadable corpus directory must not silently turn a live blocklist into
/// an empty one, because that would drop detection to zero with no error and
/// no restart.
///
/// So this test asserts preservation, not "loads zero". An earlier version
/// asserted `loaded == 0` and passed only when it happened to run before any
/// other test had installed a corpus — it was order-dependent and wrong.
#[test]
fn boundary_missing_corpus_directory_preserves_the_loaded_blocklist() {
    let _guard = blocklist_guard();

    // Install a known control blocklist first.
    let dir = tempfile::tempdir().unwrap();
    let payload: &[u8] = b"zephyr-scan ioc preserve control";
    let md5_hex = format!("{:x}", md5::compute(payload));
    std::fs::write(dir.path().join("md5.txt"), format!("{md5_hex}\n")).unwrap();
    std::fs::write(dir.path().join("sha1.txt"), "").unwrap();
    std::fs::write(dir.path().join("sha256.txt"), "").unwrap();
    assert_eq!(
        zephyr_scan::pipeline::ioc::load_global(dir.path()),
        1,
        "precondition: a control digest is installed"
    );

    let missing = repo_root().join("this-directory-does-not-exist-9f3a");
    assert!(!missing.exists(), "precondition: the path really is absent");

    let loaded = zephyr_scan::pipeline::ioc::load_global(&missing);
    assert_eq!(
        loaded, 1,
        "a missing corpus directory must PRESERVE the loaded blocklist and \
         report its size, not silently replace it with an empty set"
    );

    let cfg = ScanConfig::default();
    assert_eq!(
        zephyr_scan::pipeline::ioc::match_payload(payload, &cfg).len(),
        1,
        "the previously loaded digest must still match after a failed reload — \
         otherwise a missing directory is a silent detection outage"
    );
}

/// BOUNDARY: an empty corpus directory is treated exactly like a missing one —
/// the loaded blocklist is preserved rather than cleared.
#[test]
fn boundary_empty_corpus_directory_preserves_the_loaded_blocklist() {
    let _guard = blocklist_guard();

    let dir = tempfile::tempdir().unwrap();
    let payload: &[u8] = b"zephyr-scan ioc empty-dir control";
    let md5_hex = format!("{:x}", md5::compute(payload));
    std::fs::write(dir.path().join("md5.txt"), format!("{md5_hex}\n")).unwrap();
    std::fs::write(dir.path().join("sha1.txt"), "").unwrap();
    std::fs::write(dir.path().join("sha256.txt"), "").unwrap();
    assert_eq!(zephyr_scan::pipeline::ioc::load_global(dir.path()), 1);

    // An existing but empty directory yields no digests.
    let empty = tempfile::tempdir().unwrap();
    let loaded = zephyr_scan::pipeline::ioc::load_global(empty.path());
    assert_eq!(
        loaded, 1,
        "an empty corpus directory must preserve the loaded blocklist too"
    );

    let cfg = ScanConfig::default();
    assert_eq!(
        zephyr_scan::pipeline::ioc::match_payload(payload, &cfg).len(),
        1,
        "the loaded digest must survive a reload from an empty directory"
    );
}

/// BOUNDARY: a corpus file larger than the engine's usual inputs still loads
/// and matches correctly — no truncation, no quadratic blow-up.
///
/// The shipped MD5 corpus is ~29k lines; this uses 50k to stay ahead of it.
#[test]
fn boundary_large_corpus_loads_and_matches() {
    let _guard = blocklist_guard();
    let dir = tempfile::tempdir().unwrap();
    let mut body = String::with_capacity(50_000 * 33);
    for i in 0..50_000u32 {
        body.push_str(&format!("{:032x}\n", i));
    }
    let payload: &[u8] = b"zephyr-scan ioc large-corpus control";
    let target = format!("{:x}", md5::compute(payload));
    body.push_str(&target);
    body.push('\n');
    std::fs::write(dir.path().join("md5.txt"), body).unwrap();
    std::fs::write(dir.path().join("sha1.txt"), "").unwrap();
    std::fs::write(dir.path().join("sha256.txt"), "").unwrap();

    let loaded = zephyr_scan::pipeline::ioc::load_global(dir.path());
    assert_eq!(loaded, 50_001, "the whole large corpus should load");

    let cfg = ScanConfig::default();
    let findings = zephyr_scan::pipeline::ioc::match_payload(payload, &cfg);
    assert_eq!(
        findings.len(),
        1,
        "the control digest at the very end of a 50k-entry corpus must still be found"
    );
}

/// BOUNDARY: a payload far larger than the blocklist entries themselves is
/// handled without error.
#[test]
fn boundary_oversized_payload_is_handled() {
    let _guard = blocklist_guard();
    let dir = tempfile::tempdir().unwrap();
    let payload = vec![0x41u8; 8 * 1024 * 1024];
    let md5_hex = format!("{:x}", md5::compute(&payload));
    std::fs::write(dir.path().join("md5.txt"), format!("{md5_hex}\n")).unwrap();
    std::fs::write(dir.path().join("sha1.txt"), "").unwrap();
    std::fs::write(dir.path().join("sha256.txt"), "").unwrap();
    zephyr_scan::pipeline::ioc::load_global(dir.path());

    let cfg = ScanConfig::default();
    let findings = zephyr_scan::pipeline::ioc::match_payload(&payload, &cfg);
    assert_eq!(
        findings.len(),
        1,
        "an 8 MiB payload must still be digested and matched correctly"
    );
}

// ─────────────────────────────────────────────────────────────────────────
// FALSE-POSITIVE REGRESSION — measured failures, locked so they cannot return
// ─────────────────────────────────────────────────────────────────────────

/// NEGATIVE: the shipped corpus contains no digest of trivial content.
///
/// # The defect this locks out
///
/// On 2026-12-28 the shipped corpus was found to contain 71 digests of trivial
/// content, imported from a genuine public feed (Botvrij.eu). Among them:
///
/// ```text
/// md5("0")   = cfcd208495d565ef66e7dff9f98764da
/// md5("1")   = c4ca4238a0b923820dcc509a6f75849b
/// md5("80")  = f033ab37c30201f73f142449d037028d
/// md5("443") = 13f3cf8c531952d72e5847c4183e6910
/// ```
///
/// Because the engine is fail-closed and `ioc_enabled` defaults to true, any
/// file whose entire content was `443` would have produced a Critical
/// `ioc.hash_match` and been blocked from delivery. The engine's own
/// documentation names this as the expensive failure mode: "a false positive
/// is not a warning in a log — it is a legitimate clinical message being
/// blocked from delivery".
///
/// A feed publishing such digests is not hypothetical; it happened on the
/// first import. So this is asserted, not assumed.
#[test]
fn negative_corpus_contains_no_degenerate_digests() {
    if !corpus_is_large_enough() {
        return;
    }

    let shipped: std::collections::HashSet<(String, String)> =
        ["md5.txt", "sha1.txt", "sha256.txt"]
            .iter()
            .flat_map(|name| {
                let algo = name.trim_end_matches(".txt").to_string();
                read_digests(&hash_dir().join(name))
                    .into_iter()
                    .map(move |d| (algo.clone(), d.to_ascii_lowercase()))
            })
            .collect();

    let mut offenders: Vec<(String, String, String)> = Vec::new();
    for payload in trivial_payloads() {
        for (algo, digest) in digest_of(&payload) {
            if shipped.contains(&(algo.to_string(), digest.clone())) {
                offenders.push((
                    algo.to_string(),
                    digest,
                    String::from_utf8_lossy(&payload).into_owned(),
                ));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "{} degenerate digest(s) in the shipped corpus — each one blocks real \
         traffic on ordinary content: {:?}",
        offenders.len(),
        &offenders[..offenders.len().min(10)]
    );
}

/// NEGATIVE: benign content is not flagged by the shipped corpus, including
/// the specific trivial strings that once were.
///
/// This is the end-to-end counterpart of the check above: it exercises the
/// engine's matcher rather than inspecting the files, so it also fails if the
/// loader starts accepting digests it should not.
#[test]
fn negative_trivial_payloads_are_not_flagged_by_the_shipped_corpus() {
    let _guard = blocklist_guard();
    if !corpus_is_large_enough() {
        return;
    }
    zephyr_scan::pipeline::ioc::load_global(&hash_dir());
    let cfg = ScanConfig::default();

    for payload in [b"0".as_slice(), b"1", b"443", b"80", b"", b"true"] {
        let findings = zephyr_scan::pipeline::ioc::match_payload(payload, &cfg);
        assert!(
            findings.is_empty(),
            "trivial payload {:?} produced {} finding(s) — this is a guaranteed \
             false positive on real traffic: {:?}",
            String::from_utf8_lossy(payload),
            findings.len(),
            findings
                .iter()
                .map(|f| (&f.rule_id, &f.message))
                .collect::<Vec<_>>()
        );
    }
}

/// POSITIVE: the corpus is at least the documented shipped size, so a silent
/// truncation of the blocklist is caught.
#[test]
fn positive_corpus_is_at_least_the_documented_size() {
    if !corpus_is_large_enough() {
        return;
    }
    let total = corpus_digests().len();
    assert!(
        total >= SHIPPED_HASHES,
        "corpus has {total} digests but the repository documents at least {SHIPPED_HASHES}; \
         a blocklist that silently shrinks is a silent loss of detection"
    );
}

/// NEGATIVE: the imported YARA rules do not fire on ordinary benign content.
///
/// # The defect this locks out
///
/// The upstream Yara-Rules collection ships categorisation rules that are not
/// malware detections at all — `IsPE64`, `HasDebugData`, `domain`, `url`,
/// `keylogger`, `screenshot`. Measured against 204 benign Windows binaries they
/// produced **2,403** matches, roughly six findings per ordinary executable.
/// Those directories (`packers/`, `utils/`, `capabilities/`, `antidebug_antivm/`
/// and `crypto/`) are excluded from the import for exactly this reason, and
/// this test fails if they — or anything equally indiscriminate — return.
#[test]
fn negative_imported_rules_do_not_fire_on_benign_content() {
    if !imported_corpus_is_large_enough() {
        return;
    }
    zephyr_scan::pipeline::rules::set_observe_mode(true);
    let engine = zephyr_scan::pipeline::rules::RuleEngine::from_curated_plus_imported(
        &curated_rules_dir(),
        &imported_rules_dir(),
    )
    .expect("imported tier must load");

    // Ordinary content a healthcare gateway carries all day. None of it should
    // trip a rule that is meant to detect malware.
    let benign: &[&[u8]] = &[
        br#"<?xml version="1.0"?><ClinicalDocument><patient><name>Jane Doe</name></patient></ClinicalDocument>"#,
        b"MSH|^~\\&|HIS|Hospital|LIS|Lab|202612280900||ORU^R01|1|P|2.5\rPID|1||12345||DOE^JANE\r",
        br#"{"resourceType":"Patient","id":"a1b2","name":[{"family":"Doe","given":["Jane"]}],"active":true}"#,
        b"The patient was discharged home in stable condition. Follow up in two weeks.",
        b"Date,Amount,Description\n2026-12-01,120.00,Consultation\n",
    ];

    let mut fired: Vec<(String, String)> = Vec::new();
    for payload in benign {
        for f in engine.scan(payload) {
            fired.push((
                f.rule_id.clone(),
                String::from_utf8_lossy(payload).chars().take(40).collect(),
            ));
        }
    }

    assert!(
        fired.is_empty(),
        "{} rule(s) fired on ordinary benign content — in a fail-closed gateway \
         each of these is a legitimate message blocked from delivery: {:?}",
        fired.len(),
        &fired[..fired.len().min(10)]
    );
}

/// NEGATIVE: the categorisation rules that caused the false-positive flood are
/// genuinely absent from the corpus on disk.
///
/// Cheap and direct: it names the rules, so a re-import that silently brings
/// them back fails here rather than in production alert volume.
#[test]
fn negative_fp_categorisation_rules_are_absent_from_the_corpus() {
    let offenders = [
        "IsPE64",
        "IsWindowsGUI",
        "HasDebugData",
        "HasRichSignature",
        "contains_base64",
        "escalate_priv",
        "screenshot",
        "keylogger",
        "win_mutex",
        "win_registry",
    ];

    let mut found: Vec<String> = Vec::new();
    for dir in [imported_rules_dir()] {
        for name in offenders {
            if directory_declares_rule(&dir, name) {
                found.push(name.to_string());
            }
        }
    }

    assert!(
        found.is_empty(),
        "categorisation rule(s) {:?} are present in the imported corpus. These \
         label ordinary files rather than detect malware; measured on 204 benign \
         Windows binaries the upstream directories holding them produced 2,403 \
         matches. See yara/NOTICE.md.",
        found
    );
}

/// Whether any `.yar` file under `dir` declares a rule with this exact name.
fn directory_declares_rule(dir: &Path, name: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if directory_declares_rule(&path, name) {
                return true;
            }
        } else if path.extension().is_some_and(|e| e == "yar" || e == "yara") {
            if let Ok(text) = std::fs::read_to_string(&path) {
                for line in text.lines() {
                    let t = line.trim_start();
                    if t.starts_with("rule ")
                        || t.starts_with("private rule ")
                        || t.starts_with("global rule ")
                    {
                        let rest = t
                            .trim_start_matches("private ")
                            .trim_start_matches("global ")
                            .trim_start_matches("rule ")
                            .trim_start();
                        let ident: String = rest
                            .chars()
                            .take_while(|c| c.is_alphanumeric() || *c == '_')
                            .collect();
                        if ident == name {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

// ─────────────────────────────────────────────────────────────────────────
// STRING INDICATORS — the corpus must not carry entries that block delivery
// ─────────────────────────────────────────────────────────────────────────

/// NEGATIVE: no string indicator in the shipped corpus is a vendor domain, a
/// CDN hostname or a reserved address.
///
/// # The defect this locks out
///
/// String indicators are matched on word boundaries over the extracted text of
/// a structured document and raise a **Critical** finding, which this
/// fail-closed gateway turns into a block. The corpus shipped entries that
/// therefore blocked legitimate traffic — verified end to end before the fix:
/// a document containing `e673.dsce9.akamaiedge.net` (an Akamai CDN edge
/// hostname) came back `Malicious / Block`.
///
/// A corpus audit on 2026-12-28 found 1,861 of 3,707 domain indicators failing
/// these checks: 1,319 with a TLD IANA has never delegated, 313 truncated
/// hosts, 224 file names posing as domains such as `11889.cmd`, and 5 CDN or
/// vendor domains. They were removed.
///
/// This test asserts the corpus stays clean. It complements the loader's own
/// denylist in `pipeline::ioc`, which rejects such entries at load time — this
/// catches them in the FILE, that catches them in the ENGINE.
#[test]
fn negative_string_indicators_contain_no_vendor_or_reserved_entries() {
    if !hash_dir().exists() {
        eprintln!("skipping: {} is absent", hash_dir().display());
        return;
    }

    // Vendor, CDN and reserved names that must never appear as indicators.
    const DENIED: &[&str] = &[
        "microsoft.com",
        "google.com",
        "cloudflarecdn.com",
        "akamaiedge.net",
        "outlook.com",
        "8.8.8.8",
        "1.1.1.1",
        "127.0.0.1",
        "10.0.0.1",
    ];

    let mut offenders: Vec<String> = Vec::new();
    for (file, kind) in [
        ("domains.txt", "domain"),
        ("ips.txt", "ip"),
        ("urls.txt", "url"),
    ] {
        for value in read_digests(&hash_dir().join(file)) {
            let v = value.to_ascii_lowercase();
            for denied in DENIED {
                let hit = match kind {
                    "domain" => v == *denied || v.ends_with(&format!(".{denied}")),
                    "ip" => v == *denied,
                    // a URL counts if its host is the denied name
                    _ => {
                        v.contains(&format!("://{denied}"))
                            || v.contains(&format!("://{denied}/"))
                            || v.contains(&format!(".{denied}/"))
                    }
                };
                if hit {
                    offenders.push(format!("{file}: {value}"));
                }
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "{} string indicator(s) name vendor, CDN or reserved infrastructure — \
         each one blocks legitimate delivery: {:?}",
        offenders.len(),
        &offenders[..offenders.len().min(10)]
    );
}

/// NEGATIVE: every domain indicator ends in a TLD that has actually been
/// delegated, so it can name a reachable host.
///
/// An indicator whose final label is not a real TLD is doubly wrong: it can
/// never match a genuine domain, because a real host ends in a delegated TLD,
/// so the entry claims coverage that cannot fire — and it is simultaneously a
/// latent false positive, since a document containing the literal token would
/// match it and be blocked.
#[test]
fn negative_domain_indicators_have_delegated_tlds() {
    let path = hash_dir().join("domains.txt");
    if !path.exists() {
        eprintln!("skipping: {} is absent", path.display());
        return;
    }

    // A curated set of labels that have appeared in this corpus and are not
    // delegated TLDs. IANA's full list is not embedded here — that would be a
    // data dependency in a unit test — so this asserts the specific junk that
    // shipped rather than re-deriving the root zone.
    const NEVER_DELEGATED: &[&str] = &[
        "virus",
        "virobj",
        "pdf",
        "yar",
        "xsl",
        "sct",
        "rules",
        "devtunnels",
        "workers",
        "linkpc",
        "myvnc",
        "usrfiles",
        "vultrusercontent",
        "ngrok",
        "signalplus",
        "allsoulu",
        "adoc",
        "duckdns",
        "trycloudflare",
        "amazonaws",
        "sytes",
        "firebaseio",
        "hopto",
    ];

    let mut offenders: Vec<String> = Vec::new();
    for value in read_digests(&path) {
        let v = value.to_ascii_lowercase();
        let tld = v.rsplit('.').next().unwrap_or_default();
        if NEVER_DELEGATED.contains(&tld) {
            offenders.push(value);
        }
    }

    assert!(
        offenders.is_empty(),
        "{} domain indicator(s) end in a label that has never been delegated, \
         so they can never match a real host: {:?}",
        offenders.len(),
        &offenders[..offenders.len().min(10)]
    );
}
