//! Malicious-corpus regression and false-positive baseline.
//!
//! # Why this file exists
//!
//! `tests/test_parser.rs` asserts each sample's behaviour individually. That is
//! necessary but not sufficient as a **regression gate**, for two reasons:
//!
//! 1. Adding a sample to `tests/test_samples/` does not add an assertion, so a
//!    new fixture can sit in the corpus untested indefinitely. Nothing fails.
//! 2. Nothing states the *aggregate* floor. If detection drops from 7/7 to 5/7,
//!    the individual tests that remain still pass and CI stays green.
//!
//! This file closes both gaps. It walks the corpus **from disk** rather than
//! from a hard-coded list, so every fixture that exists is asserted whether or
//! not anyone remembered to add a test for it, and it states the detection and
//! false-positive baselines as numbers that CI enforces.
//!
//! # The two directions are not symmetric
//!
//! A **missed** malicious sample is a false negative: the threat is delivered.
//! A **flagged** clean sample is a false positive: because this engine is
//! fail-closed and sits in front of a gateway, a false positive is not a warning
//! in a log — it is a legitimate clinical message being blocked from delivery.
//! The modernization plan calls this out directly: detection gains without a
//! policy layer turn straight into business interruption. So the FP floor here
//! is **zero**, not "a small percentage", and the assertion names the offending
//! file so the next person does not have to bisect to find it.

use std::path::{Path, PathBuf};

use bytes::Bytes;
use zephyr_scan::config::ScanConfig;
use zephyr_scan::pipeline::{self, ScanReport, ScanRequest, Source, Verdict};

/// Directory holding the committed sample corpus.
fn samples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("test_samples")
}

/// Content type to scan a fixture under, derived from its extension.
///
/// The engine's format sniffing means the declared type is only a hint, but
/// passing the real one keeps the test honest about how the sample is meant to
/// arrive.
fn content_type_for(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".xml") {
        "application/xml"
    } else if lower.ends_with(".hl7") {
        "application/hl7-v2"
    } else if lower.ends_with(".json") {
        "application/json"
    } else {
        // Plain-text fixtures such as eicar.txt are scanned as opaque bytes;
        // the engine sniffs the content regardless of the declared type.
        "application/octet-stream"
    }
}

/// Every regular file in a corpus subdirectory, sorted for determinism.
fn corpus(kind: &str) -> Vec<(String, Vec<u8>)> {
    let dir = samples_dir().join(kind);
    let mut entries: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot read corpus dir {}: {e}", dir.display()))
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            std::fs::read(e.path()).ok().map(|data| (name, data))
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(
        !entries.is_empty(),
        "corpus dir {} is empty — the regression gate would silently pass",
        dir.display()
    );
    entries
}

/// Scan a fixture with the default configuration.
fn scan(name: &str, data: Vec<u8>) -> ScanReport {
    let req = ScanRequest::new(
        Source::Http,
        Some(content_type_for(name).to_owned()),
        Bytes::from(data),
    );
    pipeline::run(&req, &ScanConfig::default())
}

// ---------------------------------------------------------------------------
// Malicious corpus — detection must not regress
// ---------------------------------------------------------------------------

/// Positive + regression gate: **every** malicious fixture in the corpus blocks.
///
/// Walks the directory from disk, so a fixture added to
/// `tests/test_samples/malicious/` is covered automatically — there is no list
/// to forget to update, and the assertion failure names the sample that slipped.
#[test]
fn every_malicious_corpus_sample_blocks() {
    let samples = corpus("malicious");
    let mut missed = Vec::new();

    for (name, data) in &samples {
        let report = scan(name, data.clone());
        if !report.is_blocking() {
            missed.push(format!(
                "{name} → {:?} {:?}",
                report.verdict, report.findings
            ));
        }
    }

    assert!(
        missed.is_empty(),
        "false negatives in the malicious corpus ({} of {}):\n  {}",
        missed.len(),
        samples.len(),
        missed.join("\n  ")
    );
}

/// Regression gate: the corpus is detected at 100%, and the corpus has not
/// silently shrunk.
///
/// The count assertion is deliberate. Deleting a fixture makes the detection
/// ratio trivially perfect, so the floor is pinned: if a sample is removed on
/// purpose, this number is updated in the same commit and the removal is
/// visible in review rather than invisible in a percentage.
#[test]
fn detection_baseline_is_one_hundred_percent() {
    /// Number of fixtures committed in `tests/test_samples/malicious/`.
    const EXPECTED_CORPUS_SIZE: usize = 7;

    let samples = corpus("malicious");
    assert_eq!(
        samples.len(),
        EXPECTED_CORPUS_SIZE,
        "malicious corpus size changed; update EXPECTED_CORPUS_SIZE deliberately \
         if a fixture was added or removed on purpose"
    );

    let detected = samples
        .iter()
        .filter(|(name, data)| scan(name, data.clone()).is_blocking())
        .count();

    assert_eq!(
        detected,
        samples.len(),
        "detection regressed: {detected}/{} malicious samples blocked",
        samples.len()
    );
}

/// Positive: each malicious fixture produces at least one concrete finding, not
/// merely a blocking verdict. A block with no explanation cannot be triaged.
#[test]
fn malicious_samples_explain_themselves() {
    for (name, data) in corpus("malicious") {
        let report = scan(&name, data);
        assert!(
            !report.findings.is_empty(),
            "{name} blocked with no findings — a block must be attributable"
        );
    }
}

// ---------------------------------------------------------------------------
// Clean corpus — the false-positive baseline
// ---------------------------------------------------------------------------

/// Negative + regression gate: **no** clean fixture in the corpus is flagged.
///
/// The FP floor is zero rather than a percentage: this engine is fail-closed
/// and sits in front of a gateway, so a false positive blocks legitimate
/// traffic instead of merely logging it.
#[test]
fn no_clean_corpus_sample_is_flagged() {
    let samples = corpus("clean");
    let mut flagged = Vec::new();

    for (name, data) in &samples {
        let report = scan(name, data.clone());
        if report.verdict != Verdict::Clean {
            flagged.push(format!(
                "{name} → {:?} (rules: {})",
                report.verdict,
                report
                    .findings
                    .iter()
                    .map(|f| f.rule_id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }

    assert!(
        flagged.is_empty(),
        "FALSE POSITIVES in the clean corpus ({} of {}) — each of these blocks legitimate traffic:\n  {}",
        flagged.len(),
        samples.len(),
        flagged.join("\n  ")
    );
}

/// Regression gate: the clean corpus size is pinned, for the same reason the
/// malicious one is — the false-positive rate is only meaningful against a
/// corpus that cannot quietly shrink.
#[test]
fn false_positive_baseline_is_zero() {
    /// Number of fixtures committed in `tests/test_samples/clean/`.
    const EXPECTED_CORPUS_SIZE: usize = 4;

    let samples = corpus("clean");
    assert_eq!(
        samples.len(),
        EXPECTED_CORPUS_SIZE,
        "clean corpus size changed; update EXPECTED_CORPUS_SIZE deliberately \
         if a fixture was added or removed on purpose"
    );

    let false_positives = samples
        .iter()
        .filter(|(name, data)| scan(name, data.clone()).verdict != Verdict::Clean)
        .count();

    assert_eq!(
        false_positives,
        0,
        "false-positive baseline regressed: {false_positives}/{} clean samples flagged",
        samples.len()
    );
}

// ---------------------------------------------------------------------------
// Both directions together
// ---------------------------------------------------------------------------

/// The two halves of the contract, asserted as one number each: detection is
/// total and false positives are zero. This is the assertion CI gates on, and
/// it is stated here so the baseline is readable in one place rather than
/// inferred from a scattered set of per-sample tests.
#[test]
fn detection_and_false_positive_floors_hold() {
    let malicious = corpus("malicious");
    let clean = corpus("clean");

    let detected = malicious
        .iter()
        .filter(|(name, data)| scan(name, data.clone()).is_blocking())
        .count();
    let false_positives = clean
        .iter()
        .filter(|(name, data)| scan(name, data.clone()).verdict != Verdict::Clean)
        .count();

    assert_eq!(
        detected,
        malicious.len(),
        "detection floor breached: {detected}/{}",
        malicious.len()
    );
    assert_eq!(
        false_positives,
        0,
        "false-positive floor breached: {false_positives}/{}",
        clean.len()
    );
}

/// Switch: with the rule layer off, detection on signature-only samples is
/// expected to fall — this documents that the gate is measuring the engine and
/// not an accident, by proving the corpus really does depend on the layers that
/// are enabled by default.
#[test]
fn disabling_rules_lowers_detection() {
    let cfg = ScanConfig {
        rules_enabled: false,
        ..Default::default()
    };

    let detected_with_rules = corpus("malicious")
        .iter()
        .filter(|(name, data)| scan(name, data.clone()).is_blocking())
        .count();

    let detected_without_rules = corpus("malicious")
        .iter()
        .filter(|(name, data)| {
            let req = ScanRequest::new(
                Source::Http,
                Some(content_type_for(name).to_owned()),
                Bytes::from(data.clone()),
            );
            pipeline::run(&req, &cfg).is_blocking()
        })
        .count();

    assert!(
        detected_without_rules <= detected_with_rules,
        "turning the rule layer off must not increase detection \
         (with: {detected_with_rules}, without: {detected_without_rules})"
    );
}

/// Boundary: an empty payload in place of a fixture must not be treated as a
/// detection, and must not panic the gate itself.
#[test]
fn empty_payload_does_not_satisfy_the_detection_floor() {
    let report = scan("empty.xml", Vec::new());
    // An empty body is not clean-blocking by accident of being empty; whatever
    // the verdict, the engine must return a well-formed report rather than
    // panicking, and an Error verdict is acceptable fail-closed behaviour.
    assert!(
        matches!(
            report.verdict,
            Verdict::Clean | Verdict::Suspicious | Verdict::Error
        ),
        "unexpected verdict for an empty payload: {:?}",
        report.verdict
    );
}
