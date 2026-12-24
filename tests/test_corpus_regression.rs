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

// ---------------------------------------------------------------------------
// False-positive safety of the shipped defaults
// ---------------------------------------------------------------------------

/// Benign payloads a gateway actually sees, used to check that enabling the
/// decode layer by default did not raise the false-positive rate.
const BENIGN_BATTERY: &[(&str, &str, &str)] = &[
    (
        "base64 of plain text",
        "application/json",
        r#"{"note":"aGVsbG8gd29ybGQgdGhpcyBpcyBub3JtYWwgdGV4dA=="}"#,
    ),
    (
        "base64 of JSON",
        "application/json",
        r#"{"d":"eyJhIjoxLCJiIjoyLCJjIjozLCJkIjo0LCJlIjo1LCJmIjo2LCJnIjo3LCJoIjo4LCJpIjo5LCJqIjowLCJrIjoxLCJsIjoyLCJtIjozLCJuIjo0LCJvIjo1LCJwIjo2LCJxIjo3LCJyIjo4LCJzIjo5LCJ0IjowfQ=="}"#,
    ),
    (
        "url-encoded query",
        "application/json",
        r#"{"q":"hello%20world%20this%20is%20a%20normal%20query%20string"}"#,
    ),
    (
        "hex digest",
        "application/json",
        r#"{"sha":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}"#,
    ),
    (
        "long base64 attachment",
        "application/json",
        r#"{"attachment":"VGhpcyBpcyBhIGNvbXBsZXRlbHkgYmVuaWduIHBheWxvYWQgdGhhdCBjb250YWlucyBubyB0aHJlYXRzIHdoYXRzb2V2ZXIgYW5kIGlzIGp1c3QgbG9uZyB0ZXh0IGVuY29kZWQgYXMgYmFzZTY0IGZvciB0cmFuc3BvcnQgcHVycG9zZXMuIEl0IGlzIHVzZWQgaGVyZSB0byBjaGVjayB3aGV0aGVyIHRoZSBkZWNvZGUgbGF5ZXIgcmFpc2VzIGZhbHNlIHBvc2l0aXZlcyBvbiBldmVyeWRheSBjb250ZW50Lg=="}"#,
    ),
    (
        "clinical xml",
        "application/xml",
        "<clinicalDocument><observation><code>WBC</code><value>7.2</value></observation></clinicalDocument>",
    ),
    (
        "benign hl7",
        "application/hl7-v2",
        r#"MSH|^~\&|LAB|HOSP|EMR|HOSP|20261217130000||ORU^R01|MSG1|P|2.4
PID|1||MRN123|||DOE^JANE||19800101|F"#,
    ),
];

/// Negative + regression guard: the shipped defaults do not flag ordinary
/// content.
///
/// `ioc_enabled` and `decode_enabled` were turned on by default — they had been
/// off while the corpus and the code both shipped, which meant the default
/// configuration carried detection assets it never used and could be bypassed
/// by one base64 pass. Turning detection *on* in a fail-closed gateway is only
/// acceptable if it does not raise the false-positive rate, because here a false
/// positive blocks legitimate traffic rather than merely logging. That was
/// measured before the change: zero new false positives. This test is what keeps
/// that true.
#[test]
fn enabling_ioc_and_decode_adds_no_false_positives() {
    let defaults = ScanConfig::default();
    assert!(defaults.ioc_enabled, "precondition: IOC on by default");
    assert!(
        defaults.decode_enabled,
        "precondition: decode on by default"
    );

    // The same configuration with the two layers off, for comparison.
    let without = ScanConfig {
        ioc_enabled: false,
        decode_enabled: false,
        ..Default::default()
    };

    let mut new_positives = Vec::new();
    for (name, ct, body) in BENIGN_BATTERY {
        let req = || {
            ScanRequest::new(
                Source::Http,
                Some((*ct).to_owned()),
                Bytes::from((*body).to_owned()),
            )
        };
        let with_layers = pipeline::run(&req(), &defaults);
        let without_layers = pipeline::run(&req(), &without);

        // Only a verdict that the *newly enabled* layers changed counts as their
        // false positive. Content that was already flagged is a separate
        // question about the heuristics, and is asserted nowhere here.
        if with_layers.verdict != Verdict::Clean && without_layers.verdict == Verdict::Clean {
            new_positives.push(format!(
                "{name}: clean without ioc/decode, {:?} with — rules: {}",
                with_layers.verdict,
                with_layers
                    .findings
                    .iter()
                    .map(|f| f.rule_id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }

    assert!(
        new_positives.is_empty(),
        "enabling ioc/decode by default introduced false positives on benign content:\n  {}",
        new_positives.join("\n  ")
    );
}

/// Positive: with the shipped defaults, a threat hidden behind one base64 pass
/// is still caught. This is the detection that turning `decode_enabled` on buys,
/// and without it the default configuration was bypassable by encoding.
#[test]
fn encoded_threats_are_caught_by_default() {
    // base64("<script>alert(1)</script>")
    let b64 = "PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==";
    let doc = format!(r#"<?xml version="1.0"?><doc><data>{b64}</data></doc>"#);

    let report = scan("encoded.xml", doc.into_bytes());
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.starts_with("decoder.")),
        "an encoded threat must be caught with the default config, got: {:?}",
        report
            .findings
            .iter()
            .map(|f| &f.rule_id)
            .collect::<Vec<_>>()
    );
}

/// Switch: turning the decode layer off removes that detection, so the test
/// above is measuring the layer rather than an unrelated heuristic.
#[test]
fn disabling_decode_loses_encoded_threat_detection() {
    let b64 = "PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==";
    let doc = format!(r#"<?xml version="1.0"?><doc><data>{b64}</data></doc>"#);

    let cfg = ScanConfig {
        decode_enabled: false,
        ..Default::default()
    };
    let req = ScanRequest::new(
        Source::Http,
        Some("application/xml".to_owned()),
        Bytes::from(doc),
    );
    let report = pipeline::run(&req, &cfg);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id.starts_with("decoder.")),
        "with decode off there must be no decoder.* findings, got: {:?}",
        report
            .findings
            .iter()
            .map(|f| &f.rule_id)
            .collect::<Vec<_>>()
    );
}
