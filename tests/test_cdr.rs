//! Integration tests for CDR (content disarm and reconstruction).
//!
//! Exercises the public entry points — `pipeline::cdr::reconstruct` and
//! `pipeline::run` — rather than internals, so these survive implementation
//! changes.

use bytes::Bytes;
use zephyr_scan::config::ScanConfig;
use zephyr_scan::pipeline::cdr::{self, CdrConfig, CdrOutcome, DeclineReason, RemovalKind};
use zephyr_scan::pipeline::{ScanRequest, Source, Verdict};

fn scan_cfg() -> ScanConfig {
    ScanConfig::default()
}

fn cdr_enabled() -> CdrConfig {
    CdrConfig {
        enabled: true,
        ..Default::default()
    }
}

fn request(body: &[u8], content_type: Option<&str>) -> ScanRequest {
    ScanRequest::new(
        Source::Http,
        content_type.map(|c| c.to_string()),
        Bytes::copy_from_slice(body),
    )
}

/// Build a ZIP archive in memory.
fn zip_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
        let options = zip::write::SimpleFileOptions::default();
        for (name, data) in entries {
            writer.start_file(*name, options).unwrap();
            std::io::Write::write_all(&mut writer, data).unwrap();
        }
        writer.finish().unwrap();
    }
    buf
}

/// Positive: a scripted XML document is disarmed, and the reconstructed copy
/// is verified clean by a full pipeline re-scan.
#[test]
fn cdr_disarms_scripted_xml_and_verifies_it() {
    let body = b"<patient><id>1</id><script>fetch('http://evil')</script></patient>";
    let outcome = cdr::reconstruct(
        &request(body, Some("application/xml")),
        &scan_cfg(),
        &cdr_enabled(),
    );

    let bytes = outcome.bytes().expect("expected a deliverable copy");
    let text = String::from_utf8_lossy(bytes);
    assert!(!text.contains("<script"), "script survived: {text}");
    assert!(text.contains("<id>1</id>"), "benign content lost: {text}");

    // The gate is real: re-running the pipeline over the delivered bytes must
    // agree that they are clean.
    let rescan = zephyr_scan::pipeline::run(&request(bytes, Some("application/xml")), &scan_cfg());
    assert_eq!(rescan.verdict, Verdict::Clean);
}

/// Positive: an XXE document is delivered without its DTD, so the external
/// entity can never be resolved downstream.
#[test]
fn cdr_removes_doctype_and_entity_declarations() {
    let body = b"<?xml version=\"1.0\"?>\n<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>\n<r>ok</r>";
    let outcome = cdr::reconstruct(
        &request(body, Some("application/xml")),
        &scan_cfg(),
        &cdr_enabled(),
    );

    let bytes = outcome.bytes().expect("expected a deliverable copy");
    let text = String::from_utf8_lossy(bytes);
    assert!(!text.contains("DOCTYPE"), "DOCTYPE survived: {text}");
    assert!(!text.contains("ENTITY"), "ENTITY survived: {text}");
    assert!(outcome
        .summary()
        .removals
        .iter()
        .any(|r| r.kind == RemovalKind::ExternalEntity));
}

/// Positive: a macro-enabled OOXML document is delivered without its VBA
/// project, while the document body is preserved.
#[test]
fn cdr_strips_vba_project_from_ooxml() {
    let archive = zip_with(&[
        ("word/document.xml", b"<w:document>hello</w:document>"),
        ("word/vbaProject.bin", b"MACRO-BYTES"),
        ("[Content_Types].xml", b"<Types/>"),
    ]);

    let outcome = cdr::reconstruct(&request(&archive, None), &scan_cfg(), &cdr_enabled());
    let rebuilt = outcome.bytes().expect("expected a deliverable copy");

    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(rebuilt)).unwrap();
    let names: Vec<String> = (0..zip.len())
        .map(|i| {
            zip.by_index(i)
                .unwrap()
                .name()
                .map(|n| n.to_string())
                .unwrap_or_default()
        })
        .collect();
    assert!(
        !names.iter().any(|n| n.ends_with("vbaProject.bin")),
        "macro part survived: {names:?}"
    );
    assert!(
        names.iter().any(|n| n == "word/document.xml"),
        "document part lost: {names:?}"
    );
}

/// Negative: benign content is delivered unchanged, with no removals — CDR
/// must not corrupt documents that were never dangerous.
#[test]
fn cdr_leaves_benign_document_intact() {
    let body = b"<patient><name>ok</name></patient>";
    let outcome = cdr::reconstruct(
        &request(body, Some("application/xml")),
        &scan_cfg(),
        &cdr_enabled(),
    );
    match outcome {
        CdrOutcome::Sanitized(s) => {
            assert!(s.removals.is_empty(), "unexpected removals");
            assert_eq!(s.bytes.as_slice(), body);
            assert_eq!(s.rescan_verdict, Verdict::Clean);
        }
        other => panic!("expected deliverable copy, got {other:?}"),
    }
}

/// Fail-closed: when the threat survives reconstruction, nothing is
/// delivered — the re-scan gate decides, not the sanitiser.
#[test]
fn cdr_declines_when_threat_survives_reconstruction() {
    let body = b"<r>X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*</r>";
    let outcome = cdr::reconstruct(
        &request(body, Some("application/xml")),
        &scan_cfg(),
        &cdr_enabled(),
    );

    assert!(
        !outcome.is_deliverable(),
        "must not deliver a dirty rebuild"
    );
    let summary = outcome.summary();
    assert_eq!(summary.reason, Some(DeclineReason::RescanNotClean));
    assert_eq!(summary.rescan_verdict, Some(Verdict::Malicious));
}

/// Switch: with CDR disabled, no payload is ever rebuilt or delivered.
#[test]
fn cdr_disabled_delivers_nothing() {
    let cfg = CdrConfig::default();
    assert!(!cfg.enabled);
    let outcome = cdr::reconstruct(
        &request(b"<root>ok</root>", Some("application/xml")),
        &scan_cfg(),
        &cfg,
    );
    assert!(!outcome.is_deliverable());
    assert_eq!(outcome.summary().reason, Some(DeclineReason::Disabled));
}

/// Fail-closed: formats with no safe reconstruction are declined rather than
/// returned corrupted.
#[test]
fn cdr_declines_unsupported_formats() {
    // A legacy OLE compound document (D0 CF 11 E0 magic).
    let mut ole = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    ole.extend_from_slice(&[0u8; 64]);
    let outcome = cdr::reconstruct(&request(&ole, None), &scan_cfg(), &cdr_enabled());
    assert!(!outcome.is_deliverable());
    assert_eq!(
        outcome.summary().reason,
        Some(DeclineReason::UnsupportedType)
    );
}

/// Boundary: an empty payload and an oversized payload are both declined, and
/// neither produces bytes.
#[test]
fn cdr_boundary_inputs_are_declined() {
    let empty = cdr::reconstruct(
        &request(b"", Some("application/xml")),
        &scan_cfg(),
        &cdr_enabled(),
    );
    assert!(!empty.is_deliverable());

    let tiny_limit = CdrConfig {
        enabled: true,
        max_bytes: 4,
        ..Default::default()
    };
    let oversized = cdr::reconstruct(
        &request(b"<root>much too long</root>", Some("application/xml")),
        &scan_cfg(),
        &tiny_limit,
    );
    assert!(!oversized.is_deliverable());
    assert_eq!(oversized.summary().reason, Some(DeclineReason::TooLarge));
}
