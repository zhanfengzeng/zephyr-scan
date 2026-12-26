//! Invariant property tests (direction B1).
//!
//! The non-negotiable invariants were guarded only by discrete example
//! tests — every implementation change could quietly move a boundary no
//! example covered. These properties state the invariants over ARBITRARY
//! inputs, so a drift fails without anyone thinking to test the new
//! boundary.

use proptest::prelude::*;
use zephyr_scan::config::{ScanConfig, Settings};
use zephyr_scan::pipeline::{parser, Engine, Finding, ScanRequest, Severity, Source, Verdict};

/// Any severity, any well-known rule id (stage-error ids included), plus
/// arbitrary exotic ids.
fn finding_strategy() -> impl Strategy<Value = Finding> {
    (
        prop::sample::select(vec![
            "rules.scan_error",
            "sandbox.submit_error",
            "llm.request_error",
            "ai.inference_timeout",
            "vba.decompress_timeout",
            "heuristic.high_entropy",
            "binary.sfx_archive",
            "rule.custom.7",
        ]),
        prop::sample::select(vec![Severity::Info, Severity::Warn, Severity::Critical]),
    )
        .prop_map(|(rule, sev)| Finding::new(Engine::Rule, rule, sev, "property"))
}

const STAGE_ERROR_IDS: [&str; 5] = [
    "rules.scan_error",
    "sandbox.submit_error",
    "llm.request_error",
    "ai.inference_timeout",
    "vba.decompress_timeout",
];

// Invariant (fail-closed): under `fail_closed_on_stage_error`, ANY
// finding set containing a stage error escalates to Error/Block — no
// combination of surrounding evidence, severities or duplicates can
// downgrade it.
proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn prop_stage_error_always_escalates(findings in proptest::collection::vec(finding_strategy(), 0..12)) {
        let cfg = ScanConfig::default(); // fail_closed_on_stage_error = true
        let has_stage_error = findings.iter().any(|f| STAGE_ERROR_IDS.contains(&f.rule_id.as_str()));
        // Keep non-stage-error criticals out: those escalate to Malicious
        // on their own account and would mask the property under test.
        let findings: Vec<Finding> = findings
            .into_iter()
            .filter(|f| STAGE_ERROR_IDS.contains(&f.rule_id.as_str()) || f.severity != Severity::Critical)
            .collect();
        let (verdict, action) = zephyr_scan::pipeline::decide_with_escalation(&mut findings.clone(), &cfg);
        if has_stage_error {
            prop_assert_eq!(verdict, Verdict::Error);
            prop_assert!(matches!(action, zephyr_scan::pipeline::Action::Block));
        } else {
            prop_assert_ne!(verdict, Verdict::Error);
        }
    }
}

// Invariant (reload never half-applies): for ANY current/candidate
// pair, every restart-required setting in the MERGED config equals the
// running one — a candidate can never partially leak a frozen field.
proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn prop_merge_freezes_every_restart_required_field(
        b in prop::bool::ANY,
        u1 in 0u32..1000,
        u2 in 0u32..1000,
    ) {
        let current = Settings::default();
        let mut candidate = current.clone();
        candidate.server.http_addr = format!("127.0.0.1:{}", 9000 + (u1 % 500));
        candidate.server.max_concurrency = ((u1 % 900) + 1) as usize;
        candidate.scan.max_body_bytes = ((u2 % 90_000) + 1024) as usize;
        candidate.scan.block_threshold = 0.1 + (u1 % 80) as f32 / 100.0;
        candidate.report.api_enabled = b;
        candidate.siem.enabled = !b;
        candidate.llm.enabled = b;

        let merged = zephyr_scan::config::reload::merge(&current, candidate);
        for name in zephyr_scan::config::reload::restart_required_names() {
            let a = zephyr_scan::config::reload::setting_json(&merged, name.as_str());
            let c = zephyr_scan::config::reload::setting_json(&current, name.as_str());
            if a != c {
                return Err(proptest::test_runner::TestCaseError::fail(format!(
                    "merge leaked restart-required field {name}: merged {a:?} vs running {c:?}"
                )));
            }
        }
    }
}

// Invariant (resource limits): arbitrarily nested/large XML never
// exceeds the parser ceilings.
proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn prop_parser_respects_node_and_depth_limits(breadth in 1usize..400, depth in 1usize..50) {
        let mut doc = String::new();
        for _ in 0..depth {
            doc.push_str("<a>");
        }
        for i in 0..breadth {
            doc.push_str(&format!("<b>{}</b>", i % 10));
        }
        for _ in 0..depth {
            doc.push_str("</a>");
        }
        let req = ScanRequest::new(
            Source::Http,
            Some("application/xml".into()),
            doc.into_bytes().into(),
        );
        let parsed = parser::parse(&req).expect("well-formed xml");
        prop_assert!(parsed.max_depth <= parser::MAX_DEPTH);
        prop_assert!(parsed.node_count <= parser::MAX_NODES);
    }
}

// Invariant (no payload bytes in findings): for arbitrary binary
// payloads, no finding message quotes a distinctive marker the payload
// carries — the redaction rule as a property over input space.
proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn prop_finding_messages_never_quote_payload(bytes in proptest::collection::vec(prop::num::u8::ANY, 24..200)) {
        let mut payload = b"ZZPROPERTYMARKER".to_vec();
        payload.extend_from_slice(&bytes);
        let req = ScanRequest::new(Source::Http, None, payload.into());
        let cfg = ScanConfig::default();
        let report = zephyr_scan::pipeline::run(&req, &cfg);
        for f in &report.findings {
            prop_assert!(
                !f.message.contains("ZZPROPERTYMARKER"),
                "finding quotes payload bytes: {}",
                f.message
            );
        }
    }
}
