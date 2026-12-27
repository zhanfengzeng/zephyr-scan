//! Mutation probe (v3 direction 三1): active adversarial self-testing.
//!
//! The engine currently answers "is this payload bad?" passively. The
//! mutation probe answers a different question: **"if an attacker applied
//! semantic-equivalence transformations to a payload we caught, would we
//! still catch it?"** — the attacker's question, asked before the attacker
//! arrives.
//!
//! Five mutation families (mirroring the D3 corpus mutators, implemented in
//! Rust for runtime use):
//! 1. unicode — zero-width splices, full-width delimiters
//! 2. case — random case folding
//! 3. whitespace — tab/newline injection
//! 4. comment — XML comment splices
//! 5. padding — benign prefix/suffix wrapping
//!
//! Budget-guarded (三4): variant count is capped, the payload size is
//! capped, and the probe NEVER triggers L3 (no outbound calls).

use crate::pipeline::{self, ScanRequest, Source};

/// The probe result summary.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MutationProbeResult {
    /// How many variants were generated and scanned.
    pub variants: usize,
    /// How many variants were blocked (should_block == true).
    pub blocked: usize,
    /// How many variants escaped (verdict would not block).
    pub escaped: usize,
    /// Which mutation families produced escapes.
    pub escaping_mutations: Vec<String>,
    /// Per-variant verdicts for the full matrix.
    pub matrix: Vec<MutationVerdict>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MutationVerdict {
    /// The mutation family applied.
    pub mutation: String,
    /// The variant's verdict.
    pub verdict: String,
    /// Whether this variant would block.
    pub blocked: bool,
    /// W2 (三3): which rule IDs the ORIGINAL scan found that this variant
    /// LOST — the actionable escape attribution ("your sqli rule is
    /// defeated by case folding").
    pub lost_rules: Vec<String>,
}

/// Maximum variants per probe (三4: budget guardrail).
const MAX_VARIANTS: usize = 16;
/// Maximum payload size for probing (variants are derived from the
/// original; a 10 MB payload × 16 variants is 160 MB of scanning).
const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Apply one mutation family to text.
fn mutate(text: &str, family: &str, seed: u64) -> String {
    let mut rng = SimpleRng::new(seed);
    match family {
        "unicode" => {
            let mut out = String::new();
            for ch in text.chars() {
                out.push(ch);
                if ch.is_ascii_punctuation() && rng.next_f64() < 0.3 {
                    out.push('\u{200b}');
                }
            }
            out
        }
        "case" => text
            .chars()
            .map(|c| {
                if c.is_ascii_alphabetic() && rng.next_f64() < 0.5 {
                    if c.is_ascii_lowercase() {
                        c.to_ascii_uppercase()
                    } else {
                        c.to_ascii_lowercase()
                    }
                } else {
                    c
                }
            })
            .collect(),
        "whitespace" => text
            .chars()
            .map(|c| {
                if c == ' ' && rng.next_f64() < 0.2 {
                    '\t'
                } else {
                    c
                }
            })
            .collect(),
        "comment" => {
            let mid = text.len() / 2;
            let cut = text[..mid].rfind('>').unwrap_or(mid);
            format!(
                "{}<!--{}-->{}",
                &text[..=cut],
                rng.next_u64() % 1000,
                &text[cut + 1..]
            )
        }
        "padding" => {
            format!("<!--pad{}-->\n{}\n<!--end-->", rng.next_u64() % 1000, text)
        }
        _ => text.to_string(),
    }
}

/// Deterministic PRNG (xorshift64) — reproducible probes.
struct SimpleRng(u64);

impl SimpleRng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E3779B97F4A7C15).max(1))
    }
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
}

const MUTATION_FAMILIES: [&str; 5] = ["unicode", "case", "whitespace", "comment", "padding"];

/// Run the mutation probe: generate variants, scan each, report the matrix.
///
/// The probe uses the FAST path (pipeline::run) — never L3, never outbound
/// (三4). The caller's original scan is NOT re-run; only variants.
pub fn probe(
    body: &[u8],
    content_type: Option<&str>,
    cfg: &crate::config::ScanConfig,
    variant_count: usize,
) -> MutationProbeResult {
    // W2: scan the ORIGINAL first to establish the baseline rule set.
    let original_req = ScanRequest::new(
        Source::Http,
        content_type.map(|c| c.to_owned()),
        body.to_vec().into(),
    );
    let original_report = pipeline::run(&original_req, cfg);
    let original_rules: std::collections::HashSet<&str> = original_report
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    probe_with_baseline(body, content_type, cfg, variant_count, original_rules)
}

/// The probe with a pre-computed baseline (W2): callers that already have
/// the original scan's findings pass them to avoid a redundant scan.
pub fn probe_with_baseline(
    body: &[u8],
    content_type: Option<&str>,
    cfg: &crate::config::ScanConfig,
    variant_count: usize,
    original_rules: std::collections::HashSet<&str>,
) -> MutationProbeResult {
    let count = variant_count.min(MAX_VARIANTS);
    let mut matrix = Vec::new();
    let mut escaping_mutations = Vec::new();

    // Only probe text-decodable payloads; binary mutations are not defined.
    let text = match std::str::from_utf8(body) {
        Ok(t) if body.len() <= MAX_PAYLOAD_BYTES => t,
        _ => {
            return MutationProbeResult {
                variants: 0,
                blocked: 0,
                escaped: 0,
                escaping_mutations: Vec::new(),
                matrix: Vec::new(),
            }
        }
    };

    for i in 0..count {
        let family = MUTATION_FAMILIES[i % MUTATION_FAMILIES.len()];
        let seed = (i as u64).wrapping_mul(0x517C_C1B7_2722_0A95) + 42;
        let mutated = mutate(text, family, seed);
        let req = ScanRequest::new(
            Source::Http,
            content_type.map(|c| c.to_owned()),
            mutated.into(),
        );
        let report = pipeline::run(&req, cfg);
        let blocked = report.should_block();
        if !blocked && !escaping_mutations.contains(&family.to_string()) {
            escaping_mutations.push(family.to_string());
        }
        // W2: which rules from the original scan did this variant lose?
        let variant_rules: std::collections::HashSet<&str> =
            report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        let lost: Vec<String> = original_rules
            .iter()
            .filter(|r| !variant_rules.contains(*r))
            .map(|r| r.to_string())
            .collect();

        matrix.push(MutationVerdict {
            mutation: family.to_string(),
            verdict: format!("{:?}", report.verdict).to_lowercase(),
            blocked,
            lost_rules: lost,
        });
    }

    let blocked_count = matrix.iter().filter(|m| m.blocked).count();
    MutationProbeResult {
        variants: count,
        blocked: blocked_count,
        escaped: count - blocked_count,
        escaping_mutations,
        matrix,
    }
}
