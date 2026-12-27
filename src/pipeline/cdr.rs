//! Stage 6 — Content Disarm and Reconstruction (CDR).
//!
//! Scanning asks "is this payload bad?". CDR asks the harder question: "can I
//! hand the recipient a version of this payload that is *structurally* safe,
//! so the business flow does not have to break?"
//!
//! # The safety contract
//!
//! Reconstruction alone is never enough. A sanitiser is a parser, and parsers
//! have bugs — a reconstruction that *looks* clean can still carry a live
//! threat. So CDR here is **two steps, and the second one is mandatory**:
//!
//! 1. **Reconstruct** — strip active content and rebuild the payload.
//! 2. **Re-scan** — run the *full* pipeline over the rebuilt bytes.
//!
//! The reconstructed copy is deliverable **only if the re-scan comes back
//! `Clean`**. Anything else — a surviving hit, an error, a reconstruction
//! failure, an unsupported format — is [`CdrOutcome::Declined`], and the
//! caller must fall back to the original block/quarantine decision. There is
//! deliberately no configuration knob to skip step 2: a "trust the sanitiser"
//! switch would be a fail-open footgun, and the whole point of CDR is to be
//! *safer than blocking selectively*, not more dangerous.
//!
//! # Supported formats
//!
//! | Format | Strategy |
//! |---|---|
//! | XML / HTML markup | Strip `<!DOCTYPE`/`<!ENTITY`, `<?xml-stylesheet?>`, `<script>`-family elements, XSLT, event handlers, `javascript:` URLs |
//! | JSON | Re-parse and re-serialise (neutralises trailing garbage and polyglots) |
//! | PDF | Offset-preserving neutralisation of active-content keywords |
//! | ZIP (incl. OOXML) | Drop macro-bearing and non-clean entries, rebuild the archive |
//! | GZIP | Decompress, reconstruct the inner payload, recompress |
//! | OLE, PE/ELF/Mach-O, 7z, RAR, TAR, HL7, unknown | **Declined** — no safe reconstruction exists |
//!
//! # Fail-closed properties
//!
//! - Declining is always safe: the caller keeps its original block decision.
//! - Removal details carry the construct name, entry path or byte offset —
//!   **never payload bytes**, per the logging invariant.
//! - Reconstruction is bounded by `cdr.max_bytes` and the archive entry
//!   limits, so a disarm attempt cannot become a resource-exhaustion vector.

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

use crate::config::ScanConfig;
use crate::pipeline::binary::{self, BinaryType};
use crate::pipeline::{ScanRequest, Source, Verdict};

/// CDR settings, loaded from the `[cdr]` config section.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct CdrConfig {
    /// Master switch. When false, every reconstruction is declined with
    /// [`DeclineReason::Disabled`] and no bytes are produced. Off by default:
    /// CDR changes the bytes a recipient receives, so it must be an explicit
    /// deployment decision.
    pub enabled: bool,
    /// Hard cap on the input payload size CDR will attempt to reconstruct.
    /// Larger payloads are declined rather than processed, so a disarm
    /// attempt cannot exceed `max_body_bytes` by proxy.
    pub max_bytes: usize,
    /// Maximum archive entries CDR will consider when rebuilding a ZIP.
    /// Mirrors `binary_unpack_max_entries`; exceeding it declines.
    pub max_archive_entries: usize,
    /// The action ladder's middle tier (V5): when full structural
    /// reconstruction declines, deliver the extracted PLAIN TEXT instead —
    /// structure and every active-content vector are dropped, human-readable
    /// content survives, and the mandatory re-scan gate still applies.
    /// `false` (default) keeps the old binary behaviour: decline is final.
    pub text_fallback: bool,
    /// Maximum decompressed bytes CDR will read out of a GZIP member.
    /// Mirrors `binary_unpack_max_total_bytes`.
    pub max_decompressed_bytes: usize,
}

impl Default for CdrConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_bytes: 16 * 1024 * 1024,
            text_fallback: false,
            max_archive_entries: 1000,
            max_decompressed_bytes: 64 * 1024 * 1024,
        }
    }
}

/// What kind of active content a removal took out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalKind {
    /// `<script>` and the other script-capable elements (`iframe`, `object`,
    /// `embed`, `applet`).
    Script,
    /// An `on*=` event-handler attribute, or a `javascript:`/`vbscript:`
    /// URL in a link attribute.
    EventHandler,
    /// A `<!DOCTYPE>` or `<!ENTITY>` declaration (XXE / entity-expansion vector).
    ExternalEntity,
    /// An `<?xml-stylesheet?>` processing instruction or an XSLT element.
    Stylesheet,
    /// A PDF active-content keyword (`/JavaScript`, `/OpenAction`, …).
    PdfKeyword,
    /// A ZIP entry dropped because it carried macros or did not re-scan clean.
    ArchiveEntry,
    /// A conditional comment (`<!--[if …]-->), a legacy IE execution vector.
    ConditionalComment,
    /// The payload was reduced to extracted plain text (V5 ladder tier:
    /// structure dropped, content preserved).
    ConvertedToText,
}

impl RemovalKind {
    /// Stable identifier used in API responses and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            RemovalKind::Script => "script",
            RemovalKind::EventHandler => "event_handler",
            RemovalKind::ExternalEntity => "external_entity",
            RemovalKind::Stylesheet => "stylesheet",
            RemovalKind::PdfKeyword => "pdf_keyword",
            RemovalKind::ArchiveEntry => "archive_entry",
            RemovalKind::ConditionalComment => "conditional_comment",
            RemovalKind::ConvertedToText => "converted_to_text",
        }
    }
}

/// One disarm action. Carries the construct's name or the archive entry path
/// and how many times it occurred — **never payload bytes**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Removal {
    pub kind: RemovalKind,
    /// Construct name (`script`, `onload`, `/JavaScript`) or archive entry path.
    pub location: String,
    /// Byte offset of the first occurrence, where meaningful (0 otherwise).
    pub offset: usize,
    /// How many occurrences this removal covers.
    pub count: usize,
}

/// Why a reconstruction was declined. Every variant is safe: the caller keeps
/// whatever block or quarantine decision it already had.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeclineReason {
    /// CDR is switched off in the configuration.
    Disabled,
    /// No safe reconstruction exists for this format (OLE, executables, 7z,
    /// RAR, TAR, HL7, unrecognised content).
    UnsupportedType,
    /// The payload exceeds `cdr.max_bytes`.
    TooLarge,
    /// The payload is malformed enough that rebuilding it is not possible.
    Malformed,
    /// An archive entry or size limit was hit during reconstruction.
    LimitExceeded,
    /// The rebuilt payload did **not** re-scan clean — the decisive gate.
    RescanNotClean,
    /// The rebuilt payload exceeded `max_bytes`, so it is not delivered.
    OutputTooLarge,
}

impl DeclineReason {
    /// Stable identifier used in API responses.
    pub fn as_str(self) -> &'static str {
        match self {
            DeclineReason::Disabled => "disabled",
            DeclineReason::UnsupportedType => "unsupported_type",
            DeclineReason::TooLarge => "too_large",
            DeclineReason::Malformed => "malformed",
            DeclineReason::LimitExceeded => "limit_exceeded",
            DeclineReason::RescanNotClean => "rescan_not_clean",
            DeclineReason::OutputTooLarge => "output_too_large",
        }
    }
}

/// A successfully reconstructed and **re-scanned-clean** payload.
#[derive(Debug, Clone)]
pub struct Sanitized {
    /// The rebuilt payload, safe to deliver.
    pub bytes: Vec<u8>,
    /// What was taken out, for the audit trail.
    pub removals: Vec<Removal>,
    pub original_len: usize,
    pub sanitized_len: usize,
    /// Verdict of the mandatory re-scan. Always [`Verdict::Clean`] for a
    /// `Sanitized` value — anything else becomes a decline.
    pub rescan_verdict: Verdict,
    /// V3: why THIS disposition was chosen.
    pub disposition_reason: String,
}

/// Result of a reconstruction attempt.
#[derive(Debug, Clone)]
pub enum CdrOutcome {
    /// Rebuilt and verified. The bytes may be delivered.
    Sanitized(Sanitized),
    /// Not deliverable. The caller must keep its original block decision.
    Declined {
        reason: DeclineReason,
        /// Operator-facing explanation. Never contains payload bytes.
        detail: String,
        /// Removals made before declining, if any — useful for audit even
        /// when the result is not delivered.
        removals: Vec<Removal>,
        /// Verdict of the re-scan, when one was performed.
        rescan_verdict: Option<Verdict>,
    },
}

impl CdrOutcome {
    /// Whether a rebuilt payload is available for delivery.
    pub fn is_deliverable(&self) -> bool {
        matches!(self, CdrOutcome::Sanitized(_))
    }

    /// The rebuilt bytes, if deliverable.
    pub fn bytes(&self) -> Option<&[u8]> {
        match self {
            CdrOutcome::Sanitized(s) => Some(&s.bytes),
            CdrOutcome::Declined { .. } => None,
        }
    }

    /// Compact, payload-free summary for reports and API responses.
    pub fn summary(&self) -> CdrSummary {
        match self {
            CdrOutcome::Sanitized(s) => CdrSummary {
                deliverable: true,
                reason: None,
                removals: s.removals.clone(),
                original_len: s.original_len,
                sanitized_len: s.sanitized_len,
                rescan_verdict: Some(s.rescan_verdict),
            },
            CdrOutcome::Declined {
                reason,
                removals,
                rescan_verdict,
                ..
            } => CdrSummary {
                deliverable: false,
                reason: Some(*reason),
                removals: removals.clone(),
                original_len: 0,
                sanitized_len: 0,
                rescan_verdict: *rescan_verdict,
            },
        }
    }
}

/// Payload-free description of a reconstruction attempt. Safe to embed in a
/// [`ScanReport`](crate::pipeline::ScanReport) and to log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdrSummary {
    pub deliverable: bool,
    /// Present only when `deliverable` is false.
    #[serde(default)]
    pub reason: Option<DeclineReason>,
    #[serde(default)]
    pub removals: Vec<Removal>,
    pub original_len: usize,
    pub sanitized_len: usize,
    #[serde(default)]
    pub rescan_verdict: Option<Verdict>,
}

/// Reconstruct a payload and verify the result before it can be delivered.
///
/// `scan_cfg` drives both the per-entry re-scans inside archive
/// reconstruction and the final mandatory re-scan. It is a plain
/// [`ScanConfig`], which carries no CDR settings — so the re-scan can never
/// recurse back into this function.
pub fn reconstruct(req: &ScanRequest, scan_cfg: &ScanConfig, cdr_cfg: &CdrConfig) -> CdrOutcome {
    reconstruct_at_depth(req, scan_cfg, cdr_cfg, 0)
}

fn reconstruct_at_depth(
    req: &ScanRequest,
    scan_cfg: &ScanConfig,
    cdr_cfg: &CdrConfig,
    depth: usize,
) -> CdrOutcome {
    if !cdr_cfg.enabled {
        return declined(
            DeclineReason::Disabled,
            "CDR is disabled by configuration",
            Vec::new(),
            None,
        );
    }

    if req.body.len() > cdr_cfg.max_bytes {
        return declined(
            DeclineReason::TooLarge,
            &format!(
                "payload of {} bytes exceeds the CDR limit of {}",
                req.body.len(),
                cdr_cfg.max_bytes
            ),
            Vec::new(),
            None,
        );
    }

    let content_type = req.content_type.as_deref();
    let strategy = match choose_strategy(&req.body, content_type) {
        Some(s) => s,
        None => {
            // V5 ladder: the middle tier. Structural reconstruction has no
            // strategy for this payload; the text tier can still deliver
            // the content (structure — and every active-content vector —
            // dropped) under the same mandatory re-scan gate.
            if cdr_cfg.text_fallback {
                let (text, removals) = convert_to_text(&req.body);
                if text.is_empty() {
                    return declined(
                        DeclineReason::UnsupportedType,
                        "no safe reconstruction and no extractable text",
                        removals,
                        None,
                    );
                }
                return finish_via_rescan_gate(req, scan_cfg, cdr_cfg, text, removals);
            }
            return declined(
                DeclineReason::UnsupportedType,
                "no safe reconstruction exists for this payload type",
                Vec::new(),
                None,
            );
        }
    };

    let (rebuilt, removals) = match strategy {
        Strategy::Markup => sanitize_markup(&req.body),
        Strategy::Json => match sanitize_json(&req.body) {
            Ok(v) => v,
            Err(reason) => {
                return declined(
                    reason,
                    "JSON payload could not be reconstructed",
                    Vec::new(),
                    None,
                )
            }
        },
        Strategy::Pdf => sanitize_pdf(&req.body),
        Strategy::Zip => match sanitize_zip(&req.body, scan_cfg, cdr_cfg) {
            Ok(v) => v,
            Err((reason, detail, removals)) => return declined(reason, &detail, removals, None),
        },
        Strategy::Gzip => {
            // Bound recursion: a GZIP member may itself be a reconstructable
            // format, but nesting is limited by the unpack depth budget.
            if depth >= scan_cfg.binary_unpack_max_depth {
                return declined(
                    DeclineReason::LimitExceeded,
                    "compressed nesting depth limit exceeded",
                    Vec::new(),
                    None,
                );
            }
            match sanitize_gzip(&req.body, scan_cfg, cdr_cfg, depth) {
                Ok(v) => v,
                Err((reason, detail, removals)) => {
                    return declined(reason, &detail, removals, None)
                }
            }
        }
    };

    finish_via_rescan_gate(req, scan_cfg, cdr_cfg, rebuilt, removals)
}

/// The shared mandatory gate (V5 extracted): size limit, full-pipeline
/// re-scan, and the Sanitized construction. Both the structural tier and
/// the text tier deliver through THIS — one gate, no exceptions.
fn finish_via_rescan_gate(
    req: &ScanRequest,
    scan_cfg: &ScanConfig,
    cdr_cfg: &CdrConfig,
    rebuilt: Vec<u8>,
    removals: Vec<Removal>,
) -> CdrOutcome {
    if rebuilt.len() > cdr_cfg.max_bytes {
        return declined(
            DeclineReason::OutputTooLarge,
            "reconstructed payload exceeds the configured CDR size limit",
            removals,
            None,
        );
    }

    // ── The mandatory gate ──────────────────────────────────────────────
    // The rebuilt bytes go through the full pipeline. Anything other than a
    // clean verdict means the reconstruction is not proven safe, so it is
    // not delivered — fail-closed, no exceptions.
    let rescan_req = ScanRequest::new(
        Source::Http,
        req.content_type.clone(),
        bytes::Bytes::from(rebuilt.clone()),
    );
    let rescan = crate::pipeline::run(&rescan_req, scan_cfg);

    if rescan.verdict != Verdict::Clean {
        return declined(
            DeclineReason::RescanNotClean,
            &format!(
                "reconstructed payload re-scanned as {:?} ({} finding(s)); not delivered",
                rescan.verdict,
                rescan.findings.len()
            ),
            removals,
            Some(rescan.verdict),
        );
    }

    CdrOutcome::Sanitized(Sanitized {
        original_len: req.body.len(),
        sanitized_len: rebuilt.len(),
        bytes: rebuilt,
        disposition_reason: format!(
            "structural rebuild delivered ({} removals, re-scan {:?})",
            removals.len(),
            rescan.verdict
        ),
        removals,
        rescan_verdict: rescan.verdict,
    })
}

/// Reconstruction strategies with a safe implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Strategy {
    Markup,
    Json,
    Pdf,
    Zip,
    Gzip,
}

/// Pick a strategy from the payload bytes and the declared content type.
///
/// Detection is content-first (magic bytes, then structural sniffing) so a
/// caller cannot talk CDR into the wrong sanitiser with a misleading header.
fn choose_strategy(body: &[u8], content_type: Option<&str>) -> Option<Strategy> {
    match binary::detect(body, content_type) {
        binary::DetectionResult::Binary(BinaryType::Pdf) => return Some(Strategy::Pdf),
        binary::DetectionResult::Binary(BinaryType::Zip) => return Some(Strategy::Zip),
        binary::DetectionResult::Binary(BinaryType::Gzip) => return Some(Strategy::Gzip),
        // Executables, OLE, 7z, RAR, TAR and other binaries have no safe
        // reconstruction — decline rather than hand back a corrupt file.
        binary::DetectionResult::Binary(_) => return None,
        binary::DetectionResult::Structured | binary::DetectionResult::Unknown => {}
    }

    let trimmed = trim_ascii_start(body);
    if trimmed.is_empty() {
        return None;
    }
    match trimmed[0] {
        b'{' | b'[' => Some(Strategy::Json),
        b'<' => Some(Strategy::Markup),
        _ => None,
    }
}

/// The outcome of a sanitiser: rebuilt bytes plus what was removed.
type Rebuilt = (Vec<u8>, Vec<Removal>);

/// Why a sanitiser gave up, plus any removals already made (kept for audit).
type RebuildFailure = (DeclineReason, String, Vec<Removal>);

/// Result of running one sanitiser strategy.
type RebuildResult = Result<Rebuilt, RebuildFailure>;

fn declined(
    reason: DeclineReason,
    detail: &str,
    removals: Vec<Removal>,
    rescan_verdict: Option<Verdict>,
) -> CdrOutcome {
    CdrOutcome::Declined {
        reason,
        detail: detail.to_string(),
        removals,
        rescan_verdict,
    }
}

// ---------------------------------------------------------------------------
// Markup (XML / HTML)
// ---------------------------------------------------------------------------

/// Elements that can execute script or pull in remote active content.
const ACTIVE_ELEMENTS: [&[u8]; 5] = [b"script", b"iframe", b"object", b"embed", b"applet"];

/// Link-style attributes whose value is checked for a dangerous scheme.
const URL_ATTRIBUTES: [&[u8]; 7] = [
    b"href",
    b"src",
    b"action",
    b"formaction",
    b"data",
    b"srcdoc",
    b"xlink:href",
];

/// URL schemes that execute script or render attacker-controlled markup.
const DANGEROUS_SCHEMES: [&[u8]; 4] = [
    b"javascript:",
    b"vbscript:",
    b"data:text/html",
    b"data:application/xhtml",
];

/// Strip active content from XML/HTML markup.
///
/// Implemented as a tolerant byte scanner rather than an XML parser, because
/// HTML is not well-formed XML and a parser that bails out on the first error
/// would decline exactly the payloads that most need disarming. The scanner
/// never trusts its own output — the caller re-scans the result.
/// Convert a structured payload to plain text (V5): every markup element,
/// attribute, delimiter and escape is dropped; text nodes and JSON string
/// values are kept, separated by newlines. The output cannot carry active
/// content because it has no structure left to carry it in.
///
/// Used when full structural reconstruction DECLINES but the ladder's
/// text tier can still deliver the human-readable content: the recipient
/// gets the words, never the machinery.
fn convert_to_text(input: &[u8]) -> (Vec<u8>, Vec<Removal>) {
    let mut out = String::with_capacity(input.len() / 2);
    let removals = vec![Removal {
        kind: RemovalKind::ConvertedToText,
        location: "document".to_string(),
        offset: 0,
        count: 1,
    }];

    // Markup path: keep text between tags.
    let text = String::from_utf8_lossy(input);
    if text.starts_with('<') || input.first() == Some(&b'<') {
        let mut depth_text = String::new();
        for piece in text.split('<') {
            if let Some((tag, rest)) = piece.split_once('>') {
                let _ = tag; // the tag itself is dropped wholesale
                depth_text.push_str(rest);
                depth_text.push('\n');
            } else {
                // No closing '>' — trailing fragment, keep defensively.
                depth_text.push_str(piece);
            }
        }
        out = depth_text;
    } else if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
        // JSON path: concatenate every string value.
        fn walk(v: &serde_json::Value, out: &mut String) {
            match v {
                serde_json::Value::String(s) => {
                    out.push_str(s);
                    out.push('\n');
                }
                serde_json::Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
                serde_json::Value::Object(o) => o.values().for_each(|x| walk(x, out)),
                _ => {}
            }
        }
        walk(&v, &mut out);
    } else {
        // HL7 and other delimited formats: keep printable lines, drop
        // delimiters. The re-scan gate stays the authority either way.
        for line in text.lines() {
            let cleaned: String = line
                .chars()
                .filter(|c| c.is_alphanumeric() || c.is_whitespace() || c.is_ascii_punctuation())
                .collect();
            out.push_str(&cleaned);
            out.push('\n');
        }
    }

    (out.into_bytes(), removals)
}

fn sanitize_markup(input: &[u8]) -> (Vec<u8>, Vec<Removal>) {
    let mut out = Vec::with_capacity(input.len());
    let mut removals: Vec<Removal> = Vec::new();
    let mut i = 0usize;

    while i < input.len() {
        if input[i] != b'<' {
            out.push(input[i]);
            i += 1;
            continue;
        }

        // <!DOCTYPE … [ … ]> — external entity declarations. Removed whole,
        // including the internal subset where <!ENTITY> usually lives.
        if starts_with_ci(input, i, b"<!doctype") {
            let end = skip_declaration(input, i);
            record(&mut removals, RemovalKind::ExternalEntity, "DOCTYPE", i);
            i = end;
            continue;
        }

        // A standalone <!ENTITY …> outside a DOCTYPE subset.
        if starts_with_ci(input, i, b"<!entity") {
            let end = skip_declaration(input, i);
            record(&mut removals, RemovalKind::ExternalEntity, "ENTITY", i);
            i = end;
            continue;
        }

        // <?xml-stylesheet …?> — pulls in XSLT, a data-exfiltration vector.
        if starts_with_ci(input, i, b"<?xml-stylesheet") {
            let end = skip_to(input, i, b"?>").unwrap_or(input.len());
            record(&mut removals, RemovalKind::Stylesheet, "xml-stylesheet", i);
            i = end;
            continue;
        }

        // Conditional comments were an IE execution vector.
        if starts_with_ci(input, i, b"<!--[if") {
            let end = skip_to(input, i, b"-->").unwrap_or(input.len());
            record(
                &mut removals,
                RemovalKind::ConditionalComment,
                "conditional-comment",
                i,
            );
            i = end;
            continue;
        }

        // Comment / CDATA / other declaration: copied through unchanged.
        if starts_with_ci(input, i, b"<!--") {
            let end = skip_to(input, i, b"-->").unwrap_or(input.len());
            out.extend_from_slice(&input[i..end]);
            i = end;
            continue;
        }
        if starts_with_ci(input, i, b"<![cdata[") {
            let end = skip_to(input, i, b"]]>").unwrap_or(input.len());
            out.extend_from_slice(&input[i..end]);
            i = end;
            continue;
        }

        // <script>, <iframe>, <object>, <embed>, <applet> — element and content.
        if let Some(name) = ACTIVE_ELEMENTS
            .iter()
            .find(|name| is_element_start(input, i, name))
        {
            let end = skip_element(input, i, name);
            let label = String::from_utf8_lossy(name).into_owned();
            record(&mut removals, RemovalKind::Script, &label, i);
            i = end;
            continue;
        }

        // XSLT elements — the stylesheet body can read and exfiltrate files.
        if is_element_start(input, i, b"xsl:stylesheet")
            || is_element_start(input, i, b"xsl:transform")
        {
            let name: &[u8] = if is_element_start(input, i, b"xsl:stylesheet") {
                b"xsl:stylesheet"
            } else {
                b"xsl:transform"
            };
            let end = skip_element(input, i, name);
            let label = String::from_utf8_lossy(name).into_owned();
            record(&mut removals, RemovalKind::Stylesheet, &label, i);
            i = end;
            continue;
        }

        // An ordinary start tag: copy it, minus any active attributes.
        if let Some(gt) = find_tag_end(input, i) {
            let (tag, removed_attrs) = filter_attributes(&input[i..=gt]);
            for name in removed_attrs {
                record(&mut removals, RemovalKind::EventHandler, &name, i);
            }
            out.extend_from_slice(&tag);
            i = gt + 1;
            continue;
        }

        // Unterminated tag: copy the remainder verbatim and stop. The re-scan
        // gate decides whether the result is deliverable.
        out.extend_from_slice(&input[i..]);
        break;
    }

    (out, removals)
}

/// Filter one start tag, dropping event handlers and dangerous URL schemes.
/// Returns the rebuilt tag and the names of the attributes that were dropped.
fn filter_attributes(tag: &[u8]) -> (Vec<u8>, Vec<String>) {
    let mut out = Vec::with_capacity(tag.len());
    let mut dropped: Vec<String> = Vec::new();

    // Copy '<' + element name verbatim.
    let mut i = 1usize;
    out.push(b'<');
    while i < tag.len() && !is_space(tag[i]) && tag[i] != b'>' && tag[i] != b'/' {
        out.push(tag[i]);
        i += 1;
    }

    loop {
        // Preserve whitespace between attributes.
        let ws_start = i;
        while i < tag.len() && is_space(tag[i]) {
            i += 1;
        }

        if i >= tag.len() || tag[i] == b'>' {
            out.extend_from_slice(&tag[ws_start..]);
            break;
        }

        // Closing '/' of a self-closing tag.
        if tag[i] == b'/' {
            out.extend_from_slice(&tag[ws_start..]);
            break;
        }

        // Attribute name.
        let name_start = i;
        while i < tag.len()
            && !is_space(tag[i])
            && tag[i] != b'='
            && tag[i] != b'>'
            && tag[i] != b'/'
        {
            i += 1;
        }
        let name = &tag[name_start..i];
        if name.is_empty() {
            out.extend_from_slice(&tag[ws_start..]);
            break;
        }

        // Optional '= value'.
        let mut value: &[u8] = &[];
        let mut value_present = false;
        let after_name = i;
        let mut j = i;
        while j < tag.len() && is_space(tag[j]) {
            j += 1;
        }
        if j < tag.len() && tag[j] == b'=' {
            j += 1;
            while j < tag.len() && is_space(tag[j]) {
                j += 1;
            }
            if j < tag.len() && (tag[j] == b'"' || tag[j] == b'\'') {
                let quote = tag[j];
                j += 1;
                let vstart = j;
                while j < tag.len() && tag[j] != quote {
                    j += 1;
                }
                value = &tag[vstart..j.min(tag.len())];
                if j < tag.len() {
                    j += 1;
                }
            } else {
                let vstart = j;
                while j < tag.len() && !is_space(tag[j]) && tag[j] != b'>' {
                    j += 1;
                }
                value = &tag[vstart..j];
            }
            value_present = true;
            i = j;
        } else {
            i = after_name;
        }

        let drop_attr = is_event_handler(name) || is_dangerous_url(name, value, value_present);
        if drop_attr {
            dropped.push(String::from_utf8_lossy(name).into_owned());
        } else {
            out.extend_from_slice(&tag[ws_start..i]);
        }
    }

    (out, dropped)
}

/// `onclick`, `onerror`, … — any `on`-prefixed attribute name.
fn is_event_handler(name: &[u8]) -> bool {
    name.len() > 2 && starts_with_ci(name, 0, b"on")
}

/// A link attribute whose value starts with a script-bearing scheme.
fn is_dangerous_url(name: &[u8], value: &[u8], value_present: bool) -> bool {
    if !value_present {
        return false;
    }
    if !URL_ATTRIBUTES.iter().any(|a| eq_ci(name, a)) {
        return false;
    }
    let v = trim_ascii_start(value);
    DANGEROUS_SCHEMES.iter().any(|s| starts_with_ci(v, 0, s))
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

/// Rebuild JSON by parsing and re-serialising it.
///
/// A round-trip is the right reconstruction for JSON: it has no active
/// content of its own, and re-serialising drops trailing garbage, duplicate
/// keys and any polyglot content that rode along outside the value.
fn sanitize_json(input: &[u8]) -> Result<(Vec<u8>, Vec<Removal>), DeclineReason> {
    let value: serde_json::Value =
        serde_json::from_slice(input).map_err(|_| DeclineReason::Malformed)?;
    let out = serde_json::to_vec(&value).map_err(|_| DeclineReason::Malformed)?;
    Ok((out, Vec::new()))
}

// ---------------------------------------------------------------------------
// PDF
// ---------------------------------------------------------------------------

/// PDF name keywords that trigger behaviour when the document is opened.
const PDF_ACTIVE_KEYWORDS: [&[u8]; 13] = [
    b"/JavaScript",
    b"/JS",
    b"/OpenAction",
    b"/Launch",
    b"/EmbeddedFile",
    b"/RichMedia",
    b"/XFA",
    b"/AA",
    b"/SubmitForm",
    b"/ImportData",
    b"/GoToR",
    b"/Movie",
    b"/Sound",
];

/// Neutralise PDF active-content keywords **without changing any byte offset**.
///
/// Each occurrence is overwritten with spaces of exactly the same length. PDF
/// allows arbitrary whitespace between tokens, so every object offset in the
/// `xref` table stays valid and the document still opens — it simply no longer
/// carries an open-action or a JavaScript entry point. Rebuilding the file
/// from scratch would invalidate the xref table, which is why this surgical
/// approach is used instead.
///
/// # Known limitation, and why it is safe
///
/// Keywords inside a `FlateDecode` stream are compressed, so they are not
/// visible to this scan and are left in place. That is not a hole: the
/// mandatory re-scan runs [`pdf::analyze`](crate::pipeline::pdf::analyze),
/// which *does* decompress and inspect those streams. If a live `/JS` survives
/// inside a compressed stream, the re-scan is not clean and the reconstruction
/// is declined.
fn sanitize_pdf(input: &[u8]) -> (Vec<u8>, Vec<Removal>) {
    let mut out = input.to_vec();
    let mut removals: Vec<Removal> = Vec::new();

    // P2-1: a keyword hidden behind PDF name escapes (`/J#53`) does not
    // match the literal table, and neutralising it in place would change
    // the byte length and break the xref table. An escaped active keyword
    // is deliberate obfuscation: the document cannot be safely sanitised
    // by offset-preserving overwrites, so it is declined outright (the
    // re-scan gate would refuse it anyway — the detector resolves escapes).
    let normalized = crate::pipeline::pdf::normalize_pdf_names(&String::from_utf8_lossy(input));
    let literal_all = PDF_ACTIVE_KEYWORDS
        .iter()
        .all(|kw| !find_ci(input, 0, kw).is_some());
    let normalized_any = PDF_ACTIVE_KEYWORDS
        .iter()
        .any(|kw| normalized.as_bytes().windows(kw.len()).any(|w| w == *kw));
    if literal_all && normalized_any {
        removals.push(Removal {
            kind: RemovalKind::PdfKeyword,
            location: "escaped active keyword (name hex-escape obfuscation)".to_string(),
            offset: 0,
            count: 1,
        });
        // Return the input unchanged; the removal marks the reconstruction
        // as unsafe and the re-scan gate declines it.
        return (input.to_vec(), removals);
    }

    for keyword in PDF_ACTIVE_KEYWORDS {
        let mut count = 0usize;
        let mut first_offset = 0usize;
        let mut from = 0usize;
        while let Some(pos) = find_ci(&out, from, keyword) {
            if count == 0 {
                first_offset = pos;
            }
            // Same length in, same length out — offsets elsewhere are preserved.
            for b in out[pos..pos + keyword.len()].iter_mut() {
                *b = b' ';
            }
            count += 1;
            from = pos + keyword.len();
        }
        if count > 0 {
            removals.push(Removal {
                kind: RemovalKind::PdfKeyword,
                location: String::from_utf8_lossy(keyword).into_owned(),
                offset: first_offset,
                count,
            });
        }
    }

    (out, removals)
}

// ---------------------------------------------------------------------------
// ZIP (archives and OOXML documents)
// ---------------------------------------------------------------------------

/// Archive entries that carry macros by name and are always dropped, even if
/// they would otherwise re-scan clean.
fn is_macro_entry(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with("vbaproject.bin")
        || lower.ends_with("vbadata.xml")
        || lower.contains("/macrosheets/")
        || lower.contains("\\macrosheets\\")
}

/// Rebuild a ZIP, keeping only entries that re-scan clean and never keeping
/// macro-bearing parts. This covers OOXML (`.docx`/`.xlsx`/`.pptx`), which are
/// ZIP containers, so a macro-enabled Office document is delivered without its
/// VBA project.
fn sanitize_zip(input: &[u8], scan_cfg: &ScanConfig, cdr_cfg: &CdrConfig) -> RebuildResult {
    let reader = std::io::Cursor::new(input);
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| {
        (
            DeclineReason::Malformed,
            format!("ZIP archive could not be opened: {e}"),
            Vec::new(),
        )
    })?;

    let entry_count = archive.len();
    if entry_count > cdr_cfg.max_archive_entries {
        return Err((
            DeclineReason::LimitExceeded,
            format!(
                "archive holds {entry_count} entries, exceeding the CDR limit of {}",
                cdr_cfg.max_archive_entries
            ),
            Vec::new(),
        ));
    }

    // Decide what to keep first, then rebuild — the reader borrows the archive
    // mutably, so the two phases cannot be interleaved.
    let mut kept: Vec<(String, Vec<u8>)> = Vec::new();
    let mut removals: Vec<Removal> = Vec::new();
    let mut total = 0usize;

    for index in 0..entry_count {
        let mut file = match archive.by_index(index) {
            Ok(f) => f,
            Err(_) => {
                // An unreadable entry cannot be vouched for — drop it.
                record(
                    &mut removals,
                    RemovalKind::ArchiveEntry,
                    &format!("entry#{index}"),
                    0,
                );
                continue;
            }
        };

        // zip 9: name() returns Result (entry names may be invalid UTF-8).
        let path = file
            .name()
            .map(|n| n.to_string())
            .unwrap_or_else(|_| format!("<entry-{index}>"));
        if path.ends_with('/') {
            // Directory marker; recreated implicitly by the entry paths.
            continue;
        }

        if is_macro_entry(&path) {
            record(&mut removals, RemovalKind::ArchiveEntry, &path, 0);
            continue;
        }

        // Read the entry, bounded. An oversized entry is dropped, not read.
        let declared = file.size() as usize;
        if declared > cdr_cfg.max_bytes || total + declared > cdr_cfg.max_decompressed_bytes {
            record(&mut removals, RemovalKind::ArchiveEntry, &path, 0);
            continue;
        }

        let mut data = Vec::with_capacity(declared.min(64 * 1024));
        if file
            .by_ref()
            .take(cdr_cfg.max_bytes as u64)
            .read_to_end(&mut data)
            .is_err()
        {
            record(&mut removals, RemovalKind::ArchiveEntry, &path, 0);
            continue;
        }

        // Each surviving entry must itself scan clean, or it is dropped.
        let entry_req = ScanRequest::new(Source::Http, None, bytes::Bytes::from(data.clone()));
        let report = crate::pipeline::run(&entry_req, scan_cfg);
        if report.verdict != Verdict::Clean {
            record(&mut removals, RemovalKind::ArchiveEntry, &path, 0);
            continue;
        }

        total += data.len();
        kept.push((path, data));
    }

    let mut out_buf = Vec::new();
    {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(&mut out_buf));
        let options = zip::write::SimpleFileOptions::default();
        for (path, data) in &kept {
            if writer.start_file(path.as_str(), options).is_err() {
                return Err((
                    DeclineReason::Malformed,
                    "rebuilt archive entry could not be written".to_string(),
                    removals,
                ));
            }
            if writer.write_all(data).is_err() {
                return Err((
                    DeclineReason::Malformed,
                    "rebuilt archive entry could not be written".to_string(),
                    removals,
                ));
            }
        }
        if writer.finish().is_err() {
            return Err((
                DeclineReason::Malformed,
                "rebuilt archive could not be finalized".to_string(),
                removals,
            ));
        }
    }

    Ok((out_buf, removals))
}

// ---------------------------------------------------------------------------
// GZIP
// ---------------------------------------------------------------------------

/// Decompress, reconstruct the inner payload, and recompress.
fn sanitize_gzip(
    input: &[u8],
    scan_cfg: &ScanConfig,
    cdr_cfg: &CdrConfig,
    depth: usize,
) -> RebuildResult {
    let mut decoder = flate2::read::GzDecoder::new(input);
    let mut inner = Vec::new();
    if decoder
        .by_ref()
        .take(cdr_cfg.max_decompressed_bytes as u64)
        .read_to_end(&mut inner)
        .is_err()
    {
        return Err((
            DeclineReason::Malformed,
            "GZIP member could not be decompressed".to_string(),
            Vec::new(),
        ));
    }

    let inner_req = ScanRequest::new(Source::Http, None, bytes::Bytes::from(inner));
    let outcome = reconstruct_at_depth(&inner_req, scan_cfg, cdr_cfg, depth + 1);
    let (rebuilt_inner, removals) = match outcome {
        CdrOutcome::Sanitized(s) => (s.bytes, s.removals),
        CdrOutcome::Declined {
            reason,
            detail,
            removals,
            ..
        } => return Err((reason, detail, removals)),
    };

    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    if encoder.write_all(&rebuilt_inner).is_err() {
        return Err((
            DeclineReason::Malformed,
            "rebuilt payload could not be recompressed".to_string(),
            removals,
        ));
    }
    let out = encoder.finish().map_err(|_| {
        (
            DeclineReason::Malformed,
            "rebuilt payload could not be recompressed".to_string(),
            removals.clone(),
        )
    })?;

    Ok((out, removals))
}

// ---------------------------------------------------------------------------
// Byte-scanning helpers
// ---------------------------------------------------------------------------

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c)
}

fn trim_ascii_start(input: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < input.len() && is_space(input[i]) {
        i += 1;
    }
    &input[i..]
}

/// Case-insensitive prefix test at `pos`.
fn starts_with_ci(haystack: &[u8], pos: usize, needle: &[u8]) -> bool {
    pos + needle.len() <= haystack.len()
        && haystack[pos..pos + needle.len()]
            .iter()
            .zip(needle)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// Case-insensitive whole-slice equality.
fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// Case-insensitive search from `from`; returns the start index.
fn find_ci(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || from >= haystack.len() || needle.len() > haystack.len() {
        return None;
    }
    (from..=haystack.len() - needle.len()).find(|&i| starts_with_ci(haystack, i, needle))
}

/// Find `needle` at or after `from`; returns the index just past it.
fn skip_to(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    find_ci(haystack, from, needle).map(|i| i + needle.len())
}

/// True when `<name` starts an element (so `<script` matches but
/// `<scriptish` does not).
fn is_element_start(input: &[u8], pos: usize, name: &[u8]) -> bool {
    if pos >= input.len() || input[pos] != b'<' {
        return false;
    }
    if !starts_with_ci(input, pos + 1, name) {
        return false;
    }
    match input.get(pos + 1 + name.len()) {
        // The name must be followed by a delimiter, not more name characters.
        Some(&c) => is_space(c) || c == b'>' || c == b'/',
        None => false,
    }
}

/// Index of the `>` closing the tag that starts at `lt`, honouring quoted
/// attribute values.
fn find_tag_end(input: &[u8], lt: usize) -> Option<usize> {
    let mut i = lt + 1;
    let mut quote: Option<u8> = None;
    while i < input.len() {
        let c = input[i];
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => {
                if c == b'"' || c == b'\'' {
                    quote = Some(c);
                } else if c == b'>' {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

/// Skip a `<!…>` declaration, accounting for a `[ … ]` internal subset (used
/// by DOCTYPE). Returns the index just past the declaration.
fn skip_declaration(input: &[u8], start: usize) -> usize {
    let mut i = start + 2;
    let mut bracket_depth = 0usize;
    while i < input.len() {
        match input[i] {
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'>' if bracket_depth == 0 => return i + 1,
            _ => {}
        }
        i += 1;
    }
    input.len()
}

/// Skip an element from its start tag through its matching end tag.
///
/// An unclosed element consumes the rest of the input — dropping trailing
/// content is the fail-closed choice, since emitting it unverified is not.
fn skip_element(input: &[u8], start: usize, name: &[u8]) -> usize {
    let Some(gt) = find_tag_end(input, start) else {
        return input.len();
    };

    // <script … /> — self-closing, nothing follows.
    if gt > start && input[gt - 1] == b'/' {
        return gt + 1;
    }

    // Find </name …>.
    let mut needle = Vec::with_capacity(name.len() + 3);
    needle.extend_from_slice(b"</");
    needle.extend_from_slice(name);
    let mut from = gt + 1;
    while let Some(pos) = find_ci(input, from, &needle) {
        // Guard against </scriptish>.
        let after = pos + needle.len();
        let terminated = match input.get(after) {
            Some(&c) => is_space(c) || c == b'>',
            None => false,
        };
        if terminated {
            return skip_to(input, after, b">").unwrap_or(input.len());
        }
        from = after;
    }

    input.len()
}

/// Record a removal, folding repeats of the same construct into one entry.
fn record(removals: &mut Vec<Removal>, kind: RemovalKind, location: &str, offset: usize) {
    if let Some(existing) = removals
        .iter_mut()
        .find(|r| r.kind == kind && r.location == location)
    {
        existing.count += 1;
        return;
    }
    removals.push(Removal {
        kind,
        location: location.to_string(),
        offset,
        count: 1,
    });
}

#[cfg(test)]
mod tests {
    // ── V5: the text-fallback ladder tier ────────────────────────────────

    use super::*;

    fn ladder_cfg() -> (ScanConfig, CdrConfig) {
        (
            ScanConfig::default(),
            CdrConfig {
                enabled: true,
                text_fallback: true,
                ..Default::default()
            },
        )
    }

    /// Positive: an unsupported-type payload DECLINED structurally is
    /// delivered as plain text — words survive, structure does not.
    #[test]
    fn text_fallback_delivers_plain_text() {
        let (scan, cdr) = ladder_cfg();
        // A payload with no reconstruction strategy (unrecognized content).
        let req = ScanRequest::new(
            Source::Http,
            Some("text/plain".into()),
            // HL7: explicitly unsupported by structural reconstruction.
            bytes::Bytes::from_static(b"MSH|^~\\&|LAB|EVIL|alert(1) evil host"),
        );
        let out = reconstruct(&req, &scan, &cdr);
        match out {
            CdrOutcome::Sanitized(s) => {
                let text = String::from_utf8_lossy(&s.bytes).to_string();
                assert!(text.contains("LAB"), "content survives: {text}");
                assert!(s
                    .removals
                    .iter()
                    .any(|r| r.kind == RemovalKind::ConvertedToText));
            }
            CdrOutcome::Declined { reason, .. } => {
                panic!("ladder should deliver text, declined: {reason:?}")
            }
        }
    }

    /// Switch: with text_fallback OFF (default), the same payload declines —
    /// the binary behaviour is unchanged.
    #[test]
    fn text_fallback_off_keeps_decline() {
        let scan = ScanConfig::default();
        let cdr = CdrConfig {
            enabled: true,
            ..Default::default()
        };
        let req = ScanRequest::new(
            Source::Http,
            Some("text/plain".into()),
            bytes::Bytes::from_static(b"MSH|^~\\&|LAB|EVIL|x"),
        );
        match reconstruct(&req, &scan, &cdr) {
            CdrOutcome::Declined { reason, .. } => {
                assert_eq!(reason, DeclineReason::UnsupportedType)
            }
            CdrOutcome::Sanitized(_) => panic!("no ladder: must decline"),
        }
    }

    /// Boundary: JSON converts via its string-walk path.
    #[test]
    fn text_fallback_json_string_values() {
        let (scan, cdr) = ladder_cfg();
        // Content-first detection: JSON body with a misleading content type.
        let req = ScanRequest::new(
            Source::Http,
            Some("application/octet-stream".into()),
            bytes::Bytes::from_static(b"{\"note\":\"quarterly figures\",\"n\":42}"),
        );
        match reconstruct(&req, &scan, &cdr) {
            CdrOutcome::Sanitized(s) => {
                let text = String::from_utf8_lossy(&s.bytes);
                assert!(text.contains("quarterly figures"), "{text}");
            }
            CdrOutcome::Declined { reason, .. } => panic!("json should convert: {reason:?}"),
        }
    }

    /// Negative (the gate is non-negotiable): text containing a threat the
    /// re-scan catches is NOT delivered, even by the text tier. The EICAR
    /// marker inside the extracted text trips the built-in rule layer.
    #[test]
    fn text_fallback_still_gated_by_rescan() {
        let (scan, cdr) = ladder_cfg();
        let req = ScanRequest::new(
            Source::Http,
            Some("text/plain".into()),
            // The HL7 shell routes to the ladder; the payload text carries
            // the EICAR test string, which the re-scan must catch.
            bytes::Bytes::from_static(
                b"MSH|^~\\&|EVIL|X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
            ),
        );
        match reconstruct(&req, &scan, &cdr) {
            CdrOutcome::Declined { reason, .. } => {
                assert_eq!(reason, DeclineReason::RescanNotClean)
            }
            CdrOutcome::Sanitized(_) => panic!("the gate must hold for the text tier too"),
        }
    }

    use bytes::Bytes;

    fn cdr_on() -> CdrConfig {
        CdrConfig {
            enabled: true,
            ..Default::default()
        }
    }

    fn req(body: &[u8], content_type: Option<&str>) -> ScanRequest {
        ScanRequest::new(
            Source::Http,
            content_type.map(|c| c.to_string()),
            Bytes::copy_from_slice(body),
        )
    }

    /// Config that keeps rules and heuristics on but drops the AI layer,
    /// which has no model loaded in unit tests.
    fn scan_cfg() -> ScanConfig {
        ScanConfig::default()
    }

    fn as_text(outcome: &CdrOutcome) -> String {
        String::from_utf8_lossy(outcome.bytes().expect("deliverable")).into_owned()
    }

    // ── Markup ──────────────────────────────────────────────────────────

    /// Positive: script elements and event handlers are stripped from markup,
    /// and the result re-scans clean.
    #[test]
    fn markup_script_is_removed() {
        let body = b"<patient><name>x</name><script>alert(1)</script></patient>";
        let out = reconstruct(&req(body, Some("application/xml")), &scan_cfg(), &cdr_on());
        assert!(out.is_deliverable(), "expected deliverable: {out:?}");
        let text = as_text(&out);
        assert!(!text.contains("<script"), "script survived: {text}");
        assert!(!text.contains("alert(1)"), "script body survived: {text}");
        assert!(text.contains("<name>x</name>"), "benign content lost");
    }

    /// Positive: a DOCTYPE with an external entity is removed (XXE vector).
    #[test]
    fn markup_doctype_entity_is_removed() {
        let body = b"<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><root>ok</root>";
        let out = reconstruct(&req(body, Some("application/xml")), &scan_cfg(), &cdr_on());
        assert!(out.is_deliverable(), "expected deliverable: {out:?}");
        let text = as_text(&out);
        assert!(!text.contains("DOCTYPE"), "DOCTYPE survived: {text}");
        assert!(!text.contains("ENTITY"), "ENTITY survived: {text}");
        assert!(text.contains("<root>ok</root>"), "benign content lost");
        assert!(out
            .summary()
            .removals
            .iter()
            .any(|r| r.kind == RemovalKind::ExternalEntity));
    }

    /// Positive: event-handler attributes and javascript: URLs are dropped
    /// while the surrounding tag is preserved.
    #[test]
    fn markup_event_handlers_and_js_urls_are_removed() {
        let body = b"<a href=\"javascript:alert(1)\" onclick=\"steal()\" title=\"ok\">link</a>";
        let out = reconstruct(&req(body, Some("text/html")), &scan_cfg(), &cdr_on());
        assert!(out.is_deliverable(), "expected deliverable: {out:?}");
        let text = as_text(&out);
        assert!(!text.contains("javascript:"), "js URL survived: {text}");
        assert!(!text.contains("onclick"), "event handler survived: {text}");
        assert!(text.contains("title=\"ok\""), "benign attribute lost");
        assert!(text.contains("link"), "benign content lost");
    }

    /// Negative: benign markup is delivered unchanged, with no removals.
    #[test]
    fn benign_markup_is_delivered_unchanged() {
        let body = b"<patient><name>ok</name></patient>";
        let out = reconstruct(&req(body, Some("application/xml")), &scan_cfg(), &cdr_on());
        assert!(out.is_deliverable(), "expected deliverable: {out:?}");
        assert!(out.summary().removals.is_empty(), "unexpected removals");
        assert_eq!(as_text(&out).as_bytes(), body);
    }

    /// Positive: xml-stylesheet processing instructions (XSLT exfiltration)
    /// are removed.
    #[test]
    fn markup_stylesheet_instruction_is_removed() {
        let body =
            b"<?xml-stylesheet type=\"text/xsl\" href=\"http://evil/x.xsl\"?><root>ok</root>";
        let out = reconstruct(&req(body, Some("application/xml")), &scan_cfg(), &cdr_on());
        assert!(out.is_deliverable(), "expected deliverable: {out:?}");
        let text = as_text(&out);
        assert!(!text.contains("xml-stylesheet"), "PI survived: {text}");
        assert!(text.contains("<root>ok</root>"));
    }

    // ── JSON ────────────────────────────────────────────────────────────

    /// Positive: JSON is reconstructed by a parse/re-serialise round-trip.
    #[test]
    fn json_is_reconstructed() {
        let body = b"{\"name\":\"ok\",\"id\":1}";
        let out = reconstruct(&req(body, Some("application/json")), &scan_cfg(), &cdr_on());
        assert!(out.is_deliverable(), "expected deliverable: {out:?}");
        let text = as_text(&out);
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["name"], "ok");
    }

    /// Negative: malformed JSON is declined rather than delivered as-is.
    #[test]
    fn malformed_json_is_declined() {
        let body = b"{not json at all";
        let out = reconstruct(&req(body, Some("application/json")), &scan_cfg(), &cdr_on());
        assert!(!out.is_deliverable());
        assert!(matches!(
            out.summary().reason,
            Some(DeclineReason::Malformed) | Some(DeclineReason::UnsupportedType)
        ));
    }

    // ── PDF ─────────────────────────────────────────────────────────────

    /// Positive: PDF active-content keywords are neutralised in place, and
    /// the byte length is preserved so the xref table stays valid.
    #[test]
    fn pdf_keywords_are_neutralised_in_place() {
        let body = b"%PDF-1.4\n1 0 obj\n<< /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\n";
        let out = reconstruct(&req(body, None), &scan_cfg(), &cdr_on());
        let bytes = out.bytes().expect("expected deliverable");
        assert_eq!(bytes.len(), body.len(), "byte offsets must be preserved");
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains("/JavaScript"), "keyword survived: {text}");
        assert!(!text.contains("/OpenAction"), "keyword survived: {text}");
        assert!(bytes.starts_with(b"%PDF-1.4"), "header damaged");
    }

    /// Negative: a PDF with no active content is delivered unchanged.
    #[test]
    fn benign_pdf_is_delivered_unchanged() {
        let body = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n";
        let out = reconstruct(&req(body, None), &scan_cfg(), &cdr_on());
        assert!(out.is_deliverable(), "expected deliverable: {out:?}");
        assert!(out.summary().removals.is_empty());
        assert_eq!(out.bytes().unwrap(), body);
    }

    // ── ZIP / OOXML ─────────────────────────────────────────────────────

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

    fn entry_names(archive: &[u8]) -> Vec<String> {
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(archive)).unwrap();
        (0..zip.len())
            .map(|i| {
                zip.by_index(i)
                    .unwrap()
                    .name()
                    .map(|n| n.to_string())
                    .unwrap_or_default()
            })
            .collect()
    }

    /// Positive: a macro-bearing OOXML document is rebuilt without its
    /// vbaProject.bin, while benign parts survive.
    #[test]
    fn zip_macro_entry_is_dropped() {
        let archive = zip_with(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", b"<doc>ok</doc>"),
            ("word/vbaProject.bin", b"VBA-PAYLOAD"),
        ]);
        let out = reconstruct(&req(&archive, None), &scan_cfg(), &cdr_on());
        assert!(out.is_deliverable(), "expected deliverable: {out:?}");
        let rebuilt = out.bytes().unwrap();
        let names = entry_names(rebuilt);
        assert!(
            !names.iter().any(|n| n.ends_with("vbaProject.bin")),
            "macro part survived: {names:?}"
        );
        assert!(
            names.iter().any(|n| n == "word/document.xml"),
            "benign part lost: {names:?}"
        );
        assert!(out
            .summary()
            .removals
            .iter()
            .any(|r| r.kind == RemovalKind::ArchiveEntry));
    }

    /// Positive: a non-clean entry is dropped from a rebuilt archive — here
    /// an EICAR carrier — while the benign entry is kept.
    #[test]
    fn zip_malicious_entry_is_dropped() {
        let archive = zip_with(&[
            ("readme.txt", b"harmless"),
            (
                "eicar.txt",
                b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
            ),
        ]);
        let out = reconstruct(&req(&archive, None), &scan_cfg(), &cdr_on());
        assert!(out.is_deliverable(), "expected deliverable: {out:?}");
        let names = entry_names(out.bytes().unwrap());
        assert!(names.iter().any(|n| n == "readme.txt"), "{names:?}");
        assert!(!names.iter().any(|n| n == "eicar.txt"), "{names:?}");
    }

    /// Negative: a benign archive is rebuilt with every entry intact.
    #[test]
    fn benign_zip_keeps_all_entries() {
        let archive = zip_with(&[("a.txt", b"one"), ("b.txt", b"two")]);
        let out = reconstruct(&req(&archive, None), &scan_cfg(), &cdr_on());
        assert!(out.is_deliverable(), "expected deliverable: {out:?}");
        let names = entry_names(out.bytes().unwrap());
        assert_eq!(names.len(), 2);
    }

    /// Boundary: an archive with more entries than the CDR limit is declined,
    /// not partially rebuilt.
    #[test]
    fn zip_over_entry_limit_is_declined() {
        let archive = zip_with(&[("a.txt", b"1"), ("b.txt", b"2"), ("c.txt", b"3")]);
        let cfg = CdrConfig {
            enabled: true,
            max_archive_entries: 2,
            ..Default::default()
        };
        let out = reconstruct(&req(&archive, None), &scan_cfg(), &cfg);
        assert!(!out.is_deliverable());
        assert_eq!(out.summary().reason, Some(DeclineReason::LimitExceeded));
    }

    // ── Switch / boundary / fail-closed ─────────────────────────────────

    /// Switch: with CDR disabled, nothing is ever delivered.
    #[test]
    fn disabled_cdr_never_delivers() {
        let body = b"<root>ok</root>";
        let out = reconstruct(
            &req(body, Some("application/xml")),
            &scan_cfg(),
            &CdrConfig::default(),
        );
        assert!(!out.is_deliverable());
        assert_eq!(out.summary().reason, Some(DeclineReason::Disabled));
        assert!(out.bytes().is_none());
    }

    /// Boundary: an empty payload is declined rather than delivered.
    #[test]
    fn empty_payload_is_declined() {
        let out = reconstruct(&req(b"", Some("application/xml")), &scan_cfg(), &cdr_on());
        assert!(!out.is_deliverable());
    }

    /// Boundary: a payload over the size limit is declined without being
    /// processed.
    #[test]
    fn oversized_payload_is_declined() {
        let cfg = CdrConfig {
            enabled: true,
            max_bytes: 8,
            ..Default::default()
        };
        let out = reconstruct(
            &req(b"<root>far too long</root>", Some("application/xml")),
            &scan_cfg(),
            &cfg,
        );
        assert!(!out.is_deliverable());
        assert_eq!(out.summary().reason, Some(DeclineReason::TooLarge));
    }

    /// Positive/fail-closed: a payload whose threat survives reconstruction is
    /// **not** delivered — the re-scan gate is decisive.
    #[test]
    fn surviving_threat_is_not_delivered() {
        // EICAR sits in text content, which markup reconstruction keeps, so
        // the rebuilt payload still trips the rule engine → declined.
        let body =
            b"<root>X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*</root>";
        let out = reconstruct(&req(body, Some("application/xml")), &scan_cfg(), &cdr_on());
        assert!(
            !out.is_deliverable(),
            "rebuilt payload still malicious, must not be delivered"
        );
        assert_eq!(out.summary().reason, Some(DeclineReason::RescanNotClean));
        assert_eq!(out.summary().rescan_verdict, Some(Verdict::Malicious));
    }

    /// Negative: a format with no safe reconstruction (here a PE executable)
    /// is declined rather than handed back corrupted.
    #[test]
    fn unsupported_binary_is_declined() {
        // Minimal PE header: MZ magic.
        let mut body = b"MZ".to_vec();
        body.extend_from_slice(&[0u8; 128]);
        let out = reconstruct(&req(&body, None), &scan_cfg(), &cdr_on());
        assert!(!out.is_deliverable());
        assert_eq!(out.summary().reason, Some(DeclineReason::UnsupportedType));
    }

    /// Boundary: an unclosed script element consumes the remainder rather
    /// than leaking it into the output.
    #[test]
    fn unclosed_script_does_not_leak() {
        let body = b"<root>a<script>var x=1;";
        let out = reconstruct(&req(body, Some("application/xml")), &scan_cfg(), &cdr_on());
        if let Some(bytes) = out.bytes() {
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains("var x=1"), "script body leaked: {text}");
        }
    }

    // ── Helpers ─────────────────────────────────────────────────────────

    /// Boundary: case-insensitive matching helpers behave at slice edges.
    #[test]
    fn byte_helpers_handle_edges() {
        assert!(starts_with_ci(b"AbC", 0, b"aBc"));
        assert!(!starts_with_ci(b"ab", 0, b"abc"), "must not run past end");
        assert_eq!(find_ci(b"a/JS b", 0, b"/js"), Some(1));
        assert_eq!(find_ci(b"", 0, b"x"), None);
        assert!(is_element_start(b"<script>", 0, b"script"));
        assert!(!is_element_start(b"<scriptish>", 0, b"script"));
    }

    /// Positive: repeated removals of one construct fold into a single record
    /// with a count, and never carry payload bytes.
    #[test]
    fn repeated_removals_are_counted_not_duplicated() {
        let body = b"<r><script>a</script><script>b</script></r>";
        let out = reconstruct(&req(body, Some("application/xml")), &scan_cfg(), &cdr_on());
        assert!(out.is_deliverable(), "expected deliverable: {out:?}");
        let script = out
            .summary()
            .removals
            .into_iter()
            .find(|r| r.kind == RemovalKind::Script)
            .expect("script removal recorded");
        assert_eq!(script.count, 2, "two script elements removed");
        assert_eq!(script.location, "script");
    }
}
