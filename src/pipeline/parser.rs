//! Stage 2 — Structural parsing.
//!
//! Extracts a normalized view of the payload so later stages can reason about
//! fields rather than raw bytes. Supports XML, HL7 v2, and JSON.
//!
//! The parser is deliberately **non-validating**: it never resolves external
//! entities and never fetches remote schemas. Any construct that would require
//! either is reported as a [`Finding`].

use quick_xml::events::Event;
use quick_xml::Reader;

use crate::pipeline::{Engine, Finding, ScanRequest, Severity};
use crate::Error;

/// The structural family the payload belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Xml,
    Hl7,
    Json,
    Unknown,
}

impl Format {
    /// Stable lowercase name (P3-2, shared with the precheck type map).
    pub fn as_str(&self) -> &'static str {
        match self {
            Format::Xml => "xml",
            Format::Hl7 => "hl7",
            Format::Json => "json",
            Format::Unknown => "unknown",
        }
    }
}

/// A single extracted field: its path in the document and its text value.
///
/// Paths are dot-separated and format-specific:
///
/// | Format | Example |
/// |---|---|
/// | XML | `document.recordTarget.entityRole.entity.name.given` |
/// | HL7 | `MSH.3`, `PID.5.1` |
/// | JSON | `entity.name.given` |
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldValue {
    /// Dot-separated path from the document root.
    pub path: String,
    /// Local field name (last segment of the path).
    pub name: String,
    /// Text content, trimmed and length-limited.
    pub value: String,
}

/// Normalized, engine-independent view of the payload.
#[derive(Debug, Clone)]
pub struct Parsed {
    pub format: Format,
    /// Element / field names encountered, in document order.
    pub fields: Vec<String>,
    /// Total nodes visited. Used to detect pathological nesting.
    pub node_count: usize,
    /// Maximum nesting depth observed.
    pub max_depth: usize,
    /// Findings raised during parsing.
    pub findings: Vec<Finding>,
    /// Concatenated text content for AI tokenization. Length-limited.
    pub text: String,
    /// Structured field values in document order.
    pub values: Vec<FieldValue>,
}

impl Parsed {
    /// Empty result when format is unrecognizable.
    pub fn empty(format: Format) -> Self {
        Self {
            format,
            fields: Vec::new(),
            node_count: 0,
            max_depth: 0,
            findings: Vec::new(),
            text: String::new(),
            values: Vec::new(),
        }
    }

    /// A Parsed carrying only text — the binary opt-in path for L3 (P3-3).
    /// No structural fields: the heuristic layer is skipped for it, the
    /// LLM layer judges the text.
    pub fn from_text(text: String) -> Self {
        Self {
            format: Format::Unknown,
            fields: Vec::new(),
            node_count: 0,
            max_depth: 0,
            findings: Vec::new(),
            text,
            values: Vec::new(),
        }
    }
}

/// Hard cap on visited nodes, independent of byte size. Protects against
/// payloads that are small on the wire but explode into huge node counts.
pub const MAX_NODES: usize = 200_000;

/// Hard cap on nesting depth.
pub const MAX_DEPTH: usize = 128;

/// Hard cap on extracted text (bytes). Limits memory when a document is
/// mostly text rather than structure.
const MAX_TEXT: usize = 4 * 1024 * 1024;

/// Hard cap on a single field value (bytes). Oversized values are truncated
/// rather than allowed to exhaust the text budget.
const MAX_VALUE: usize = 8 * 1024;

/// Parse the request body into a [`Parsed`] view.
pub fn parse(req: &ScanRequest) -> Result<Parsed, Error> {
    let format = detect_format(req);
    match format {
        Format::Xml => parse_xml(&req.body),
        Format::Hl7 => parse_hl7(&req.body),
        Format::Json => parse_json(&req.body),
        Format::Unknown => Ok(Parsed::empty(format)),
    }
}

/// Determine format from the declared content-type, falling back to sniffing.
/// Declared structured kind from a Content-Type value (P3-2: ONE map,
/// used by the parser and the precheck type-consistency check — the two
/// had drifted on aliases like `x-hl7`).
pub(crate) fn structured_kind_from_content_type(ct: &str) -> Option<Format> {
    let ct = ct.to_ascii_lowercase();
    if ct.contains("hl7") || ct.contains("x-hl7") {
        Some(Format::Hl7)
    } else if ct.contains("xml") {
        Some(Format::Xml)
    } else if ct.contains("json") {
        Some(Format::Json)
    } else {
        None
    }
}

fn detect_format(req: &ScanRequest) -> Format {
    if let Some(ct) = &req.content_type {
        if let Some(format) = structured_kind_from_content_type(ct) {
            return format;
        }
    }
    sniff_structured_kind(&req.body)
}

/// Content-sniff the structured kind from the payload bytes (R6: the ONE
/// implementation — the precheck type guard and the binary router used to
/// carry private copies that disagreed on leading whitespace and on
/// whether an HL7 header is `MSH` or `MSH|`).
///
/// Leading ASCII whitespace is trimmed, the first 1024 bytes are examined,
/// and the decision mirrors what the parsers themselves accept.
pub(crate) fn sniff_structured_kind(body: &[u8]) -> Format {
    let head = &body[..body.len().min(1024)];
    let trimmed: &[u8] = {
        let mut s = head;
        while let Some((first, rest)) = s.split_first() {
            if first.is_ascii_whitespace() {
                s = rest;
            } else {
                break;
            }
        }
        s
    };

    if trimmed.starts_with(b"<") {
        Format::Xml
    } else if trimmed.starts_with(b"{") || trimmed.starts_with(b"[") {
        Format::Json
    } else if trimmed.starts_with(b"MSH|")
        || trimmed.starts_with(b"FHS|")
        || trimmed.starts_with(b"BHS|")
    {
        Format::Hl7
    } else {
        Format::Unknown
    }
}

fn parse_xml(body: &[u8]) -> Result<Parsed, Error> {
    let text =
        std::str::from_utf8(body).map_err(|e| Error::Parse(format!("invalid UTF-8: {e}")))?;

    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);

    let mut fields = Vec::new();
    let mut findings = Vec::new();
    let mut depth: usize = 0;
    let mut max_depth: usize = 0;
    let mut node_count: usize = 0;
    let mut buf = Vec::new();

    // Element name stack, used to build paths for extracted values.
    let mut stack: Vec<String> = Vec::new();
    let mut values: Vec<FieldValue> = Vec::new();
    let mut extracted = String::new();

    loop {
        let event = reader.read_event_into(&mut buf).map_err(|e| {
            Error::Parse(format!(
                "malformed XML at position {}: {e}",
                reader.buffer_position()
            ))
        })?;

        node_count += 1;
        if node_count > MAX_NODES {
            return Err(Error::Parse(format!("document exceeds {MAX_NODES} nodes")));
        }

        match event {
            Event::Start(ref e) => {
                depth += 1;
                max_depth = max_depth.max(depth);
                if depth > MAX_DEPTH {
                    return Err(Error::Parse(format!("nesting depth exceeds {MAX_DEPTH}")));
                }
                // quick-xml 0.43: names are &str (string-based API).
                let name = e.name().as_ref().to_string();
                check_element(&name, &mut findings);
                fields.push(name.clone());
                stack.push(name);
            }
            Event::Empty(ref e) => {
                // quick-xml 0.43: names are &str (string-based API).
                let name = e.name().as_ref().to_string();
                check_element(&name, &mut findings);
                fields.push(name.clone());
                // Self-closing elements have no text but their presence is
                // worth recording as an empty field.
                let path = join_path(&stack, &name);
                values.push(FieldValue {
                    path,
                    name,
                    value: String::new(),
                });
            }
            Event::End(_) => {
                depth = depth.saturating_sub(1);
                stack.pop();
            }
            Event::Text(ref e) => {
                // quick-xml 0.43: BytesText derefs to the raw (escaped)
                // content; entities are decoded via xml::decode.
                let content = quick_xml::escape::unescape(e.as_ref())
                    .unwrap_or_default()
                    .into_owned();
                let content = content.trim();
                if !content.is_empty() {
                    append_text(&mut extracted, content);
                    if let Some(name) = stack.last() {
                        values.push(FieldValue {
                            path: stack.join("."),
                            name: name.clone(),
                            value: truncate(content, MAX_VALUE),
                        });
                    }
                }
            }
            Event::CData(ref e) => {
                // CData is already unescaped source text (&str in 0.43).
                let content = e.as_ref().trim().to_owned();
                if !content.is_empty() {
                    append_text(&mut extracted, &content);
                    if let Some(name) = stack.last() {
                        values.push(FieldValue {
                            path: stack.join("."),
                            name: name.clone(),
                            value: truncate(&content, MAX_VALUE),
                        });
                    }
                }
            }
            Event::DocType(ref e) => {
                // DOCTYPE is not inherently malicious, but it is the vehicle
                // for XXE and entity-expansion attacks, so always report it.
                let raw = e.as_ref().to_ascii_lowercase();
                let severity = if raw.contains("system") || raw.contains("public") {
                    Severity::Critical
                } else {
                    Severity::Warn
                };
                findings.push(Finding::new(
                    Engine::Parser,
                    "xml.doctype",
                    severity,
                    "document contains DOCTYPE declaration",
                ));
            }
            Event::Eof => break,
            _ => {}
        }

        buf.clear();
    }

    Ok(Parsed {
        format: Format::Xml,
        fields,
        node_count,
        max_depth,
        findings,
        text: extracted,
        values,
    })
}

/// Build a dot-separated path from the current stack and leaf name.
fn join_path(stack: &[String], leaf: &str) -> String {
    if stack.is_empty() {
        leaf.to_owned()
    } else {
        format!("{}.{leaf}", stack.join("."))
    }
}

/// Append text to the extraction buffer, respecting [`MAX_TEXT`].
fn append_text(buf: &mut String, content: &str) {
    if buf.len() >= MAX_TEXT {
        return;
    }
    if !buf.is_empty() {
        buf.push(' ');
    }
    let remaining = MAX_TEXT - buf.len();
    if content.len() <= remaining {
        buf.push_str(content);
    } else {
        // Truncate at a character boundary.
        let mut end = remaining;
        while end > 0 && !content.is_char_boundary(end) {
            end -= 1;
        }
        buf.push_str(&content[..end]);
    }
}

/// Truncate a string to at most `max` bytes, cutting at a character boundary.
fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// Flag element names that are dangerous in a document context.
fn check_element(name: &str, findings: &mut Vec<Finding>) {
    let local = name.rsplit(':').next().unwrap_or(name).to_ascii_lowercase();

    match local.as_str() {
        // XSLT can execute arbitrary transforms and read local files.
        "stylesheet" | "transform" => findings.push(Finding::new(
            Engine::Parser,
            "xml.xslt.stylesheet",
            Severity::Critical,
            "embedded XSLT stylesheet can execute transforms",
        )),
        // XInclude fetches external resources at parse time.
        "include" => findings.push(Finding::new(
            Engine::Parser,
            "xml.xinclude",
            Severity::Warn,
            "xi:include element may reference external resources",
        )),
        // HL7 CDA allows embedded objects.
        "object" | "embed" | "script" => findings.push(Finding::new(
            Engine::Parser,
            "xml.active_content",
            Severity::Critical,
            format!("active content element <{local}>"),
        )),
        _ => {}
    }
}

/// HL7 v2 is a pipe-delimited segment format: `SEG|f1|f2|...`.
fn parse_hl7(body: &[u8]) -> Result<Parsed, Error> {
    let text =
        std::str::from_utf8(body).map_err(|e| Error::Parse(format!("invalid UTF-8: {e}")))?;

    let mut fields = Vec::new();
    let mut findings = Vec::new();
    let mut node_count = 0usize;
    let mut values: Vec<FieldValue> = Vec::new();
    let mut extracted = String::new();

    for line in text.split(['\r', '\n']) {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        node_count += 1;
        if node_count > MAX_NODES {
            return Err(Error::Parse(format!(
                "message exceeds {MAX_NODES} segments"
            )));
        }

        let parts: Vec<&str> = line.split('|').collect();
        let seg = parts.first().copied().unwrap_or_default();
        if seg.len() != 3 || !seg.chars().all(|c| c.is_ascii_alphanumeric()) {
            findings.push(Finding::new(
                Engine::Parser,
                "hl7.bad_segment_id",
                Severity::Warn,
                "segment identifier is not a 3-character code",
            ));
        }
        fields.push(seg.to_owned());

        // HL7 fields are 1-based, and the numbering is segment-dependent:
        //   MSH-1 is the field separator itself, so the first split part
        //   after "MSH" is MSH-2.
        //   Other segments start at SEG-1.
        let is_msh = seg == "MSH";
        let first_field = if is_msh { 2 } else { 1 };

        for (idx, raw) in parts.iter().enumerate().skip(1) {
            let value = raw.trim();
            if value.is_empty() {
                continue;
            }
            let field_no = first_field + idx - 1;
            let path = format!("{seg}.{field_no}");
            append_text(&mut extracted, value);
            values.push(FieldValue {
                path,
                name: seg.to_owned(),
                value: truncate(value, MAX_VALUE),
            });
        }
    }

    Ok(Parsed {
        format: Format::Hl7,
        fields,
        node_count,
        max_depth: 1,
        findings,
        text: extracted,
        values,
    })
}

fn parse_json(body: &[u8]) -> Result<Parsed, Error> {
    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| Error::Parse(format!("malformed JSON: {e}")))?;

    let mut fields = Vec::new();
    let mut node_count = 0usize;
    let mut values = Vec::new();
    let mut extracted = String::new();
    let mut path = Vec::new();

    let max_depth = walk_json(
        &value,
        0,
        &mut path,
        &mut fields,
        &mut values,
        &mut extracted,
        &mut node_count,
    )?;

    Ok(Parsed {
        format: Format::Json,
        fields,
        node_count,
        max_depth,
        findings: Vec::new(),
        text: extracted,
        values,
    })
}

fn walk_json(
    value: &serde_json::Value,
    depth: usize,
    path: &mut Vec<String>,
    fields: &mut Vec<String>,
    values: &mut Vec<FieldValue>,
    extracted: &mut String,
    node_count: &mut usize,
) -> Result<usize, Error> {
    *node_count += 1;
    if *node_count > MAX_NODES {
        return Err(Error::Parse(format!("document exceeds {MAX_NODES} nodes")));
    }
    if depth > MAX_DEPTH {
        return Err(Error::Parse(format!("nesting depth exceeds {MAX_DEPTH}")));
    }

    let mut deepest = depth;
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                fields.push(k.clone());
                path.push(k.clone());
                deepest = deepest.max(walk_json(
                    v,
                    depth + 1,
                    path,
                    fields,
                    values,
                    extracted,
                    node_count,
                )?);
                path.pop();
            }
        }
        serde_json::Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                path.push(i.to_string());
                deepest = deepest.max(walk_json(
                    v,
                    depth + 1,
                    path,
                    fields,
                    values,
                    extracted,
                    node_count,
                )?);
                path.pop();
            }
        }
        // Scalars are extractable values.
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                append_text(extracted, trimmed);
                values.push(FieldValue {
                    path: path.join("."),
                    name: path.last().cloned().unwrap_or_default(),
                    value: truncate(trimmed, MAX_VALUE),
                });
            }
        }
        serde_json::Value::Number(n) => {
            let s = n.to_string();
            append_text(extracted, &s);
            values.push(FieldValue {
                path: path.join("."),
                name: path.last().cloned().unwrap_or_default(),
                value: s,
            });
        }
        serde_json::Value::Bool(b) => {
            let s = b.to_string();
            values.push(FieldValue {
                path: path.join("."),
                name: path.last().cloned().unwrap_or_default(),
                value: s,
            });
        }
        serde_json::Value::Null => {}
    }
    Ok(deepest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::Source;
    use bytes::Bytes;

    fn req(ct: Option<&str>, body: &str) -> ScanRequest {
        ScanRequest::new(
            Source::Http,
            ct.map(str::to_owned),
            Bytes::from(body.to_owned()),
        )
    }

    #[test]
    fn parses_simple_xml() {
        let parsed = parse(&req(Some("application/xml"), "<a><b/><c>x</c></a>")).unwrap();
        assert_eq!(parsed.format, Format::Xml);
        assert_eq!(parsed.fields, vec!["a", "b", "c"]);
        assert_eq!(parsed.max_depth, 2);
    }

    #[test]
    fn flags_doctype_with_external_system() {
        let doc = r#"<?xml version="1.0"?><!DOCTYPE r SYSTEM "http://evil/x.dtd"><r/>"#;
        let parsed = parse(&req(Some("application/xml"), doc)).unwrap();
        assert!(parsed
            .findings
            .iter()
            .any(|f| f.rule_id == "xml.doctype" && f.severity == Severity::Critical));
    }

    #[test]
    fn flags_embedded_script() {
        let parsed = parse(&req(
            Some("application/xml"),
            "<doc><script>x</script></doc>",
        ))
        .unwrap();
        assert!(parsed
            .findings
            .iter()
            .any(|f| f.rule_id == "xml.active_content"));
    }

    #[test]
    fn parses_hl7_segments() {
        let msg = "MSH|^~\\&|SEND|FAC|RECV|FAC|20240101||ADT^A01|1|P|2.4\rPID|1||12345";
        let parsed = parse(&req(Some("application/hl7-v2"), msg)).unwrap();
        assert_eq!(parsed.format, Format::Hl7);
        assert_eq!(parsed.fields, vec!["MSH", "PID"]);
    }

    #[test]
    fn parses_json_and_tracks_depth() {
        let parsed = parse(&req(Some("application/json"), r#"{"a":{"b":{"c":1}}}"#)).unwrap();
        assert_eq!(parsed.format, Format::Json);
        assert_eq!(parsed.max_depth, 3);
    }

    #[test]
    fn rejects_deeply_nested_json() {
        let mut doc = String::new();
        for _ in 0..200 {
            doc.push_str(r#"{"a":"#);
        }
        doc.push('1');
        for _ in 0..200 {
            doc.push('}');
        }
        assert!(parse(&req(Some("application/json"), &doc)).is_err());
    }

    #[test]
    fn malformed_xml_is_an_error() {
        assert!(parse(&req(Some("application/xml"), "<a><b></a>")).is_err());
    }

    // --- Field value extraction -------------------------------------------

    #[test]
    fn xml_extracts_values_with_paths() {
        let doc = "<patient><name><given>Jane</given><family>Doe</family></name></patient>";
        let parsed = parse(&req(Some("application/xml"), doc)).unwrap();

        let given = parsed
            .values
            .iter()
            .find(|v| v.name == "given")
            .expect("given should be extracted");
        assert_eq!(given.path, "patient.name.given");
        assert_eq!(given.value, "Jane");

        let family = parsed
            .values
            .iter()
            .find(|v| v.name == "family")
            .expect("family should be extracted");
        assert_eq!(family.path, "patient.name.family");
        assert_eq!(family.value, "Doe");
    }

    #[test]
    fn xml_concatenates_text_content() {
        let doc = "<doc><a>hello</a><b>world</b></doc>";
        let parsed = parse(&req(Some("application/xml"), doc)).unwrap();
        assert_eq!(parsed.text, "hello world");
    }

    #[test]
    fn xml_records_empty_elements() {
        let parsed = parse(&req(Some("application/xml"), "<doc><empty/></doc>")).unwrap();
        let empty = parsed
            .values
            .iter()
            .find(|v| v.name == "empty")
            .expect("empty element should be recorded");
        assert_eq!(empty.path, "doc.empty");
        assert_eq!(empty.value, "");
    }

    #[test]
    fn xml_extracts_cdata() {
        let doc = "<doc><![CDATA[raw <text> here]]></doc>";
        let parsed = parse(&req(Some("application/xml"), doc)).unwrap();
        assert!(parsed.text.contains("raw <text> here"));
    }

    #[test]
    fn hl7_extracts_positional_fields() {
        let msg = "MSH|^~\\&|SEND|FAC|RECV|FAC|20240101||ADT^A01|1|P|2.4\rPID|1||12345||DOE^JOHN";
        let parsed = parse(&req(Some("application/hl7-v2"), msg)).unwrap();

        // MSH-1 is the field separator, so the first split part is MSH-2.
        let msh3 = parsed
            .values
            .iter()
            .find(|v| v.path == "MSH.3")
            .expect("MSH.3 should be extracted");
        assert_eq!(msh3.value, "SEND");

        let pid5 = parsed
            .values
            .iter()
            .find(|v| v.path == "PID.5")
            .expect("PID.5 should be extracted");
        assert_eq!(pid5.value, "DOE^JOHN");
    }

    #[test]
    fn hl7_concatenates_field_text() {
        let msg = "MSH|^~\\&|SEND|FAC\rPID|1||12345";
        let parsed = parse(&req(Some("application/hl7-v2"), msg)).unwrap();
        assert!(parsed.text.contains("SEND"));
        assert!(parsed.text.contains("12345"));
    }

    #[test]
    fn json_extracts_values_with_paths() {
        let doc = r#"{"patient":{"name":{"given":"Jane"}}}"#;
        let parsed = parse(&req(Some("application/json"), doc)).unwrap();

        let given = parsed
            .values
            .iter()
            .find(|v| v.name == "given")
            .expect("given should be extracted");
        assert_eq!(given.path, "patient.name.given");
        assert_eq!(given.value, "Jane");
    }

    #[test]
    fn json_extracts_array_values() {
        let doc = r#"{"tags":["alpha","beta"]}"#;
        let parsed = parse(&req(Some("application/json"), doc)).unwrap();

        let alpha = parsed
            .values
            .iter()
            .find(|v| v.value == "alpha")
            .expect("array element should be extracted");
        assert_eq!(alpha.path, "tags.0");
    }

    #[test]
    fn json_extracts_numbers_and_bools() {
        let doc = r#"{"count":42,"active":true}"#;
        let parsed = parse(&req(Some("application/json"), doc)).unwrap();

        assert!(parsed
            .values
            .iter()
            .any(|v| v.path == "count" && v.value == "42"));
        assert!(parsed
            .values
            .iter()
            .any(|v| v.path == "active" && v.value == "true"));
    }

    #[test]
    fn long_values_are_truncated() {
        let long = "x".repeat(MAX_VALUE + 1000);
        let doc = format!("<doc><f>{long}</f></doc>");
        let parsed = parse(&req(Some("application/xml"), &doc)).unwrap();

        let field = parsed
            .values
            .iter()
            .find(|v| v.name == "f")
            .expect("field should be extracted");
        assert_eq!(field.value.len(), MAX_VALUE);
    }

    #[test]
    fn text_budget_is_enforced() {
        // Many medium values, total exceeds MAX_TEXT.
        let mut doc = String::from("<doc>");
        let chunk = "y".repeat(1000);
        for _ in 0..(MAX_TEXT / 1000 + 100) {
            doc.push_str(&format!("<f>{chunk}</f>"));
        }
        doc.push_str("</doc>");

        let parsed = parse(&req(Some("application/xml"), &doc)).unwrap();
        assert!(
            parsed.text.len() <= MAX_TEXT,
            "text length {} exceeds budget {}",
            parsed.text.len(),
            MAX_TEXT
        );
    }
}
