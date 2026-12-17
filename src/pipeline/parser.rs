//! Stage 2 — structured parsing.
//!
//! Extracts a normalized view of the payload so later stages can reason about
//! fields rather than raw bytes. Supports XML, HL7 v2 and JSON.
//!
//! The parser is deliberately *non-validating*: it never resolves external
//! entities and never fetches remote schemas. Anything that would require
//! either is reported as a [`Finding`] instead.

use quick_xml::events::Event;
use quick_xml::Reader;

use crate::pipeline::{Engine, Finding, ScanRequest, Severity};
use crate::Error;

/// The structural family a payload belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Xml,
    Hl7,
    Json,
    Unknown,
}

/// A normalized, engine-agnostic view of the payload.
#[derive(Debug, Clone)]
pub struct Parsed {
    pub format: Format,
    /// Element / field names encountered, in document order.
    pub fields: Vec<String>,
    /// Total number of nodes visited. Used to detect pathological nesting.
    pub node_count: usize,
    /// Maximum nesting depth observed.
    pub max_depth: usize,
    /// Findings raised during parsing itself.
    pub findings: Vec<Finding>,
}

/// Hard ceiling on nodes visited, independent of byte size. Guards against
/// payloads that are small on the wire but expand into huge node counts.
const MAX_NODES: usize = 200_000;

/// Hard ceiling on nesting depth.
const MAX_DEPTH: usize = 128;

/// Parse a request body into a [`Parsed`] view.
pub fn parse(req: &ScanRequest) -> Result<Parsed, Error> {
    let format = detect_format(req);
    match format {
        Format::Xml => parse_xml(&req.body),
        Format::Hl7 => parse_hl7(&req.body),
        Format::Json => parse_json(&req.body),
        Format::Unknown => Ok(Parsed {
            format,
            fields: Vec::new(),
            node_count: 0,
            max_depth: 0,
            findings: Vec::new(),
        }),
    }
}

/// Decide the format from the declared content type, falling back to sniffing.
fn detect_format(req: &ScanRequest) -> Format {
    if let Some(ct) = &req.content_type {
        let ct = ct.to_ascii_lowercase();
        if ct.contains("hl7") || ct.contains("x-hl7") {
            return Format::Hl7;
        }
        if ct.contains("xml") {
            return Format::Xml;
        }
        if ct.contains("json") {
            return Format::Json;
        }
    }

    let head = &req.body[..req.body.len().min(1024)];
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
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                check_element(&name, &mut findings);
                fields.push(name);
            }
            Event::Empty(ref e) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                check_element(&name, &mut findings);
                fields.push(name);
            }
            Event::End(_) => depth = depth.saturating_sub(1),
            Event::DocType(ref e) => {
                // A DOCTYPE is not malicious by itself, but it is the vehicle
                // for XXE and entity-expansion attacks, so always surface it.
                let raw = String::from_utf8_lossy(e.as_ref()).to_ascii_lowercase();
                let severity = if raw.contains("system") || raw.contains("public") {
                    Severity::Critical
                } else {
                    Severity::Warn
                };
                findings.push(Finding::new(
                    Engine::Parser,
                    "xml.doctype",
                    severity,
                    "document contains a DOCTYPE declaration",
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
    })
}

/// Flag element names that are dangerous in a healthcare/document context.
fn check_element(name: &str, findings: &mut Vec<Finding>) {
    let local = name.rsplit(':').next().unwrap_or(name).to_ascii_lowercase();

    match local.as_str() {
        // XSLT can execute arbitrary transformations and read local files.
        "stylesheet" | "transform" => findings.push(Finding::new(
            Engine::Parser,
            "xml.xslt.stylesheet",
            Severity::Critical,
            "embedded XSLT stylesheet can execute transformations",
        )),
        // XInclude pulls in external resources at parse time.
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

        let mut parts = line.split('|');
        let seg = parts.next().unwrap_or_default();
        if seg.len() != 3 || !seg.chars().all(|c| c.is_ascii_alphanumeric()) {
            findings.push(Finding::new(
                Engine::Parser,
                "hl7.bad_segment_id",
                Severity::Warn,
                "segment identifier is not a 3-character code",
            ));
        }
        fields.push(seg.to_owned());
    }

    Ok(Parsed {
        format: Format::Hl7,
        fields,
        node_count,
        max_depth: 1,
        findings,
    })
}

fn parse_json(body: &[u8]) -> Result<Parsed, Error> {
    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| Error::Parse(format!("malformed JSON: {e}")))?;

    let mut fields = Vec::new();
    let mut node_count = 0usize;
    let max_depth = walk_json(&value, 0, &mut fields, &mut node_count)?;

    Ok(Parsed {
        format: Format::Json,
        fields,
        node_count,
        max_depth,
        findings: Vec::new(),
    })
}

fn walk_json(
    value: &serde_json::Value,
    depth: usize,
    fields: &mut Vec<String>,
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
                deepest = deepest.max(walk_json(v, depth + 1, fields, node_count)?);
            }
        }
        serde_json::Value::Array(items) => {
            for v in items {
                deepest = deepest.max(walk_json(v, depth + 1, fields, node_count)?);
            }
        }
        _ => {}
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
}
