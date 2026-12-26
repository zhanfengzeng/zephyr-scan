//! MIME / email (`message/rfc822`, multipart) extraction (P2-2).
//!
//! A mail gateway meets `multipart/*` constantly, and attachments ride in
//! parts encoded with base64 or quoted-printable — encodings the raw-byte
//! rule layer never sees through. This module splits a MIME entity on its
//! boundary, decodes each part's transfer encoding, and hands the decoded
//! bytes back to the pipeline as first-class payloads.
//!
//! Deliberately minimal: top-level boundary, per-part
//! `Content-Transfer-Encoding`, filename capture. No RFC 2047 header
//! decoding, no nested-multipart recursion here (the pipeline's recursion
//! handles nesting by re-running detection on each decoded part).

use crate::pipeline::decode;

/// One extracted MIME part.
pub struct MimePart {
    /// Declared filename, when the part carries one (Content-Disposition).
    pub filename: Option<String>,
    /// Decoded body bytes.
    pub bytes: Vec<u8>,
}

/// Whether the payload looks like a MIME message worth expanding.
pub fn is_mime(body: &[u8], content_type: Option<&str>) -> bool {
    if let Some(ct) = content_type {
        let lower = ct.to_ascii_lowercase();
        if lower.starts_with("multipart/") || lower.starts_with("message/") {
            return true;
        }
    }
    // Header-shaped and either declares MIME-Version or a multipart type.
    if body.starts_with(b"MIME-Version:") {
        return true;
    }
    let head = &body[..body.len().min(2048)];
    let head_str = String::from_utf8_lossy(head).to_ascii_lowercase();
    head_str.contains("content-type: multipart/")
}

/// Extract and decode the parts of a multipart MIME message.
///
/// Returns an empty vector when no boundary can be found (then the payload
/// is just an ordinary document and the caller's normal path applies).
pub fn extract_parts(body: &[u8]) -> Vec<MimePart> {
    let Some(boundary) = find_boundary(body) else {
        return Vec::new();
    };
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();

    // Split on the boundary delimiter lines.
    let mut segments: Vec<&[u8]> = Vec::new();
    let mut i = 0;
    while let Some(pos) = find_line_starting_with(body, delim_bytes, i) {
        // Segment = bytes from the previous boundary end to this one.
        if i > 0 || pos > 0 {
            // fallthrough: recorded below
        }
        let _ = pos;
        let seg_end = pos;
        segments.push(&body[i.min(seg_end)..seg_end]);
        // Skip past the delimiter line.
        let after = skip_line(body, pos + delim_bytes.len());
        i = after;
        // Closing delimiter "--boundary--" ends the message.
        if body[after.saturating_sub(2)..].starts_with(b"--") {
            break;
        }
    }
    // Drop the preamble (before the first boundary).
    let parts: Vec<&[u8]> = segments.into_iter().skip(1).collect();

    let mut out = Vec::new();
    for seg in parts {
        let (headers, content) = split_headers(seg);
        // The CRLF immediately before a boundary belongs to the delimiter,
        // not the content (RFC 2046 §5.1.1).
        let content = match content.strip_suffix(b"\r\n") {
            Some(c) => c,
            None => content.strip_suffix(b"\n").unwrap_or(content),
        };
        let cte = header_value(&headers, "content-transfer-encoding")
            .map(|v| v.to_ascii_lowercase())
            .unwrap_or_default();
        let filename = header_value(&headers, "content-disposition").and_then(parse_filename);

        let decoded = match cte.as_str() {
            "base64" => {
                let b64: Vec<u8> = content
                    .iter()
                    .copied()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/' || *c == b'=')
                    .collect();
                decode::base64_decode(&b64).unwrap_or_default()
            }
            "quoted-printable" => {
                decode::decode_quoted_printable(content, 1).unwrap_or_else(|| content.to_vec())
            }
            _ => content.to_vec(), // 7bit / 8bit / binary: as-is.
        };
        if !decoded.is_empty() {
            out.push(MimePart {
                filename,
                bytes: decoded,
            });
        }
    }
    out
}

/// Find the boundary parameter of the top-level Content-Type header.
fn find_boundary(body: &[u8]) -> Option<String> {
    let head = &body[..body.len().min(4096)];
    let text = String::from_utf8_lossy(head);
    let ct = text
        .lines()
        .take_while(|l| !l.is_empty())
        .find(|l| l.to_ascii_lowercase().starts_with("content-type:"))?;
    let lower = ct.to_ascii_lowercase();
    let idx = lower.find("boundary=")?;
    let rest = &ct[idx + "boundary=".len()..];
    let rest = rest.trim_start();
    let value = if let Some(stripped) = rest.strip_prefix('"') {
        stripped.split('"').next().unwrap_or("")
    } else {
        rest.split(';').next().unwrap_or("").trim()
    };
    if value.is_empty() || value.len() > 200 {
        None
    } else {
        Some(value.to_string())
    }
}

/// Find the next line that starts with `prefix` at or after `from`.
fn find_line_starting_with(haystack: &[u8], prefix: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    while i < haystack.len() {
        // start of a line
        let line_end = haystack[i..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|p| i + p)
            .unwrap_or(haystack.len());
        let mut line = &haystack[i..line_end];
        if line.last() == Some(&b'\r') {
            line = &line[..line.len() - 1];
        }
        if line.starts_with(prefix) {
            return Some(i);
        }
        if line_end >= haystack.len() {
            return None;
        }
        i = line_end + 1;
    }
    None
}

/// Return the offset just past the current line (including its newline).
fn skip_line(body: &[u8], from: usize) -> usize {
    let end = body[from..]
        .iter()
        .position(|&b| b == b'\n')
        .map(|p| from + p + 1)
        .unwrap_or(body.len());
    end
}

/// Split a part into its header block and content.
fn split_headers(seg: &[u8]) -> (Vec<(String, String)>, &[u8]) {
    // Find the blank line separating headers from content.
    let mut idx = None;
    for i in 0..seg.len().saturating_sub(3) {
        if &seg[i..i + 2] == b"\r\n" && &seg[i + 2..i + 4] == b"\r\n" {
            idx = Some(i + 4);
            break;
        }
        if seg[i] == b'\n' && seg.get(i + 1) == Some(&b'\n') {
            idx = Some(i + 2);
            break;
        }
    }
    let split = idx.unwrap_or(seg.len());
    let head = String::from_utf8_lossy(&seg[..split]).into_owned();
    let mut headers = Vec::new();
    for line in head.lines() {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    (headers, &seg[split..])
}

/// Look up a header value (case-insensitive name).
fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// Pull `filename="..."` (or unquoted) out of a Content-Disposition value.
fn parse_filename(value: &str) -> Option<String> {
    let lower = value.to_ascii_lowercase();
    let idx = lower.find("filename=")?;
    let rest = &value[idx + "filename=".len()..];
    let rest = rest.trim_start();
    let name = if let Some(stripped) = rest.strip_prefix('"') {
        stripped.split('"').next().unwrap_or("")
    } else {
        rest.split(';').next().unwrap_or("").trim()
    };
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mail(body: &str) -> Vec<u8> {
        body.replace("{{B}}", "XYZ").into_bytes()
    }

    /// Positive (P2-2): a multipart message with a base64 attachment decodes
    /// and the part is extracted.
    #[test]
    fn extracts_base64_part() {
        // base64("<script>alert(1)</script>")
        let msg = mail(
            "MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"{{B}}\"\r\n\
             \r\n\
             preamble\r\n\
             --{{B}}\r\n\
             Content-Type: text/plain\r\n\
             \r\n\
             hello\r\n\
             --{{B}}\r\n\
             Content-Type: application/octet-stream\r\n\
             Content-Transfer-Encoding: base64\r\n\
             Content-Disposition: attachment; filename=\"payload.js\"\r\n\
             \r\n\
             PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==\r\n\
             --{{B}}--\r\n",
        );
        assert!(is_mime(&msg, None));
        let parts = extract_parts(&msg);
        assert_eq!(parts.len(), 2, "text + attachment");
        assert_eq!(parts[0].bytes, b"hello");
        assert_eq!(parts[1].bytes, b"<script>alert(1)</script>");
        assert_eq!(parts[1].filename.as_deref(), Some("payload.js"));
    }

    /// Positive (P2-2): quoted-printable parts decode via the shared decoder.
    #[test]
    fn extracts_quoted_printable_part() {
        let msg = mail(
            "MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"{{B}}\"\r\n\
             \r\n\
             --{{B}}\r\n\
             Content-Transfer-Encoding: quoted-printable\r\n\
             \r\n\
             =3Cscript=3Ealert=281=29=3C/script=3E\r\n\
             --{{B}}--\r\n",
        );
        let parts = extract_parts(&msg);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].bytes, b"<script>alert(1)</script>");
    }

    /// Negative (P2-2): a non-MIME payload (plain XML) extracts nothing.
    #[test]
    fn non_mime_extracts_nothing() {
        assert!(!is_mime(b"<a><b/></a>", Some("application/xml")));
        assert!(extract_parts(b"<a><b/></a>").is_empty());
    }

    /// Boundary (P2-2): a multipart type in the CONTENT-TYPE header alone
    /// routes here even without a MIME-Version line.
    #[test]
    fn content_type_multipart_is_mime() {
        assert!(is_mime(
            b"anything",
            Some("multipart/form-data; boundary=X")
        ));
        assert!(!is_mime(b"anything", Some("application/json")));
    }
}
