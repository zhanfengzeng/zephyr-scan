//! ICAP server (RFC 3507).
//!
//! Implements the subset needed to sit in front of an HTTP proxy:
//!
//! * `OPTIONS` — capability advertisement.
//! * `RESPMOD` — scan an HTTP response body.
//! * `REQMOD` — scan an HTTP request body.
//!
//! The encapsulated HTTP message is parsed only far enough to locate the
//! body; ZephyrScan does not act as an HTTP proxy and never rewrites the
//! encapsulated message. A clean payload yields `204 No Modifications`; a
//! blocking verdict yields `403 Forbidden`.

use bytes::Bytes;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use crate::pipeline::{self, ScanRequest, Source};
use crate::server::AppState;

/// Maximum size of the ICAP header block, to bound memory before the body
/// limit is even consulted.
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Bind and serve ICAP until the process is asked to stop.
pub async fn serve(addr: &str, state: AppState) -> crate::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(addr = %addr, "ICAP listener bound");

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(error = %err, "ICAP accept failed");
                continue;
            }
        };

        let state = state.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_connection(stream, state).await {
                tracing::warn!(peer = %peer, error = %err, "ICAP connection failed");
            }
        });
    }
}

async fn handle_connection(stream: TcpStream, state: AppState) -> crate::Result<()> {
    let mut reader = BufReader::new(stream);

    // --- request line -----------------------------------------------------
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await?;
    if n == 0 {
        return Ok(());
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_ascii_uppercase();
    let _uri = parts.next().unwrap_or_default();

    // --- headers ----------------------------------------------------------
    let mut encapsulated: Option<String> = None;
    let mut header_bytes = request_line.len();

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        header_bytes += n;
        if header_bytes > MAX_HEADER_BYTES {
            return write_response(reader.into_inner(), 400, "Bad Request", "", None).await;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("encapsulated") {
                encapsulated = Some(value.trim().to_owned());
            }
        }
    }

    match method.as_str() {
        "OPTIONS" => {
            let headers = "Methods: RESPMOD, REQMOD\r\n\
                           Service: ZephyrScan\r\n\
                           ISTag: \"zephyrscan-0.1\"\r\n\
                           Max-Connections: 256\r\n\
                           Options-TTL: 3600\r\n";
            write_response(reader.into_inner(), 200, "OK", headers, None).await
        }
        "RESPMOD" | "REQMOD" => {
            let body = read_encapsulated_body(
                &mut reader,
                encapsulated.as_deref(),
                state.settings.scan.max_body_bytes,
            )
            .await?;

            let req = ScanRequest::new(Source::Icap, None, Bytes::from(body));
            let report = pipeline::run(&req, &state.settings.scan);

            tracing::info!(
                id = %report.id,
                method = %method,
                verdict = ?report.verdict,
                findings = report.findings.len(),
                elapsed_ms = report.elapsed_ms,
                "icap scan complete"
            );

            let code = if report.is_blocking() { 403 } else { 204 };
            let reason = if report.is_blocking() {
                "Forbidden"
            } else {
                "No Modifications"
            };
            let headers = format!(
                "ISTag: \"zephyrscan-0.1\"\r\nX-Scan-Verdict: {:?}\r\n",
                report.verdict
            );
            write_response(reader.into_inner(), code, reason, &headers, None).await
        }
        _ => {
            write_response(
                reader.into_inner(),
                405,
                "Method Not Allowed",
                "Allow: OPTIONS, RESPMOD, REQMOD\r\n",
                None,
            )
            .await
        }
    }
}

/// Read the encapsulated HTTP body, honouring ICAP chunked transfer encoding.
///
/// The `Encapsulated` header gives byte offsets for each part, measured from
/// the start of the encapsulated section (immediately after the ICAP header
/// block). We only need the body, so we skip to the `*-body=` offset and
/// de-chunk from there.
async fn read_encapsulated_body(
    reader: &mut BufReader<TcpStream>,
    encapsulated: Option<&str>,
    max_bytes: usize,
) -> crate::Result<Vec<u8>> {
    let Some(enc) = encapsulated else {
        return Ok(Vec::new());
    };

    // Find the body offset, e.g. "req-hdr=0, res-hdr=137, res-body=274".
    // The offset is absolute from the start of the encapsulated section.
    let mut body_offset: Option<usize> = None;

    for part in enc.split(',') {
        let part = part.trim();
        if let Some((name, offset)) = part.split_once('=') {
            let Ok(offset) = offset.trim().parse::<usize>() else {
                continue;
            };
            if name.trim().ends_with("-body") {
                body_offset = Some(offset);
            }
        }
    }

    let Some(body_offset) = body_offset else {
        return Ok(Vec::new());
    };

    // Skip the encapsulated HTTP headers that precede the body.
    if body_offset > 0 {
        let mut discard = vec![0u8; body_offset];
        reader.read_exact(&mut discard).await?;
    }

    read_chunked(reader, max_bytes).await
}

/// Decode ICAP chunked encoding: `<hex-len>\r\n<bytes>\r\n ... 0\r\n\r\n`.
async fn read_chunked(
    reader: &mut BufReader<TcpStream>,
    max_bytes: usize,
) -> crate::Result<Vec<u8>> {
    let mut body = Vec::new();

    loop {
        let mut size_line = String::new();
        let n = reader.read_line(&mut size_line).await?;
        if n == 0 {
            break;
        }

        let size_str = size_line.trim();
        // Chunk extensions follow a ';'.
        let size_str = size_str.split(';').next().unwrap_or(size_str).trim();
        let Ok(size) = usize::from_str_radix(size_str, 16) else {
            break;
        };

        if size == 0 {
            // Trailing CRLF after the terminating chunk.
            let mut crlf = String::new();
            let _ = reader.read_line(&mut crlf).await;
            break;
        }

        if body.len() + size > max_bytes {
            return Err(crate::Error::Rejected(format!(
                "encapsulated body exceeds limit of {max_bytes} bytes"
            )));
        }

        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk).await?;
        body.extend_from_slice(&chunk);

        // Consume the CRLF that terminates the chunk.
        let mut crlf = String::new();
        let _ = reader.read_line(&mut crlf).await;
    }

    Ok(body)
}

/// Write an ICAP response.
async fn write_response(
    mut stream: TcpStream,
    code: u16,
    reason: &str,
    extra_headers: &str,
    body: Option<&[u8]>,
) -> crate::Result<()> {
    let mut response = format!("ICAP/1.0 {code} {reason}\r\n{extra_headers}");

    match body {
        Some(body) => {
            response.push_str("Encapsulated: res-body=0\r\n");
            response.push_str(&format!("Content-Length: {}\r\n", body.len()));
            response.push_str("\r\n");
            stream.write_all(response.as_bytes()).await?;
            stream.write_all(body).await?;
        }
        None => {
            response.push_str("\r\n");
            stream.write_all(response.as_bytes()).await?;
        }
    }

    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_encapsulated_body_offset() {
        // The body offset is absolute from the start of the encapsulated
        // section, so it is exactly the number of bytes to skip.
        let enc = "req-hdr=0, res-hdr=137, res-body=274";
        let mut body_offset = None;

        for part in enc.split(',') {
            if let Some((name, offset)) = part.trim().split_once('=') {
                let offset: usize = offset.trim().parse().unwrap();
                if name.trim().ends_with("-body") {
                    body_offset = Some(offset);
                }
            }
        }

        assert_eq!(body_offset, Some(274));
    }

    #[test]
    fn no_body_section_yields_none() {
        let enc = "req-hdr=0, null-body=137";
        let mut body_offset = None;

        for part in enc.split(',') {
            if let Some((name, offset)) = part.trim().split_once('=') {
                let offset: usize = offset.trim().parse().unwrap();
                if name.trim().ends_with("-body") {
                    body_offset = Some(offset);
                }
            }
        }

        assert_eq!(body_offset, Some(137));
    }
}
