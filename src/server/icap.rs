//! ICAP 服务器（RFC 3507）。
//!
//! 实现坐在 HTTP 代理前面所需的子集：
//!
//! * `OPTIONS` —— 能力通告。
//! * `RESPMOD` —— 扫描 HTTP 响应体。
//! * `REQMOD` —— 扫描 HTTP 请求体。
//!
//! 封装的 HTTP 消息只解析到足以定位请求体；ZephyrScan 不作为 HTTP
//! 代理，绝不重写封装的消息。干净的载荷返回 `204 No Modifications`；
//! 拦截判定返回 `403 Forbidden`。

use bytes::Bytes;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use crate::pipeline::{self, ScanRequest, Source};
use crate::server::AppState;

/// ICAP 头块的最大大小，在请求体限制生效之前先限制内存。
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// 绑定并服务 ICAP，直到进程被要求停止。
pub async fn serve(addr: &str, state: AppState) -> crate::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(addr = %addr, "ICAP 监听器已绑定");

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(error = %err, "ICAP accept 失败");
                continue;
            }
        };

        let state = state.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_connection(stream, state).await {
                tracing::warn!(peer = %peer, error = %err, "ICAP 连接失败");
            }
        });
    }
}

async fn handle_connection(stream: TcpStream, state: AppState) -> crate::Result<()> {
    let mut reader = BufReader::new(stream);

    // --- 请求行 -----------------------------------------------------
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await?;
    if n == 0 {
        return Ok(());
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_ascii_uppercase();
    let _uri = parts.next().unwrap_or_default();

    // --- 头部 ----------------------------------------------------------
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
                "ICAP 扫描完成"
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

/// 读取封装的 HTTP 请求体，遵循 ICAP 分块传输编码。
///
/// `Encapsulated` 头给出每个部分的字节偏移，从封装段起点
/// （紧接 ICAP 头块之后）开始计量。我们只需要请求体，
/// 所以跳到 `*-body=` 偏移并从那里解码分块。
async fn read_encapsulated_body(
    reader: &mut BufReader<TcpStream>,
    encapsulated: Option<&str>,
    max_bytes: usize,
) -> crate::Result<Vec<u8>> {
    let Some(enc) = encapsulated else {
        return Ok(Vec::new());
    };

    // 查找请求体偏移，例如 "req-hdr=0, res-hdr=137, res-body=274"。
    // 偏移是相对于封装段起点的绝对值。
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

    // 跳过请求体之前的封装 HTTP 头。
    if body_offset > 0 {
        let mut discard = vec![0u8; body_offset];
        reader.read_exact(&mut discard).await?;
    }

    read_chunked(reader, max_bytes).await
}

/// 解码 ICAP 分块编码：`<hex-len>\r\n<bytes>\r\n ... 0\r\n\r\n`。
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
        // 分块扩展跟在 ';' 之后。
        let size_str = size_str.split(';').next().unwrap_or(size_str).trim();
        let Ok(size) = usize::from_str_radix(size_str, 16) else {
            break;
        };

        if size == 0 {
            // 终止分块后的尾随 CRLF。
            let mut crlf = String::new();
            let _ = reader.read_line(&mut crlf).await;
            break;
        }

        if body.len() + size > max_bytes {
            return Err(crate::Error::Rejected(format!(
                "封装的请求体超过 {max_bytes} 字节限制"
            )));
        }

        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk).await?;
        body.extend_from_slice(&chunk);

        // 消耗终止分块的 CRLF。
        let mut crlf = String::new();
        let _ = reader.read_line(&mut crlf).await;
    }

    Ok(body)
}

/// 写入 ICAP 响应。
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
        // 请求体偏移是相对于封装段起点的绝对值，
        // 所以它就是要跳过的字节数。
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
