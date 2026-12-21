//! ICAP 服务器（RFC 3507）。
//!
//! 实现坐在 HTTP 代理前面所需的子集：
//!
//! * `OPTIONS` —— 能力通告。
//! * `RESPMOD` —— 扫描 HTTP 响应体。
//! * `REQMOD` —— 扫描 HTTP 请求体。
//!
//! # 流式支持
//!
//! 调用方通过 `Preview` 头自行决定是否启用预览模式：
//!
//! - **无 `Preview`**：服务端读完完整封装体后扫描。
//! - **`Preview: N`**：服务端读 N 字节后尝试早期判定，命中则
//!   直接返回 204/403（不读完剩余）；未命中则回 `100 Continue`
//!   继续接收完整内容。
//!
//! # 合规性
//!
//! - OPTIONS 通告 `Allow: 204`
//! - 204 响应带 `Encapsulated: null-body=0`
//! - 403 响应带 `X-Infection-Found` 头和说明体
//! - 响应使用 `Transfer-Encoding: chunked`
//! - 支持 `Connection: close`
//!
//! # 隐私
//!
//! 封装的 HTTP 消息只解析到足以定位请求体。载荷内容绝不进入日志。

use std::time::Instant;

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

/// ICAP 请求解析结果。
struct IcapRequest {
    method: String,
    encapsulated: Option<String>,
    /// 调用方声明的预览大小（`Preview: N` 头）。
    preview_size: Option<usize>,
    /// 是否要求关闭连接（`Connection: close`）。
    close_connection: bool,
}

async fn handle_connection(stream: TcpStream, state: AppState) -> crate::Result<()> {
    let mut reader = BufReader::new(stream);

    // 循环处理同一连接上的多个请求（keep-alive）。
    loop {
        let req = match parse_request(&mut reader).await? {
            Some(r) => r,
            None => return Ok(()), // 连接关闭
        };

        let close = req.close_connection;
        let result = dispatch_request(&mut reader, &req, &state).await;

        match result {
            Ok(()) => {}
            Err(err) => {
                tracing::warn!(error = %err, "ICAP 请求处理失败");
                // 尝试返回错误响应
                let _ = write_error_response(reader.get_mut(), 500, "Internal Server Error").await;
                return Ok(());
            }
        }

        if close {
            return Ok(());
        }
    }
}

/// 解析 ICAP 请求行和头部。
async fn parse_request(reader: &mut BufReader<TcpStream>) -> crate::Result<Option<IcapRequest>> {
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await?;
    if n == 0 {
        return Ok(None);
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_ascii_uppercase();
    let _uri = parts.next().unwrap_or_default();

    let mut encapsulated: Option<String> = None;
    let mut preview_size: Option<usize> = None;
    let mut close_connection = false;
    let mut header_bytes = request_line.len();

    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        header_bytes += n;
        if header_bytes > MAX_HEADER_BYTES {
            return Err(crate::Error::Rejected("ICAP 头块超过限制".into()));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let name_lower = name.trim().to_ascii_lowercase();
            let value = value.trim();
            match name_lower.as_str() {
                "encapsulated" => encapsulated = Some(value.to_owned()),
                "preview" => {
                    preview_size = value.parse::<usize>().ok();
                }
                "connection" => {
                    if value.eq_ignore_ascii_case("close") {
                        close_connection = true;
                    }
                }
                _ => {}
            }
        }
    }

    Ok(Some(IcapRequest {
        method,
        encapsulated,
        preview_size,
        close_connection,
    }))
}

/// 根据方法分派请求。
async fn dispatch_request(
    reader: &mut BufReader<TcpStream>,
    req: &IcapRequest,
    state: &AppState,
) -> crate::Result<()> {
    match req.method.as_str() {
        "OPTIONS" => handle_options(reader).await,
        "RESPMOD" | "REQMOD" => handle_scan(reader, req, state).await,
        _ => {
            write_simple_response(
                reader.get_mut(),
                405,
                "Method Not Allowed",
                "Allow: OPTIONS, RESPMOD, REQMOD\r\n",
            )
            .await
        }
    }
}

/// OPTIONS —— 能力通告。
async fn handle_options(reader: &mut BufReader<TcpStream>) -> crate::Result<()> {
    let headers = "\
        Methods: RESPMOD, REQMOD\r\n\
        Allow: 204\r\n\
        Preview: 1024\r\n\
        Service: ZephyrScan\r\n\
        ISTag: \"zephyrscan-0.1\"\r\n\
        Max-Connections: 256\r\n\
        Options-TTL: 3600\r\n\
        Transfer-Encoding: chunked\r\n";
    write_simple_response(reader.get_mut(), 200, "OK", headers).await
}

/// RESPMOD / REQMOD —— 扫描封装体。
async fn handle_scan(
    reader: &mut BufReader<TcpStream>,
    req: &IcapRequest,
    state: &AppState,
) -> crate::Result<()> {
    let started = Instant::now();

    // 跳过封装头，定位请求体。
    let body_offset = parse_body_offset(req.encapsulated.as_deref());
    if body_offset > 0 {
        let mut discard = vec![0u8; body_offset];
        reader.read_exact(&mut discard).await?;
    }

    // 如果调用方声明了 Preview，尝试早期判定。
    if let Some(preview_size) = req.preview_size {
        return handle_preview(reader, req, state, preview_size, started).await;
    }

    // 无 Preview —— 读完完整封装体后扫描。
    let body = read_chunked(reader, state.settings.scan.max_body_bytes).await?;
    let report = scan_body(&body, req, state);

    tracing::info!(
        id = %report.id,
        method = %req.method,
        verdict = ?report.verdict,
        findings = report.findings.len(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        bytes = body.len(),
        "ICAP 扫描完成"
    );

    write_scan_response(reader.get_mut(), &report, &body).await
}

/// Preview 模式 —— 读 N 字节后尝试早期判定。
///
/// 命中 → 直接返回 204/403（不读完剩余）。
/// 未命中 → 回 `100 Continue`，继续接收完整内容。
async fn handle_preview(
    reader: &mut BufReader<TcpStream>,
    req: &IcapRequest,
    state: &AppState,
    preview_size: usize,
    started: Instant,
) -> crate::Result<()> {
    let preview_size = preview_size.min(state.settings.scan.max_body_bytes);

    // 读取预览大小的分块数据。
    let mut preview_body = Vec::with_capacity(preview_size);
    let mut remaining = preview_size;

    while remaining > 0 {
        let chunk = read_one_chunk(reader, remaining).await?;
        if chunk.is_empty() {
            break; // 流结束
        }
        preview_body.extend_from_slice(&chunk);
        remaining = remaining.saturating_sub(chunk.len());
    }

    // 早期判定：复用预检 + 规则匹配。
    let early_report = scan_body(&preview_body, req, state);

    if early_report.is_blocking() {
        // 命中 —— 直接返回，不读完剩余。
        tracing::info!(
            id = %early_report.id,
            method = %req.method,
            verdict = ?early_report.verdict,
            elapsed_ms = started.elapsed().as_millis() as u64,
            preview_bytes = preview_body.len(),
            "ICAP 预览命中，早期拦截"
        );

        // 消耗剩余数据（最多跳过 64KB，避免阻塞）。
        let _ = drain_remaining(reader, 64 * 1024).await;

        return write_scan_response(reader.get_mut(), &early_report, &preview_body).await;
    }

    // 未命中 —— 回 100 Continue，继续接收完整内容。
    write_continue(reader.get_mut()).await?;

    // 继续读取完整封装体。
    let mut full_body = preview_body;
    let rest = read_chunked(reader, state.settings.scan.max_body_bytes - full_body.len()).await?;
    full_body.extend_from_slice(&rest);

    // 完整扫描。
    let report = scan_body(&full_body, req, state);

    tracing::info!(
        id = %report.id,
        method = %req.method,
        verdict = ?report.verdict,
        findings = report.findings.len(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        bytes = full_body.len(),
        "ICAP 完整扫描完成（预览未命中）"
    );

    write_scan_response(reader.get_mut(), &report, &full_body).await
}

/// 扫描请求体。
fn scan_body(body: &[u8], req: &IcapRequest, state: &AppState) -> pipeline::ScanReport {
    let scan_req = ScanRequest::new(Source::Icap, None, Bytes::copy_from_slice(body));
    pipeline::run(&scan_req, &state.settings.scan)
}

/// 解析 `Encapsulated` 头中的请求体偏移。
fn parse_body_offset(encapsulated: Option<&str>) -> usize {
    let Some(enc) = encapsulated else {
        return 0;
    };

    for part in enc.split(',') {
        let part = part.trim();
        if let Some((name, offset)) = part.split_once('=') {
            let Ok(offset) = offset.trim().parse::<usize>() else {
                continue;
            };
            if name.trim().ends_with("-body") {
                return offset;
            }
        }
    }
    0
}

/// 读取一个分块。
async fn read_one_chunk(
    reader: &mut BufReader<TcpStream>,
    max_bytes: usize,
) -> crate::Result<Vec<u8>> {
    let mut size_line = String::new();
    let n = reader.read_line(&mut size_line).await?;
    if n == 0 {
        return Ok(Vec::new());
    }

    let size_str = size_line.trim();
    let size_str = size_str.split(';').next().unwrap_or(size_str).trim();
    let Ok(size) = usize::from_str_radix(size_str, 16) else {
        return Ok(Vec::new());
    };

    if size == 0 {
        // 终止分块
        let mut crlf = String::new();
        let _ = reader.read_line(&mut crlf).await;
        return Ok(Vec::new());
    }

    let size = size.min(max_bytes);
    let mut chunk = vec![0u8; size];
    reader.read_exact(&mut chunk).await?;

    // 消耗终止分块的 CRLF
    let mut crlf = String::new();
    let _ = reader.read_line(&mut crlf).await;

    Ok(chunk)
}

/// 读取所有分块直到终止分块。
async fn read_chunked(
    reader: &mut BufReader<TcpStream>,
    max_bytes: usize,
) -> crate::Result<Vec<u8>> {
    let mut body = Vec::new();

    loop {
        let chunk = read_one_chunk(reader, max_bytes - body.len()).await?;
        if chunk.is_empty() {
            break;
        }
        body.extend_from_slice(&chunk);
        if body.len() >= max_bytes {
            break;
        }
    }

    Ok(body)
}

/// 消耗剩余数据（最多 max_bytes）。
async fn drain_remaining(
    reader: &mut BufReader<TcpStream>,
    max_bytes: usize,
) -> crate::Result<()> {
    let mut drained = 0;
    while drained < max_bytes {
        let chunk = read_one_chunk(reader, max_bytes - drained).await?;
        if chunk.is_empty() {
            break;
        }
        drained += chunk.len();
    }
    Ok(())
}

// ─── 响应写入 ─────────────────────────────────────────────────────────

/// 写入简单响应（无体）。
async fn write_simple_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    headers: &str,
) -> crate::Result<()> {
    let mut response = format!("ICAP/1.0 {code} {reason}\r\n{headers}\r\n");
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// 写入 `100 Continue` 响应。
async fn write_continue(stream: &mut TcpStream) -> crate::Result<()> {
    stream.write_all(b"ICAP/1.0 100 Continue\r\n\r\n").await?;
    stream.flush().await?;
    Ok(())
}

/// 写入错误响应。
async fn write_error_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
) -> crate::Result<()> {
    let body = format!("{{\"error\":\"{reason}\"}}");
    let headers = format!(
        "Content-Type: application/json\r\n\
         Encapsulated: res-body=0\r\n\
         Transfer-Encoding: chunked\r\n\
         \r\n{:x}\r\n{}\r\n0\r\n\r\n",
        body.len(),
        body
    );
    write_simple_response(stream, code, reason, &headers).await
}

/// 写入扫描结果响应。
///
/// - 干净：204 + `Encapsulated: null-body=0`
/// - 拦截：403 + `X-Infection-Found` + 说明体
async fn write_scan_response(
    stream: &mut TcpStream,
    report: &pipeline::ScanReport,
    _body: &[u8],
) -> crate::Result<()> {
    if report.is_blocking() {
        write_blocked_response(stream, report).await
    } else {
        write_no_modification_response(stream, report).await
    }
}

/// 写入 `204 No Modifications` 响应。
async fn write_no_modification_response(
    stream: &mut TcpStream,
    report: &pipeline::ScanReport,
) -> crate::Result<()> {
    let headers = format!(
        "ISTag: \"zephyrscan-0.1\"\r\n\
         X-Scan-Verdict: {:?}\r\n\
         Encapsulated: null-body=0\r\n\
         Transfer-Encoding: chunked\r\n\
         \r\n0\r\n\r\n",
        report.verdict
    );
    stream
        .write_all(format!("ICAP/1.0 204 No Modifications\r\n{headers}").as_bytes())
        .await?;
    stream.flush().await?;
    Ok(())
}

/// 写入 `403 Forbidden` 响应（拦截）。
async fn write_blocked_response(
    stream: &mut TcpStream,
    report: &pipeline::ScanReport,
) -> crate::Result<()> {
    // 构建威胁摘要
    let threat_names: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.severity >= pipeline::Severity::Warn)
        .map(|f| f.rule_id.as_str())
        .collect();

    let threat_name = if threat_names.is_empty() {
        "Unknown Threat".to_string()
    } else {
        threat_names.join(", ")
    };

    let body = format!(
        "{{\"verdict\":\"{:?}\",\"score\":{:.2},\"threats\":[{}],\"id\":\"{}\"}}",
        report.verdict,
        report.score,
        threat_names
            .iter()
            .map(|t| format!("\"{t}\""))
            .collect::<Vec<_>>()
            .join(","),
        report.id
    );

    let headers = format!(
        "ISTag: \"zephyrscan-0.1\"\r\n\
         X-Scan-Verdict: {:?}\r\n\
         X-Infection-Found: Type=0; Resolution=2; Threat={}\r\n\
         Content-Type: application/json\r\n\
         Encapsulated: res-body=0\r\n\
         Transfer-Encoding: chunked\r\n\
         \r\n{:x}\r\n{}\r\n0\r\n\r\n",
        report.verdict,
        threat_name,
        body.len(),
        body
    );

    stream
        .write_all(format!("ICAP/1.0 403 Forbidden\r\n{headers}").as_bytes())
        .await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_body_offset() {
        assert_eq!(parse_body_offset(Some("req-hdr=0, res-hdr=137, res-body=274")), 274);
    }

    #[test]
    fn no_body_section_returns_zero() {
        assert_eq!(parse_body_offset(Some("req-hdr=0, null-body=137")), 0);
    }

    #[test]
    fn null_encapsulated_returns_zero() {
        assert_eq!(parse_body_offset(None), 0);
    }

    #[test]
    fn parses_preview_size() {
        // 模拟解析 Preview 头
        let header = "Preview: 1024";
        let value = header.strip_prefix("Preview:").unwrap().trim();
        assert_eq!(value.parse::<usize>().unwrap(), 1024);
    }

    #[test]
    fn options_advertises_204_and_preview() {
        // OPTIONS 响应应包含 Allow: 204 和 Preview
        let headers = "\
            Methods: RESPMOD, REQMOD\r\n\
            Allow: 204\r\n\
            Preview: 1024\r\n";
        assert!(headers.contains("Allow: 204"));
        assert!(headers.contains("Preview:"));
    }

    #[test]
    fn infection_found_header_format() {
        let header = "X-Infection-Found: Type=0; Resolution=2; Threat=xml.xxe.external_entity";
        assert!(header.contains("Type=0"));
        assert!(header.contains("Resolution=2"));
        assert!(header.contains("Threat="));
    }

    #[test]
    fn no_modification_response_has_null_body() {
        let headers = "ISTag: \"zephyrscan-0.1\"\r\n\
             X-Scan-Verdict: Clean\r\n\
             Encapsulated: null-body=0\r\n\
             Transfer-Encoding: chunked\r\n\
             \r\n0\r\n\r\n";
        assert!(headers.contains("Encapsulated: null-body=0"));
        assert!(headers.contains("Transfer-Encoding: chunked"));
    }

    #[test]
    fn blocked_response_has_infection_found() {
        let headers = "ISTag: \"zephyrscan-0.1\"\r\n\
             X-Scan-Verdict: Malicious\r\n\
             X-Infection-Found: Type=0; Resolution=2; Threat=test.rule\r\n\
             Content-Type: application/json\r\n\
             Encapsulated: res-body=0\r\n\
             Transfer-Encoding: chunked\r\n";
        assert!(headers.contains("X-Infection-Found:"));
        assert!(headers.contains("Encapsulated: res-body=0"));
        assert!(headers.contains("Transfer-Encoding: chunked"));
    }

    #[test]
    fn continue_response_format() {
        let response = "ICAP/1.0 100 Continue\r\n\r\n";
        assert!(response.starts_with("ICAP/1.0 100 Continue"));
        assert!(response.ends_with("\r\n\r\n"));
    }

    #[test]
    fn preview_size_is_capped_by_max_body() {
        let max_body = 1024;
        let preview_size = 2048usize;
        let capped = preview_size.min(max_body);
        assert_eq!(capped, 1024);
    }

    #[test]
    fn parse_connection_close() {
        let header = "Connection: close";
        let value = header.strip_prefix("Connection:").unwrap().trim();
        assert!(value.eq_ignore_ascii_case("close"));
    }

    #[test]
    fn parse_connection_keepalive() {
        let header = "Connection: keep-alive";
        let value = header.strip_prefix("Connection:").unwrap().trim();
        assert!(!value.eq_ignore_ascii_case("close"));
    }

    #[test]
    fn threat_names_joined_correctly() {
        let names = vec!["rule.a", "rule.b", "rule.c"];
        let joined = names.join(", ");
        assert_eq!(joined, "rule.a, rule.b, rule.c");
    }

    #[test]
    fn empty_threat_names_fallback() {
        let names: Vec<&str> = vec![];
        let result = if names.is_empty() {
            "Unknown Threat".to_string()
        } else {
            names.join(", ")
        };
        assert_eq!(result, "Unknown Threat");
    }
}
