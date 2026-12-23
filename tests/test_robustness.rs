//! 健壮性（fuzz 风格）回归测试。
//!
//! 这些测试以确定性伪随机字节与畸形输入驱动公共入口 `pipeline::run`，
//! 断言引擎**永不 panic**。这正是 fuzzing 的核心不变量（进程级崩溃即
//! 拒绝服务），可在 stable 工具链上确定性运行，作为持续回归门禁。
//!
//! 覆盖：
//! - 随机字节 × 多种 content-type
//! - 畸形结构化文档（截断/深嵌套/实体炸弹）
//! - 畸形二进制魔数（PE/ELF/PDF/ZIP/GZIP）
//! - 畸形编码载荷（base64/hex/url 边界）
//!
//! 与 `cargo-fuzz`（需 nightly）互补：本文件提供可在 CI 上稳定执行的
//! 确定性 fuzz 基线；nightly fuzz 目标见 `fuzz/`（如已安装）。

use bytes::Bytes;
use zephyr_scan::config::ScanConfig;
use zephyr_scan::pipeline::{self, ScanRequest, Source};

/// 确定性伪随机数发生器（xorshift64），避免引入 rand 依赖。
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn byte(&mut self) -> u8 {
        (self.next_u64() & 0xff) as u8
    }
    /// 生成长度为 `len` 的伪随机字节串。
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }
}

/// 扫描一段字节并断言不 panic（返回判定供断言）。
fn scan_no_panic(content_type: &str, body: Vec<u8>, cfg: &ScanConfig) -> pipeline::ScanReport {
    let r = ScanRequest::new(
        Source::Http,
        Some(content_type.to_owned()),
        Bytes::from(body),
    );
    pipeline::run(&r, cfg)
}

/// 正向：随机字节流经各种 content-type 扫描，永不 panic。
#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng::new(0x5eed_1234_5678_9abc);
    let cfg = ScanConfig::default();
    for ct in [
        "application/xml",
        "application/json",
        "application/hl7-v2",
        "application/octet-stream",
        "text/plain",
    ] {
        for len in [0usize, 1, 7, 64, 512, 4096] {
            let body = rng.bytes(len);
            let report = scan_no_panic(ct, body, &cfg);
            // Fail-closed 不变量：任何返回的报告都可安全判定。
            let _ = report.is_blocking();
            let _ = report.should_block();
        }
    }
}

/// 正向：畸形结构化文档不 panic（截断、深嵌套、实体炸弹）。
#[test]
fn malformed_structured_documents_never_panic() {
    let cfg = ScanConfig::default();
    let corpus: &[(&str, &[u8])] = &[
        ("application/xml", b"<?xml version=\"1.0\"?><root>"),
        (
            "application/xml",
            b"<!DOCTYPE x [<!ENTITY a \"&b;\"><!ENTITY b \"&a;\">]>",
        ),
        ("application/xml", b"<a><b><c><d><e><f><g>"),
        ("application/xml", b"\xff\xfe\x00\x01"),
        ("application/json", b"{\"a\": [1,2,3,"),
        ("application/json", b"[[[[[[[[[[[[[[[[[[[["),
        ("application/json", b""),
        ("application/hl7-v2", b"MSH|^~\\&|SEND"),
        ("application/hl7-v2", b"\x00\x01\x02\x03"),
    ];
    for (ct, body) in corpus {
        let report = scan_no_panic(ct, body.to_vec(), &cfg);
        let _ = report.verdict;
    }
}

/// 正向：畸形二进制魔数不 panic（PE/ELF/PDF/ZIP/GZIP 截断/损坏）。
#[test]
fn malformed_binary_headers_never_panic() {
    let cfg = ScanConfig::default();
    let corpus: Vec<Vec<u8>> = vec![
        b"MZ\x90\x00".to_vec(),                    // truncated PE
        b"\x7fELF\x02\x01\x01".to_vec(),           // truncated ELF
        b"%PDF-1.4\nstream\nnot-deflate".to_vec(), // bad PDF stream
        b"PK\x03\x04\x00\x00".to_vec(),            // truncated ZIP
        b"\x1f\x8b\x08\x00garbage".to_vec(),       // bad GZIP
        b"7z\xbc\xaf\x27\x1c\x00".to_vec(),        // truncated 7z
        vec![0xD0, 0xCF, 0x11, 0xE0],              // truncated OLE
        b"Rar!\x1a\x07\x00".to_vec(),              // truncated RAR
    ];
    for body in corpus {
        let report = scan_no_panic("application/octet-stream", body, &cfg);
        let _ = report.verdict;
    }
}

/// 正向：编码边界载荷在解码层开启时不 panic（超长/奇数/非法字符）。
#[test]
fn encoded_payloads_never_panic() {
    let cfg = ScanConfig {
        decode_enabled: true,
        decode_max_layers: 4,
        decode_max_total_bytes: 64 * 1024,
        decode_min_run: 4,
        ..Default::default()
    };
    let corpus: Vec<Vec<u8>> = vec![
        vec![b'A'; 100_000],          // long base64 run
        b"!!!not base64!!!".to_vec(), // invalid chars
        b"%ZZ%ZZ%ZZ".to_vec(),        // invalid percent
        b"abc".to_vec(),              // odd hex
        b"\x00\x01%41%42".to_vec(),   // mixed
        b"====".to_vec(),             // padding only
    ];
    for body in corpus {
        let report = scan_no_panic("application/octet-stream", body, &cfg);
        let _ = report.verdict;
    }
}

/// 边界：超大载荷（贴近但不超过上限）不 panic 且被正确处理。
#[test]
fn large_payload_is_handled() {
    let cfg = ScanConfig {
        max_body_bytes: 1 << 20, // 1 MiB
        ..Default::default()
    };
    let body = vec![b'A'; 512 * 1024];
    let report = scan_no_panic("application/octet-stream", body, &cfg);
    let _ = report.verdict;
}

/// 边界：空载荷在各种 content-type 下不 panic。
#[test]
fn empty_payload_never_panics() {
    let cfg = ScanConfig::default();
    for ct in [
        "application/xml",
        "application/json",
        "application/octet-stream",
    ] {
        let report = scan_no_panic(ct, Vec::new(), &cfg);
        let _ = report.verdict;
    }
}

/// 开关：关闭所有可选阶段后，畸形输入仍不 panic（最小路径）。
#[test]
fn all_stages_off_never_panics() {
    let cfg = ScanConfig {
        precheck_enabled: false,
        rules_enabled: false,
        heuristic_enabled: false,
        ai_enabled: false,
        binary_enabled: false,
        decode_enabled: false,
        ioc_enabled: false,
        ..Default::default()
    };
    let mut rng = Rng::new(42);
    for _ in 0..50 {
        let body = rng.bytes(128);
        let report = scan_no_panic("application/octet-stream", body, &cfg);
        let _ = report.verdict;
    }
}
