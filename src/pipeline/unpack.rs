//! Stage 2b — Archive unpacking (ZIP/TAR/GZIP).
//!
//! Fail-closed policy for undecidable containers (P0-4): an archive that
//! cannot be opened, an entry that cannot be read, and a decompression error
//! are all `Severity::Critical`, matching the existing treatment of
//! encrypted ZIP entries. "Could not look inside" is not "looks clean" — a
//! corrupt *or encrypted* 7z/TAR/GZIP must block just like an encrypted ZIP
//! entry does. (7z has no explicit encryption probe here: with an empty
//! password, encrypted content or an encrypted header fails decompression
//! and lands on `binary.unpack_failed` → Critical.)
//!
//! Recursively extracts archive entries in memory. Each extracted entry is
//! returned as a separate payload for further analysis. Never writes to disk.
//!
//! # Safety limits
//!
//! All limits are enforced per the configuration:
//!
//! | Limit | Config key | Default |
//! |---|---|---|
//! | Max recursion depth | `binary_unpack_max_depth` | 3 |
//! | Max total decompressed bytes | `binary_unpack_max_total_bytes` | 64 MB |
//! | Max single entry bytes | `binary_unpack_max_entry_bytes` | 16 MB |
//! | Max entries per archive | `binary_unpack_max_entries` | 1000 |
//! | Max compression ratio | `binary_unpack_max_compression_ratio` | 100:1 |
//!
//! Exceeding any limit produces a `Critical` finding (fail-closed).
//!
//! # Encrypted entries
//!
//! Encrypted archive entries are detected and reported as `Critical` findings.
//! They are never skipped — fail-closed.

use std::io::Read;

use crate::config::ScanConfig;
use crate::pipeline::{Engine, Finding, Severity};

/// A single extracted archive entry.
#[derive(Debug)]
pub struct ExtractedEntry {
    /// Entry path within the archive (for logging/diagnostics).
    pub path: String,
    /// Decompressed content.
    pub data: Vec<u8>,
    /// Compressed size (for ratio calculation).
    pub compressed_size: usize,
}

/// Result of unpacking an archive.
#[derive(Debug)]
pub struct UnpackResult {
    /// Successfully extracted entries.
    pub entries: Vec<ExtractedEntry>,
    /// Findings raised during unpacking (limits exceeded, encrypted entries, etc.).
    pub findings: Vec<Finding>,
    /// Total decompressed bytes accounted against the budget. Exposed so
    /// callers (and the fuzz targets, which assert it never exceeds the
    /// configured cap) can verify the accounting rather than trust it.
    pub total_decompressed: usize,
}

/// Unpack a ZIP archive in memory.
pub fn unpack_zip(data: &[u8], cfg: &ScanConfig) -> UnpackResult {
    let entries = Vec::new();
    let mut findings = Vec::new();
    let total_decompressed: usize = 0;

    let reader = std::io::Cursor::new(data);
    let mut archive = match zip::ZipArchive::new(reader) {
        Ok(a) => a,
        Err(e) => {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.unpack_failed",
                Severity::Critical,
                format!("ZIP archive could not be opened: {e}"),
            ));
            return UnpackResult {
                entries,
                findings,
                total_decompressed,
            };
        }
    };

    let entry_count = archive.len();
    if entry_count > cfg.binary_unpack_max_entries {
        findings.push(Finding::new(
            Engine::Parser,
            "binary.entry_count_exceeded",
            Severity::Critical,
            format!(
                "ZIP archive contains {} entries, exceeding limit {}",
                entry_count, cfg.binary_unpack_max_entries
            ),
        ));
        return UnpackResult {
            entries,
            findings,
            total_decompressed,
        };
    }

    let result = unpack_zip_entries(&mut archive, cfg);
    findings.extend(result.findings);
    UnpackResult {
        entries: result.entries,
        findings,
        total_decompressed: result.total_decompressed,
    }
}

/// Walk a successfully opened ZIP archive and extract its entries (shared by
/// [`unpack_zip`] and the SFX path [`unpack_zip_at`]).
fn unpack_zip_entries(
    archive: &mut zip::ZipArchive<std::io::Cursor<&[u8]>>,
    cfg: &ScanConfig,
) -> UnpackResult {
    let mut entries = Vec::new();
    let mut findings = Vec::new();
    let mut total_decompressed: usize = 0;
    let entry_count = archive.len();

    for i in 0..entry_count {
        let mut file = match archive.by_index(i) {
            Ok(f) => f,
            Err(e) => {
                findings.push(Finding::new(
                    Engine::Parser,
                    "binary.entry_read_failed",
                    Severity::Critical,
                    format!("ZIP entry {i} could not be read: {e}"),
                ));
                continue;
            }
        };

        // zip 9: name() returns Result (entry names may be invalid UTF-8).
        // An undecodable name keeps the entry scannable under a stable label.
        let path = file
            .name()
            .map(|n| n.to_string())
            .unwrap_or_else(|_| format!("<entry-{i}>"));
        let compressed_size = file.compressed_size() as usize;

        // Skip directories.
        if path.ends_with('/') {
            continue;
        }

        // Check for encrypted entries (fail-closed).
        if file.encrypted() {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.encrypted_entry",
                Severity::Critical,
                format!("ZIP entry '{path}' is encrypted (fail-closed)"),
            ));
            continue;
        }

        // Check declared uncompressed size.
        let declared_size = file.size() as usize;
        if declared_size > cfg.binary_unpack_max_entry_bytes {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.entry_size_exceeded",
                Severity::Critical,
                format!(
                    "ZIP entry '{path}' declared size {} exceeds limit {}",
                    declared_size, cfg.binary_unpack_max_entry_bytes
                ),
            ));
            continue;
        }

        // Check compression ratio.
        if compressed_size > 0 {
            let ratio = declared_size as f64 / compressed_size as f64;
            if ratio > cfg.binary_unpack_max_compression_ratio {
                findings.push(Finding::new(
                    Engine::Parser,
                    "binary.compression_ratio_exceeded",
                    Severity::Critical,
                    format!(
                        "ZIP entry '{path}' compression ratio {ratio:.1}:1 exceeds limit {:.1}:1 (possible decompression bomb)",
                        cfg.binary_unpack_max_compression_ratio
                    ),
                ));
                continue;
            }
        }

        // Read with size limit.
        let mut buf = Vec::with_capacity(declared_size.min(cfg.binary_unpack_max_entry_bytes));
        let mut limited = file
            .by_ref()
            .take(cfg.binary_unpack_max_entry_bytes as u64 + 1);
        if let Err(e) = limited.read_to_end(&mut buf) {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.entry_read_failed",
                Severity::Critical,
                format!("ZIP entry '{path}' read error: {e}"),
            ));
            continue;
        }

        // Actual size check (declared sizes can lie).
        if buf.len() > cfg.binary_unpack_max_entry_bytes {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.entry_size_exceeded",
                Severity::Critical,
                format!(
                    "ZIP entry '{path}' actual size {} exceeds limit {}",
                    buf.len(),
                    cfg.binary_unpack_max_entry_bytes
                ),
            ));
            continue;
        }

        // Check total decompressed size.
        total_decompressed += buf.len();
        if total_decompressed > cfg.binary_unpack_max_total_bytes {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.total_size_exceeded",
                Severity::Critical,
                format!(
                    "ZIP total decompressed size {} exceeds limit {}",
                    total_decompressed, cfg.binary_unpack_max_total_bytes
                ),
            ));
            break;
        }

        // Check actual compression ratio.
        if compressed_size > 0 {
            let ratio = buf.len() as f64 / compressed_size as f64;
            if ratio > cfg.binary_unpack_max_compression_ratio {
                findings.push(Finding::new(
                    Engine::Parser,
                    "binary.compression_ratio_exceeded",
                    Severity::Critical,
                    format!(
                        "ZIP entry '{path}' actual compression ratio {ratio:.1}:1 exceeds limit {:.1}:1",
                        cfg.binary_unpack_max_compression_ratio
                    ),
                ));
                continue;
            }
        }

        entries.push(ExtractedEntry {
            path,
            data: buf,
            compressed_size,
        });
    }

    UnpackResult {
        entries,
        findings,
        total_decompressed,
    }
}

/// Unpack a TAR archive in memory.
pub fn unpack_tar(data: &[u8], cfg: &ScanConfig) -> UnpackResult {
    let mut entries = Vec::new();
    let mut findings = Vec::new();
    let mut total_decompressed: usize = 0;

    let mut archive = tar::Archive::new(data);
    let tar_entries = match archive.entries() {
        Ok(e) => e,
        Err(e) => {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.unpack_failed",
                Severity::Critical,
                format!("TAR archive could not be read: {e}"),
            ));
            return UnpackResult {
                entries,
                findings,
                total_decompressed,
            };
        }
    };

    let mut entry_count = 0;

    for entry_result in tar_entries {
        let mut entry = match entry_result {
            Ok(e) => e,
            Err(e) => {
                findings.push(Finding::new(
                    Engine::Parser,
                    "binary.entry_read_failed",
                    Severity::Critical,
                    format!("TAR entry read error: {e}"),
                ));
                continue;
            }
        };

        let path = entry
            .path()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "<unknown>".to_string());

        // Skip directories.
        if entry.header().entry_type().is_dir() {
            continue;
        }

        entry_count += 1;
        if entry_count > cfg.binary_unpack_max_entries {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.entry_count_exceeded",
                Severity::Critical,
                format!(
                    "TAR archive contains more than {} entries",
                    cfg.binary_unpack_max_entries
                ),
            ));
            break;
        }

        let declared_size = entry.size() as usize;
        if declared_size > cfg.binary_unpack_max_entry_bytes {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.entry_size_exceeded",
                Severity::Critical,
                format!(
                    "TAR entry '{path}' size {} exceeds limit {}",
                    declared_size, cfg.binary_unpack_max_entry_bytes
                ),
            ));
            continue;
        }

        let mut buf = Vec::with_capacity(declared_size.min(cfg.binary_unpack_max_entry_bytes));
        let mut limited = entry
            .by_ref()
            .take(cfg.binary_unpack_max_entry_bytes as u64 + 1);
        if let Err(e) = limited.read_to_end(&mut buf) {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.entry_read_failed",
                Severity::Critical,
                format!("TAR entry '{path}' read error: {e}"),
            ));
            continue;
        }

        if buf.len() > cfg.binary_unpack_max_entry_bytes {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.entry_size_exceeded",
                Severity::Critical,
                format!(
                    "TAR entry '{path}' actual size {} exceeds limit {}",
                    buf.len(),
                    cfg.binary_unpack_max_entry_bytes
                ),
            ));
            continue;
        }

        total_decompressed += buf.len();
        if total_decompressed > cfg.binary_unpack_max_total_bytes {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.total_size_exceeded",
                Severity::Critical,
                format!(
                    "TAR total decompressed size {} exceeds limit {}",
                    total_decompressed, cfg.binary_unpack_max_total_bytes
                ),
            ));
            break;
        }

        entries.push(ExtractedEntry {
            path,
            data: buf,
            compressed_size: declared_size, // TAR doesn't compress per-entry
        });
    }

    UnpackResult {
        entries,
        findings,
        total_decompressed,
    }
}

/// Decompress GZIP data in memory.
pub fn unpack_gzip(data: &[u8], cfg: &ScanConfig) -> UnpackResult {
    let mut entries = Vec::new();
    let mut findings = Vec::new();

    // MultiGzDecoder (P2-3): concatenated gzip members (`cat a.gz b.gz`)
    // are one file to the RFC — the single-member decoder silently dropped
    // everything after the first member, a hiding place for payloads.
    let mut decoder = flate2::read::MultiGzDecoder::new(data);
    let mut buf = Vec::new();
    let mut limited = decoder
        .by_ref()
        .take(cfg.binary_unpack_max_total_bytes as u64 + 1);

    if let Err(e) = limited.read_to_end(&mut buf) {
        findings.push(Finding::new(
            Engine::Parser,
            "binary.unpack_failed",
            Severity::Critical,
            format!("GZIP decompression failed: {e}"),
        ));
        return UnpackResult {
            entries,
            findings,
            total_decompressed: 0,
        };
    }

    if buf.len() > cfg.binary_unpack_max_total_bytes {
        findings.push(Finding::new(
            Engine::Parser,
            "binary.total_size_exceeded",
            Severity::Critical,
            format!(
                "GZIP decompressed size {} exceeds limit {}",
                buf.len(),
                cfg.binary_unpack_max_total_bytes
            ),
        ));
        return UnpackResult {
            entries,
            findings,
            total_decompressed: buf.len(),
        };
    }

    // Check compression ratio.
    if !data.is_empty() {
        let ratio = buf.len() as f64 / data.len() as f64;
        if ratio > cfg.binary_unpack_max_compression_ratio {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.compression_ratio_exceeded",
                Severity::Critical,
                format!(
                    "GZIP compression ratio {ratio:.1}:1 exceeds limit {:.1}:1 (possible decompression bomb)",
                    cfg.binary_unpack_max_compression_ratio
                ),
            ));
            return UnpackResult {
                entries,
                findings,
                total_decompressed: buf.len(),
            };
        }
    }

    let total_decompressed = buf.len();
    entries.push(ExtractedEntry {
        path: "gzip-content".to_string(),
        data: buf,
        compressed_size: data.len(),
    });

    UnpackResult {
        entries,
        findings,
        total_decompressed,
    }
}

/// Locate a ZIP local-file-header signature (`PK\x03\x04`) at a NON-ZERO
/// offset — the layout of a self-extracting archive: a PE stub with the ZIP
/// appended (P2-2). The first signature found is returned; `None` when the
/// payload starts with one (that is a plain ZIP, handled elsewhere) or has
/// none.
pub fn find_sfx_zip_offset(body: &[u8]) -> Option<usize> {
    if body.len() < 4 {
        return None;
    }
    body[1..]
        .windows(4)
        .position(|w| w == [0x50, 0x4B, 0x03, 0x04])
        .map(|i| i + 1)
}

/// Unpack a ZIP that starts at `offset` inside a larger payload (SFX).
///
/// Unlike [`unpack_zip`], an archive that fails to OPEN returns `None`
/// instead of a finding: a PE body containing the signature bytes by
/// coincidence is not an archive, and treating it as a failed unpack would
/// block executables that merely embed those four bytes.
pub fn unpack_zip_at(body: &[u8], offset: usize, cfg: &ScanConfig) -> Option<UnpackResult> {
    let reader = std::io::Cursor::new(&body[offset..]);
    let mut archive = match zip::ZipArchive::new(reader) {
        Ok(a) => a,
        Err(_) => return None, // Not actually a ZIP — a coincidental signature.
    };
    let entry_count = archive.len();
    if entry_count > cfg.binary_unpack_max_entries {
        return Some(UnpackResult {
            entries: Vec::new(),
            findings: vec![Finding::new(
                Engine::Parser,
                "binary.entry_count_exceeded",
                Severity::Critical,
                format!(
                    "SFX archive contains {} entries, exceeding limit {}",
                    entry_count, cfg.binary_unpack_max_entries
                ),
            )],
            total_decompressed: 0,
        });
    }
    Some(unpack_zip_entries(&mut archive, cfg))
}

/// Unpack a 7z archive in memory.
///
/// Uses `sevenz-rust2` for pure-Rust 7z/LZMA/LZMA2 decoding. Encrypted
/// content is fail-closed: with an empty password, an encrypted entry or an
/// encrypted header fails decompression and is reported as a Critical
/// `binary.unpack_failed` finding.
pub fn unpack_7z(data: &[u8], cfg: &ScanConfig) -> UnpackResult {
    let mut entries = Vec::new();
    let mut findings = Vec::new();
    let mut total_decompressed: usize = 0;

    let reader = std::io::Cursor::new(data);
    let mut entry_count = 0usize;

    // P3-6: the destination path is never written to (the extract fn
    // captures every byte in memory); NUL keeps that honest on every
    // platform instead of depending on a POSIX-only path.
    let result = sevenz_rust2::decompress_with_extract_fn(
        reader,
        std::path::Path::new(""),
        |entry, reader, _dest| {
            let path = entry.name().to_string();

            // Skip directories.
            if entry.is_directory() {
                return Ok(true);
            }

            entry_count += 1;
            if entry_count > cfg.binary_unpack_max_entries {
                findings.push(Finding::new(
                    Engine::Parser,
                    "binary.entry_count_exceeded",
                    Severity::Critical,
                    format!(
                        "7z archive contains more than {} entries",
                        cfg.binary_unpack_max_entries
                    ),
                ));
                return Ok(false); // Stop processing.
            }

            let declared_size = entry.size() as usize;
            if declared_size > cfg.binary_unpack_max_entry_bytes {
                findings.push(Finding::new(
                    Engine::Parser,
                    "binary.entry_size_exceeded",
                    Severity::Critical,
                    format!(
                        "7z entry '{path}' size {} exceeds limit {}",
                        declared_size, cfg.binary_unpack_max_entry_bytes
                    ),
                ));
                return Ok(true); // Continue to next entry.
            }

            // Read with size limit.
            let mut buf = Vec::with_capacity(declared_size.min(cfg.binary_unpack_max_entry_bytes));
            let mut limited = reader.take(cfg.binary_unpack_max_entry_bytes as u64 + 1);
            match limited.read_to_end(&mut buf) {
                Ok(_) => {}
                Err(e) => {
                    findings.push(Finding::new(
                        Engine::Parser,
                        "binary.entry_read_failed",
                        Severity::Critical,
                        format!("7z entry '{path}' read error: {e}"),
                    ));
                    return Ok(true);
                }
            }

            // Actual size check.
            if buf.len() > cfg.binary_unpack_max_entry_bytes {
                findings.push(Finding::new(
                    Engine::Parser,
                    "binary.entry_size_exceeded",
                    Severity::Critical,
                    format!(
                        "7z entry '{path}' actual size {} exceeds limit {}",
                        buf.len(),
                        cfg.binary_unpack_max_entry_bytes
                    ),
                ));
                return Ok(true);
            }

            // Check total decompressed size.
            total_decompressed += buf.len();
            if total_decompressed > cfg.binary_unpack_max_total_bytes {
                findings.push(Finding::new(
                    Engine::Parser,
                    "binary.total_size_exceeded",
                    Severity::Critical,
                    format!(
                        "7z total decompressed size {} exceeds limit {}",
                        total_decompressed, cfg.binary_unpack_max_total_bytes
                    ),
                ));
                return Ok(false); // Stop processing.
            }

            entries.push(ExtractedEntry {
                path,
                data: buf,
                compressed_size: declared_size,
            });

            Ok(true) // Continue processing.
        },
    );

    if let Err(e) = result {
        findings.push(Finding::new(
            Engine::Parser,
            "binary.unpack_failed",
            Severity::Critical,
            format!("7z decompression error: {e}"),
        ));
    }

    UnpackResult {
        entries,
        findings,
        total_decompressed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ScanConfig {
        ScanConfig {
            binary_enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn unpacks_valid_zip() {
        // Create a minimal valid ZIP with one entry.
        let mut buf = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let options = zip::write::SimpleFileOptions::default();
            writer.start_file("test.txt", options).unwrap();
            std::io::Write::write_all(&mut writer, b"hello").unwrap();
            writer.finish().unwrap();
        }

        let result = unpack_zip(&buf, &cfg());
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.entries[0].path, "test.txt");
        assert_eq!(result.entries[0].data, b"hello");
    }

    #[test]
    fn rejects_oversized_entry() {
        let mut buf = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let options = zip::write::SimpleFileOptions::default();
            writer.start_file("big.bin", options).unwrap();
            let data = vec![0u8; 1024];
            std::io::Write::write_all(&mut writer, &data).unwrap();
            writer.finish().unwrap();
        }

        let cfg = ScanConfig {
            binary_unpack_max_entry_bytes: 100,
            ..cfg()
        };
        let result = unpack_zip(&buf, &cfg);
        assert!(result
            .findings
            .iter()
            .any(|f| f.rule_id == "binary.entry_size_exceeded"));
    }

    #[test]
    fn unpacks_gzip() {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(b"hello world").unwrap();
        let compressed = encoder.finish().unwrap();

        let result = unpack_gzip(&compressed, &cfg());
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.entries[0].data, b"hello world");
    }

    #[test]
    fn rejects_gzip_bomb() {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let data = vec![0u8; 10_000];
        encoder.write_all(&data).unwrap();
        let compressed = encoder.finish().unwrap();

        let cfg = ScanConfig {
            binary_unpack_max_total_bytes: 100,
            ..cfg()
        };
        let result = unpack_gzip(&compressed, &cfg);
        assert!(result
            .findings
            .iter()
            .any(|f| f.rule_id == "binary.total_size_exceeded"));
    }

    /// Boundary/negative (P0-4): an undecidable container is CRITICAL, not a
    /// Warn — "could not open" must fuse to Malicious/Block, never
    /// Suspicious/Monitor (which forwards).
    #[test]
    fn rejects_bad_zip() {
        let result = unpack_zip(b"not a zip", &cfg());
        let finding = result
            .findings
            .iter()
            .find(|f| f.rule_id == "binary.unpack_failed")
            .expect("corrupt zip must report unpack_failed");
        assert_eq!(finding.severity, Severity::Critical);
    }

    #[test]
    fn rejects_bad_gzip() {
        let result = unpack_gzip(b"not gzip", &cfg());
        let finding = result
            .findings
            .iter()
            .find(|f| f.rule_id == "binary.unpack_failed")
            .expect("corrupt gzip must report unpack_failed");
        assert_eq!(finding.severity, Severity::Critical);
    }

    #[test]
    fn skips_directories() {
        let mut buf = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let options = zip::write::SimpleFileOptions::default();
            writer.add_directory("dir/", options).unwrap();
            writer.start_file("dir/file.txt", options).unwrap();
            std::io::Write::write_all(&mut writer, b"content").unwrap();
            writer.finish().unwrap();
        }

        let result = unpack_zip(&buf, &cfg());
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.entries[0].path, "dir/file.txt");
    }
}
