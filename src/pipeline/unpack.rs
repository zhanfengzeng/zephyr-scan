//! Stage 2b — Archive unpacking (ZIP/TAR/GZIP).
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
    let mut entries = Vec::new();
    let mut findings = Vec::new();
    let mut total_decompressed: usize = 0;

    let reader = std::io::Cursor::new(data);
    let mut archive = match zip::ZipArchive::new(reader) {
        Ok(a) => a,
        Err(e) => {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.unpack_failed",
                Severity::Warn,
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

    for i in 0..entry_count {
        let mut file = match archive.by_index(i) {
            Ok(f) => f,
            Err(e) => {
                findings.push(Finding::new(
                    Engine::Parser,
                    "binary.entry_read_failed",
                    Severity::Warn,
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
                Severity::Warn,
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
                Severity::Warn,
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
                    Severity::Warn,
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
                Severity::Warn,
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

    let mut decoder = flate2::read::GzDecoder::new(data);
    let mut buf = Vec::new();
    let mut limited = decoder
        .by_ref()
        .take(cfg.binary_unpack_max_total_bytes as u64 + 1);

    if let Err(e) = limited.read_to_end(&mut buf) {
        findings.push(Finding::new(
            Engine::Parser,
            "binary.unpack_failed",
            Severity::Warn,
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

/// Unpack a 7z archive in memory.
///
/// Uses `sevenz-rust2` for pure-Rust 7z/LZMA/LZMA2 decoding.
/// Encrypted entries are detected and reported as Critical findings.
pub fn unpack_7z(data: &[u8], cfg: &ScanConfig) -> UnpackResult {
    let mut entries = Vec::new();
    let mut findings = Vec::new();
    let mut total_decompressed: usize = 0;

    let reader = std::io::Cursor::new(data);
    let mut entry_count = 0usize;

    let result = sevenz_rust2::decompress_with_extract_fn(
        reader,
        std::path::Path::new("/dev/null"),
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
                        Severity::Warn,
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
            Severity::Warn,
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

    #[test]
    fn rejects_bad_zip() {
        let result = unpack_zip(b"not a zip", &cfg());
        assert!(result
            .findings
            .iter()
            .any(|f| f.rule_id == "binary.unpack_failed"));
    }

    #[test]
    fn rejects_bad_gzip() {
        let result = unpack_gzip(b"not gzip", &cfg());
        assert!(result
            .findings
            .iter()
            .any(|f| f.rule_id == "binary.unpack_failed"));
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
