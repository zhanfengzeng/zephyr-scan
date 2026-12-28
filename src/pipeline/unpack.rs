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
//! returned as a separate payload for further analysis.
//!
//! # Disk use
//!
//! ZIP, TAR, GZIP and 7z are unpacked **entirely in memory and never touch the
//! disk**. That is a deliberate property of this module.
//!
//! There is exactly one exception, and it is opt-in twice over: RAR, when the
//! `rar-support` cargo feature is compiled in **and** `scan.rar_unpack_enabled`
//! is true. libunrar's C API opens archives by file path — `RAROpenArchiveDataEx`
//! carries only an `ArcName` field, and there is no memory-based open — so a
//! RAR payload must be written to a temporary file before it can be read. See
//! [`unpack_rar`] and [`ScratchFile`] for how that file is handled, and
//! `ScanConfig::rar_unpack_enabled` for why the runtime switch is separate from
//! the build feature.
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

/// A temporary file holding one untrusted payload, deleted when dropped.
///
/// # Why this type exists
///
/// Unpacking a RAR means writing the submitted bytes to disk, because
/// libunrar's C API only opens archives by path. That makes this the one place
/// in the scan path where attacker-controlled bytes reach the filesystem, so
/// the handling is deliberately explicit rather than a `std::fs::write` and a
/// delete at the end of the happy path.
///
/// # What it guarantees
///
/// * **Owner-only permissions.** The file is created 0600 on Unix, so another
///   local user cannot read a payload the gateway was asked to scan. On Windows
///   the temp directory already carries per-user ACLs.
/// * **A unique name per scan.** The name comes from a CSPRNG, not a counter or
///   a timestamp, so two concurrent scans cannot collide and an attacker cannot
///   predict the path of a file another request just created.
/// * **Deleted on drop, including on panic.** The `Drop` impl runs on every exit
///   path — an early `return`, a `?`, or unwinding — so a malformed archive that
///   panics libunrar does not leave the payload behind.
/// * **In a private directory.** Either the configured `rar_temp_dir` or the
///   system temp directory; see `ScanConfig::rar_temp_dir` for why pointing
///   this at volatile storage is worth doing.
///
/// # What it does not guarantee
///
/// A `SIGKILL` or a power loss between creation and drop still leaves the file.
/// Nothing in a userspace process can prevent that, which is why the payload is
/// written to a location the operator controls and why RAR unpacking is off
/// unless they turn it on.
#[cfg(feature = "rar-support")]
struct ScratchFile {
    path: std::path::PathBuf,
}

#[cfg(feature = "rar-support")]
impl ScratchFile {
    /// Write `data` to a fresh owner-only temp file.
    fn create(data: &[u8], dir: &std::path::Path) -> std::io::Result<Self> {
        // A CSPRNG name rather than a counter or timestamp: two concurrent
        // scans cannot collide, and the path of a file created for one request
        // is not predictable by another.
        let mut suffix = [0u8; 16];
        getrandom::fill(&mut suffix)
            .map_err(|e| std::io::Error::other(format!("no entropy: {e}")))?;
        let name: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
        let path = dir.join(format!("zephyrscan-rar-{name}.tmp"));

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        let guard = ScratchFile { path };
        // If this write fails the guard still unwinds and removes the file.
        std::io::Write::write_all(&mut file, data)?;
        std::io::Write::flush(&mut file)?;
        Ok(guard)
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

#[cfg(feature = "rar-support")]
impl Drop for ScratchFile {
    fn drop(&mut self) {
        // Best effort, and deliberately silent about failure: the file may
        // already be gone, and a scan must not fail because cleanup did.
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Unpack a RAR archive.
///
/// # Availability
///
/// Compiled only with the `rar-support` cargo feature, and it returns an empty
/// result unless `cfg.rar_unpack_enabled` is also true. Both are off by
/// default. See `ScanConfig::rar_unpack_enabled` for why the build feature and
/// the runtime switch are separate.
///
/// # Disk use
///
/// libunrar opens archives by path, so the submitted bytes are written to a
/// temporary file for the duration of this call and deleted by [`ScratchFile`]
/// on every exit path. This is the only place in this module where anything is
/// written to disk.
///
/// # Safety
///
/// Every limit the other formats enforce is enforced here — entry count,
/// per-entry size, total decompressed bytes — and the file is removed however
/// this function returns. Fail-closed like the rest of the module: an archive
/// that cannot be opened, an entry that cannot be read, an encrypted entry and
/// an exceeded limit are all `Severity::Critical`.
#[cfg(feature = "rar-support")]
pub fn unpack_rar(data: &[u8], cfg: &ScanConfig) -> UnpackResult {
    let mut entries = Vec::new();
    let mut findings = Vec::new();
    let mut total_decompressed: usize = 0;

    // The runtime switch. Without it this function does nothing, so building
    // with the feature does not by itself start writing payloads to disk.
    if !cfg.rar_unpack_enabled {
        return UnpackResult {
            entries,
            findings,
            total_decompressed,
        };
    }

    let dir = if cfg.rar_temp_dir.as_os_str().is_empty() {
        std::env::temp_dir()
    } else {
        cfg.rar_temp_dir.clone()
    };

    let scratch = match ScratchFile::create(data, &dir) {
        Ok(f) => f,
        Err(e) => {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.unpack_failed",
                Severity::Critical,
                format!("RAR archive could not be staged for unpacking: {e}"),
            ));
            return UnpackResult {
                entries,
                findings,
                total_decompressed,
            };
        }
    };

    let archive = match unrar::Archive::new(&scratch.path().to_path_buf()).open_for_processing() {
        Ok(a) => a,
        Err(e) => {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.unpack_failed",
                Severity::Critical,
                format!("RAR archive could not be opened: {e}"),
            ));
            return UnpackResult {
                entries,
                findings,
                total_decompressed,
            };
        }
    };

    let mut entry_count = 0usize;
    let mut cursor_archive = archive;

    loop {
        let header = match cursor_archive.read_header() {
            Ok(Some(h)) => h,
            Ok(None) => break, // clean end of archive
            Err(e) => {
                findings.push(Finding::new(
                    Engine::Parser,
                    "binary.entry_read_failed",
                    Severity::Critical,
                    format!("RAR header read error: {e}"),
                ));
                break;
            }
        };

        let path = header.entry().filename.to_string_lossy().to_string();
        let is_directory = header.entry().is_directory();
        let is_encrypted = header.entry().is_encrypted();
        let unpacked_size = header.entry().unpacked_size as usize;

        if is_directory {
            cursor_archive = match header.skip() {
                Ok(a) => a,
                Err(e) => {
                    findings.push(Finding::new(
                        Engine::Parser,
                        "binary.entry_read_failed",
                        Severity::Critical,
                        format!("RAR directory entry '{path}' could not be skipped: {e}"),
                    ));
                    break;
                }
            };
            continue;
        }

        entry_count += 1;
        if entry_count > cfg.binary_unpack_max_entries {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.entry_count_exceeded",
                Severity::Critical,
                format!(
                    "RAR archive contains more than {} entries",
                    cfg.binary_unpack_max_entries
                ),
            ));
            break;
        }

        // Encrypted entries are never skipped — fail-closed, exactly as for ZIP
        // and 7z. "Could not look inside" is not "looks clean".
        if is_encrypted {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.encrypted_entry",
                Severity::Critical,
                format!("RAR entry '{path}' is encrypted and cannot be inspected"),
            ));
            cursor_archive = match header.skip() {
                Ok(a) => a,
                Err(_) => break,
            };
            continue;
        }

        if unpacked_size > cfg.binary_unpack_max_entry_bytes {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.entry_size_exceeded",
                Severity::Critical,
                format!(
                    "RAR entry '{path}' size {} exceeds limit {}",
                    unpacked_size, cfg.binary_unpack_max_entry_bytes
                ),
            ));
            cursor_archive = match header.skip() {
                Ok(a) => a,
                Err(_) => break,
            };
            continue;
        }

        if total_decompressed.saturating_add(unpacked_size) > cfg.binary_unpack_max_total_bytes {
            findings.push(Finding::new(
                Engine::Parser,
                "binary.total_size_exceeded",
                Severity::Critical,
                format!(
                    "RAR total decompressed size would exceed limit {}",
                    cfg.binary_unpack_max_total_bytes
                ),
            ));
            break;
        }

        match header.read() {
            Ok((bytes, next)) => {
                cursor_archive = next;

                // The declared size can lie; the read length is authoritative.
                if bytes.len() > cfg.binary_unpack_max_entry_bytes {
                    findings.push(Finding::new(
                        Engine::Parser,
                        "binary.entry_size_exceeded",
                        Severity::Critical,
                        format!(
                            "RAR entry '{path}' actual size {} exceeds limit {}",
                            bytes.len(),
                            cfg.binary_unpack_max_entry_bytes
                        ),
                    ));
                    continue;
                }

                total_decompressed = total_decompressed.saturating_add(bytes.len());
                if total_decompressed > cfg.binary_unpack_max_total_bytes {
                    findings.push(Finding::new(
                        Engine::Parser,
                        "binary.total_size_exceeded",
                        Severity::Critical,
                        format!(
                            "RAR total decompressed size {} exceeds limit {}",
                            total_decompressed, cfg.binary_unpack_max_total_bytes
                        ),
                    ));
                    break;
                }

                entries.push(ExtractedEntry {
                    path,
                    data: bytes,
                    // RAR's FileHeader reports no packed size, so the
                    // compression ratio cannot be computed per entry as it is
                    // for ZIP. The unpacked size is what every limit here is
                    // expressed in, so the bomb guards are unaffected.
                    compressed_size: unpacked_size,
                });
            }
            Err(e) => {
                findings.push(Finding::new(
                    Engine::Parser,
                    "binary.entry_read_failed",
                    Severity::Critical,
                    format!("RAR entry '{path}' read error: {e}"),
                ));
                break;
            }
        }
    }

    // `scratch` drops here, deleting the staged payload.
    UnpackResult {
        entries,
        findings,
        total_decompressed,
    }
}

#[cfg(all(test, feature = "rar-support"))]
mod rar_fixture_tests {
    //! RAR extraction against REAL archives.
    //!
    //! The tests in the module below prove that malformed input fails closed and
    //! that the scratch file is handled correctly. None of them proves the
    //! unpacker can actually extract anything — a suite of only-negative tests
    //! passes against an unpacker that never succeeds.
    //!
    //! These do. The fixtures are real RAR archives; see
    //! `tests/test_samples/rar/README.md` for their provenance and licence.

    use super::*;

    fn rar_cfg(dir: &std::path::Path) -> ScanConfig {
        ScanConfig {
            binary_enabled: true,
            rar_unpack_enabled: true,
            rar_temp_dir: dir.to_path_buf(),
            ..Default::default()
        }
    }

    fn fixture(name: &str) -> Option<Vec<u8>> {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/test_samples/rar")
            .join(name);
        std::fs::read(p).ok()
    }

    /// Positive: a real RAR archive is genuinely extracted, entry contents and
    /// all, and the staged payload is removed afterwards.
    #[test]
    fn a_real_rar_archive_is_actually_extracted() {
        let Some(bytes) = fixture("version.rar") else {
            eprintln!("skipping: version.rar fixture not present");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let cfg = rar_cfg(dir.path());

        let result = unpack_rar(&bytes, &cfg);

        assert!(
            result.findings.is_empty(),
            "a valid archive must not raise findings: {:?}",
            result.findings
        );
        assert_eq!(result.entries.len(), 1, "the archive holds one entry");
        assert_eq!(result.entries[0].path, "VERSION");
        // The fixture's VERSION file contains the literal "unrar-0.4.0". Pinning
        // the exact decompressed content is the point: it proves the bytes came
        // through libunrar's decompressor, not merely that an entry header was
        // parsed.
        assert_eq!(
            String::from_utf8_lossy(&result.entries[0].data).trim(),
            "unrar-0.4.0",
            "the entry's actual content must come through decompressed"
        );
        assert!(result.total_decompressed > 0);
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "the staged payload must be removed after a successful extraction too"
        );
    }

    /// Positive: a non-ASCII entry name survives extraction, so filename
    /// handling is covered rather than assumed.
    #[test]
    fn a_unicode_entry_name_is_preserved() {
        let Some(bytes) = fixture("unicode.rar") else {
            eprintln!("skipping: unicode.rar fixture not present");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let result = unpack_rar(&bytes, &rar_cfg(dir.path()));

        assert!(result.findings.is_empty(), "{:?}", result.findings);
        assert_eq!(result.entries.len(), 1);
        assert!(
            !result.entries[0].path.is_ascii(),
            "the fixture's entry name is non-ASCII; got {:?}",
            result.entries[0].path
        );
        assert!(
            !result.entries[0].data.is_empty(),
            "and its content extracted"
        );
    }

    /// Negative: an encrypted entry is fail-closed — reported Critical and never
    /// silently skipped. "Could not look inside" is not "looks clean".
    #[test]
    fn an_encrypted_rar_entry_fails_closed() {
        let Some(bytes) = fixture("crypted.rar") else {
            eprintln!("skipping: crypted.rar fixture not present");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let result = unpack_rar(&bytes, &rar_cfg(dir.path()));

        assert!(
            result.entries.is_empty(),
            "an encrypted entry must not be reported as extracted"
        );
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == "binary.encrypted_entry" && f.severity == Severity::Critical),
            "an encrypted entry must raise a Critical finding, got {:?}",
            result.findings
        );
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "and the staged payload must still be removed"
        );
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

    /// A byte sequence with the RAR5 signature, which the detector recognises.
    #[cfg(feature = "rar-support")]
    fn rar_signature_bytes() -> Vec<u8> {
        let mut v = b"Rar!\x1a\x07\x01\x00".to_vec();
        v.extend_from_slice(&[0u8; 64]);
        v
    }

    #[cfg(feature = "rar-support")]
    fn rar_cfg(dir: &std::path::Path) -> ScanConfig {
        ScanConfig {
            binary_enabled: true,
            rar_unpack_enabled: true,
            rar_temp_dir: dir.to_path_buf(),
            ..Default::default()
        }
    }

    /// Switch: without the runtime switch, unpack_rar does NOTHING — it does
    /// not stage a file and does not touch the archive. Building with the
    /// feature must not by itself start writing payloads to disk.
    #[cfg(feature = "rar-support")]
    #[test]
    fn rar_is_not_unpacked_when_the_runtime_switch_is_off() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = ScanConfig {
            binary_enabled: true,
            rar_unpack_enabled: false,
            rar_temp_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let before = std::fs::read_dir(dir.path()).unwrap().count();

        let result = unpack_rar(&rar_signature_bytes(), &cfg);

        assert!(result.entries.is_empty());
        assert!(result.findings.is_empty());
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            before,
            "a disabled RAR unpacker must not create any file"
        );
    }

    /// Negative: a file that carries the RAR signature but is not a valid
    /// archive fails closed with a Critical finding, and stages nothing
    /// permanently.
    #[cfg(feature = "rar-support")]
    #[test]
    fn a_malformed_rar_fails_closed_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = rar_cfg(dir.path());

        let result = unpack_rar(&rar_signature_bytes(), &cfg);

        assert!(
            result
                .findings
                .iter()
                .any(|f| f.severity == Severity::Critical),
            "an unreadable RAR must be Critical, not silently clean: {:?}",
            result.findings
        );
        assert!(result.entries.is_empty());
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "the staged payload must be removed even when the archive cannot be opened"
        );
    }

    /// Boundary: an empty payload is handled without panicking and stages
    /// nothing behind it.
    #[cfg(feature = "rar-support")]
    #[test]
    fn an_empty_payload_is_handled_and_cleaned_up() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = rar_cfg(dir.path());

        let result = unpack_rar(&[], &cfg);

        assert!(result.entries.is_empty());
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "an empty payload must not leave a staged file"
        );
    }

    /// Positive: the scratch file is created, holds exactly the bytes given, and
    /// is removed when dropped. This is the security-critical path — it is the
    /// only place in this module where untrusted bytes reach the filesystem.
    #[cfg(feature = "rar-support")]
    #[test]
    fn the_scratch_file_is_created_correctly_and_removed_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let payload = b"attacker supplied bytes".to_vec();

        let path = {
            let scratch = ScratchFile::create(&payload, dir.path()).expect("create scratch");
            let path = scratch.path().to_path_buf();
            assert!(path.exists(), "the scratch file must exist while in use");
            assert_eq!(
                std::fs::read(&path).unwrap(),
                payload,
                "the scratch file must hold exactly the bytes given"
            );
            path
            // `scratch` drops here.
        };

        assert!(!path.exists(), "the scratch file must be removed on drop");
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "nothing may be left in the staging directory"
        );
    }

    /// Positive: the scratch file is owner-only on Unix, so another local user
    /// cannot read a payload the gateway was asked to scan.
    #[cfg(all(feature = "rar-support", unix))]
    #[test]
    fn the_scratch_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let scratch = ScratchFile::create(b"secret payload", dir.path()).unwrap();
        let mode = std::fs::metadata(scratch.path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o077,
            0,
            "the scratch file must not be readable or writable by group or other, got mode {mode:o}"
        );
    }

    /// Boundary: two concurrent scratch files get different names, so two scans
    /// cannot collide and neither can predict the other's path.
    #[cfg(feature = "rar-support")]
    #[test]
    fn concurrent_scratch_files_do_not_collide() {
        let dir = tempfile::tempdir().unwrap();
        let a = ScratchFile::create(b"first", dir.path()).unwrap();
        let b = ScratchFile::create(b"second", dir.path()).unwrap();
        assert_ne!(
            a.path(),
            b.path(),
            "each scan must get its own uniquely-named file"
        );
        assert_eq!(std::fs::read(a.path()).unwrap(), b"first");
        assert_eq!(std::fs::read(b.path()).unwrap(), b"second");
    }

    /// Switch: with the feature compiled OUT, `rar_unpack_available` is false
    /// however the config is set — the runtime switch alone cannot conjure an
    /// unpacker that was never built.
    #[cfg(not(feature = "rar-support"))]
    #[test]
    fn without_the_feature_rar_is_never_available() {
        let cfg = ScanConfig {
            binary_enabled: true,
            rar_unpack_enabled: true, // set, but the feature is absent
            ..Default::default()
        };
        assert!(
            !crate::pipeline::binary::rar_unpack_available(&cfg),
            "rar_unpack_enabled alone must not claim RAR support the build does not have"
        );
    }

    /// Switch: with the feature compiled IN but the config off, RAR is still
    /// rejected — the build feature alone must not start unpacking.
    #[cfg(feature = "rar-support")]
    #[test]
    fn with_the_feature_but_the_switch_off_rar_is_still_rejected() {
        let cfg = ScanConfig {
            binary_enabled: true,
            rar_unpack_enabled: false,
            ..Default::default()
        };
        assert!(!crate::pipeline::binary::rar_unpack_available(&cfg));
        let finding =
            crate::pipeline::binary::should_reject(&crate::pipeline::binary::BinaryType::Rar, &cfg);
        assert!(
            finding.is_some(),
            "an undecidable RAR must still be rejected, fail-closed"
        );
    }

    /// Positive: with the feature compiled in AND the switch on, RAR is no
    /// longer rejected outright — it will be unpacked instead.
    #[cfg(feature = "rar-support")]
    #[test]
    fn with_the_feature_and_the_switch_on_rar_is_unpacked_not_rejected() {
        let cfg = ScanConfig {
            binary_enabled: true,
            rar_unpack_enabled: true,
            ..Default::default()
        };
        assert!(crate::pipeline::binary::rar_unpack_available(&cfg));
        assert!(
            crate::pipeline::binary::should_reject(&crate::pipeline::binary::BinaryType::Rar, &cfg)
                .is_none(),
            "a RAR that can be unpacked must not be rejected before unpacking"
        );
    }
}
