//! Structured logging setup.
//!
//! Two formats: JSON for production log ingestion, compact pretty format for
//! local development. Three output targets: stdout (containers), file
//! (traditional), both.
//!
//! # Log rotation
//!
//! File output supports rotation by day, hour, or size. Historical logs
//! support configurable retention count, retention days, and gzip compression.
//!
//! # Redaction
//!
//! Payload bytes must never reach the log. Log identifiers, sizes, verdicts,
//! and rule IDs — never content. See `docs/architecture.md`.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::config::{LogFormat, LogOutput, LoggingConfig, RotationPolicy};

/// Install the global `tracing` subscriber.
///
/// Safe to call once; subsequent calls are ignored so tests can run in the
/// same process.
pub fn init(cfg: &LoggingConfig) {
    // The audit trail rides a dedicated target and must survive a raised
    // log level: `level = warn` used to silence `audit=info` events with it,
    // losing the compliance record whenever someone quieted noisy logs. The
    // audit directive is therefore appended to whatever the operator chose.
    let level_spec = format!("{},audit=info", cfg.level);
    let filter = tracing_subscriber::EnvFilter::try_new(&level_spec)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,audit=info"));

    // Build file writer (if needed).
    let file_writer: Option<FileWriter> = match cfg.output {
        LogOutput::File | LogOutput::Both => match FileWriter::new(&cfg.file) {
            Ok(w) => Some(w),
            Err(err) => {
                eprintln!("warning: log file init failed, falling back to stdout: {err}");
                None
            }
        },
        LogOutput::Stdout => None,
    };

    let use_file = file_writer.is_some();
    let use_stdout = matches!(cfg.output, LogOutput::Stdout | LogOutput::Both);

    let result = match (cfg.format, use_stdout, use_file) {
        (LogFormat::Json, true, true) => {
            // stdout + file, JSON format
            let writer = file_writer.unwrap();
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .json()
                .flatten_event(true)
                .with_current_span(false)
                .with_writer(move || MultiWriter {
                    file: writer.clone(),
                })
                .try_init()
        }
        (LogFormat::Json, false, true) => {
            // file only, JSON format
            let writer = file_writer.unwrap();
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .json()
                .flatten_event(true)
                .with_current_span(false)
                .with_writer(move || writer.clone())
                .try_init()
        }
        (LogFormat::Json, _, _) => {
            // stdout only, JSON format
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .json()
                .flatten_event(true)
                .with_current_span(false)
                .try_init()
        }
        (LogFormat::Pretty, true, true) => {
            // stdout + file, pretty format
            let writer = file_writer.unwrap();
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(true)
                .with_writer(move || MultiWriter {
                    file: writer.clone(),
                })
                .try_init()
        }
        (LogFormat::Pretty, false, true) => {
            // file only, pretty format
            let writer = file_writer.unwrap();
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(true)
                .with_writer(move || writer.clone())
                .try_init()
        }
        (LogFormat::Pretty, _, _) => {
            // stdout only, pretty format
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(true)
                .try_init()
        }
    };

    // Already initialized by a previous call — not an error.
    let _ = result;
}

/// Writer that writes to both stdout and a file.
struct MultiWriter {
    file: FileWriter,
}

impl Write for MultiWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let _ = std::io::stdout().write(buf);
        self.file.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let _ = std::io::stdout().flush();
        self.file.flush()
    }
}

/// File writer with rotation capability.
#[derive(Clone)]
pub struct FileWriter {
    inner: std::sync::Arc<Mutex<FileWriterInner>>,
}

struct FileWriterInner {
    file: File,
    path: PathBuf,
    rotation_enabled: bool,
    policy: RotationPolicy,
    max_size: u64,
    written: u64,
    max_files: u32,
    max_age_days: u32,
    compress: bool,
    /// Period index the CURRENT file was opened in (P0-8): epoch days for
    /// Daily, epoch hours for Hourly, unused for Size. Compared on every
    /// write so a time-based policy actually rotates — without it the
    /// default `daily` policy appended to one file forever.
    period_index: u64,
}

impl FileWriter {
    /// Create a file writer. Creates directories automatically.
    fn new(cfg: &crate::config::LogFileConfig) -> std::io::Result<Self> {
        if let Some(parent) = cfg.path.parent() {
            fs::create_dir_all(parent)?;
        }

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&cfg.path)?;

        let written = file.metadata()?.len();

        Ok(Self {
            inner: std::sync::Arc::new(Mutex::new(FileWriterInner {
                file,
                path: cfg.path.clone(),
                rotation_enabled: cfg.rotation_enabled,
                policy: cfg.rotation,
                max_size: cfg.max_size_mb * 1024 * 1024,
                written,
                max_files: cfg.max_files,
                max_age_days: cfg.max_age_days,
                compress: cfg.compress,
                period_index: current_period_index(&cfg.rotation),
            })),
        })
    }

    /// Perform log rotation.
    fn rotate(&self) -> std::io::Result<()> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| std::io::Error::other("log file lock poisoned"))?;

        // Close current file and rename it.
        let rotated_path = rotated_filename(&inner.path, &inner.policy);

        // Delete target if it already exists.
        if rotated_path.exists() {
            fs::remove_file(&rotated_path)?;
        }

        // Rename current log file.
        if inner.path.exists() {
            fs::rename(&inner.path, &rotated_path)?;
        }

        // Compress historical log (if enabled).
        if inner.compress {
            if let Err(err) = compress_file(&rotated_path) {
                eprintln!("warning: log compression failed: {err}");
            }
        }

        // Reopen log file.
        inner.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&inner.path)?;
        inner.written = 0;
        inner.period_index = current_period_index(&inner.policy);

        // Clean up expired logs.
        cleanup_old_logs(&inner.path, inner.max_files, inner.max_age_days);

        Ok(())
    }
}

impl Write for FileWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        // Time-based rotation runs BEFORE the write (P0-8): the period has
        // already rolled over, so this line belongs to the NEW file —
        // rotating after would carry it away inside the renamed one. These
        // policies used to be dead config: the write path only ever looked
        // at Size, so the DEFAULT `daily` policy appended to a single
        // growing file forever.
        {
            let inner = self
                .inner
                .lock()
                .map_err(|_| std::io::Error::other("log file lock poisoned"))?;
            let time_due = inner.rotation_enabled
                && matches!(inner.policy, RotationPolicy::Daily | RotationPolicy::Hourly)
                && current_period_index(&inner.policy) != inner.period_index;
            if time_due {
                drop(inner);
                self.rotate()?;
            }
        }

        let mut inner = self
            .inner
            .lock()
            .map_err(|_| std::io::Error::other("log file lock poisoned"))?;

        let n = inner.file.write(buf)?;
        inner.written += n as u64;

        // Size-based rotation checks AFTER the write — the size is only
        // known then. When the switch is off, never rotate.
        if inner.rotation_enabled
            && inner.policy == RotationPolicy::Size
            && inner.written >= inner.max_size
        {
            drop(inner);
            let _ = self.rotate();
        }

        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| std::io::Error::other("log file lock poisoned"))?;
        inner.file.flush()
    }
}

/// The wall-clock period index for time-based rotation (P0-8): epoch days
/// for Daily, epoch hours for Hourly. Two writes in the same index belong
/// to the same file; a change means the period rolled over and the file
/// must rotate. Cheap on purpose — it runs on every log write.
fn current_period_index(policy: &RotationPolicy) -> u64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    match policy {
        RotationPolicy::Daily => secs / 86_400,
        RotationPolicy::Hourly => secs / 3_600,
        RotationPolicy::Size => 0,
    }
}

/// Generate a rotated filename.
fn rotated_filename(path: &Path, policy: &RotationPolicy) -> PathBuf {
    let timestamp = chrono::Utc::now();
    let suffix = match policy {
        RotationPolicy::Daily => timestamp.format("%Y-%m-%d").to_string(),
        RotationPolicy::Hourly => timestamp.format("%Y-%m-%d-%H").to_string(),
        RotationPolicy::Size => timestamp.format("%Y-%m-%d-%H%M%S").to_string(),
    };

    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("zephyr-scan");
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("log");

    path.with_file_name(format!("{stem}.{suffix}.{ext}"))
}

/// Compress a file with gzip.
fn compress_file(path: &Path) -> std::io::Result<()> {
    use flate2::write::GzEncoder;
    use flate2::Compression;

    let compressed_path = path.with_extension(format!(
        "{}.gz",
        path.extension().and_then(|s| s.to_str()).unwrap_or("log")
    ));

    let input = fs::read(path)?;
    let output = File::create(&compressed_path)?;
    let mut encoder = GzEncoder::new(output, Compression::default());
    encoder.write_all(&input)?;
    encoder.finish()?;

    // Delete original after successful compression.
    fs::remove_file(path)?;

    Ok(())
}

/// Clean up expired historical log files.
fn cleanup_old_logs(base_path: &Path, max_files: u32, max_age_days: u32) {
    let Some(parent) = base_path.parent() else {
        return;
    };
    let Some(stem) = base_path.file_stem().and_then(|s| s.to_str()) else {
        return;
    };
    let Some(ext) = base_path.extension().and_then(|s| s.to_str()) else {
        return;
    };

    let prefix = format!("{stem}.");

    // Collect all historical log files.
    let mut log_files: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = fs::read_dir(parent) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if name.starts_with(&prefix)
                    && (name.ends_with(&format!(".{ext}")) || name.ends_with(&format!(".{ext}.gz")))
                {
                    log_files.push(path);
                }
            }
        }
    }

    // Sort by modification time (oldest first).
    log_files.sort_by_key(|p| {
        fs::metadata(p)
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
    });

    // Clean up by count.
    if max_files > 0 && log_files.len() > max_files as usize {
        let to_remove = log_files.len() - max_files as usize;
        for path in &log_files[..to_remove] {
            let _ = fs::remove_file(path);
        }
    }

    // Clean up by age.
    if max_age_days > 0 {
        let cutoff = std::time::SystemTime::now()
            - std::time::Duration::from_secs(max_age_days as u64 * 86400);
        for path in &log_files {
            if let Ok(meta) = fs::metadata(path) {
                if let Ok(modified) = meta.modified() {
                    if modified < cutoff {
                        let _ = fs::remove_file(path);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_is_idempotent() {
        let cfg = LoggingConfig::default();
        init(&cfg);
        init(&cfg);
    }

    #[test]
    fn bad_level_falls_back_to_info() {
        let cfg = LoggingConfig {
            format: LogFormat::Pretty,
            level: "!!!not-a-filter!!!".into(),
            ..Default::default()
        };
        init(&cfg);
    }

    #[test]
    fn rotated_filename_includes_timestamp() {
        let path = Path::new("/var/log/zephyr-scan/zephyr-scan.log");
        let rotated = rotated_filename(path, &RotationPolicy::Daily);
        let name = rotated.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("zephyr-scan."));
        assert!(name.ends_with(".log"));
        // Date format YYYY-MM-DD
        assert!(name.len() > "zephyr-scan.2026-01-01.log".len() - 10);
    }

    #[test]
    fn rotated_filename_hourly_includes_hour() {
        let path = Path::new("/var/log/zephyr-scan/zephyr-scan.log");
        let rotated = rotated_filename(path, &RotationPolicy::Hourly);
        let name = rotated.file_name().unwrap().to_str().unwrap();
        // Should include hour
        assert!(name.contains("-"));
    }

    #[test]
    fn file_writer_creates_directories() {
        let dir = std::env::temp_dir().join("zephyr_log_test");
        let path = dir.join("sub").join("test.log");
        let cfg = crate::config::LogFileConfig {
            path: path.clone(),
            ..Default::default()
        };

        let writer = FileWriter::new(&cfg).unwrap();
        assert!(path.exists());

        // Write a line
        let mut w = writer;
        w.write_all(b"test log line\n").unwrap();
        w.flush().unwrap();

        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("test log line"));

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn compress_creates_gz_file() {
        let dir = std::env::temp_dir().join("zephyr_compress_test");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.log");
        fs::write(&path, "hello world\n").unwrap();

        compress_file(&path).unwrap();

        // Original should be deleted
        assert!(!path.exists());
        // .gz file should exist
        let gz_path = dir.join("test.log.gz");
        assert!(gz_path.exists());

        fs::remove_dir_all(&dir).ok();
    }

    // ── P0-8: time-based rotation must actually fire ─────────────────────

    /// Positive: a Daily-policy writer whose file was opened in a PREVIOUS
    /// period index rotates on the next write. Simulated by rewinding the
    /// stored index — the write path compares it against the current one.
    #[test]
    fn daily_rotation_fires_across_period_boundary() {
        let dir = std::env::temp_dir().join("zephyr_daily_rotate_test");
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("test.log");
        let cfg = crate::config::LogFileConfig {
            path: path.clone(),
            rotation_enabled: true,
            rotation: RotationPolicy::Daily,
            ..Default::default()
        };

        let mut writer = FileWriter::new(&cfg).unwrap();
        writer.write_all(b"first period line\n").unwrap();
        writer.flush().unwrap();

        // Rewind the period index to "yesterday": the next write must
        // rotate, renaming the current file with a date suffix.
        {
            let mut inner = writer.inner.lock().unwrap();
            inner.period_index = inner.period_index.saturating_sub(1);
        }
        writer.write_all(b"second period line\n").unwrap();
        writer.flush().unwrap();

        // The current file exists and holds ONLY the post-rotation line;
        // a dated rotated file exists alongside it.
        let content = fs::read_to_string(&path).unwrap();
        assert!(
            !content.contains("first period line"),
            "the pre-rotation line must have moved out, got: {content}"
        );
        assert!(content.contains("second period line"));
        let rotated: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let n = e.file_name();
                let n = n.to_string_lossy();
                n != "test.log"
            })
            .collect();
        assert_eq!(rotated.len(), 1, "one rotated file expected");

        fs::remove_dir_all(&dir).ok();
    }

    /// Negative: writes within the SAME period keep appending to one file —
    /// the fix must not rotate on every write.
    #[test]
    fn daily_rotation_does_not_fire_within_period() {
        let dir = std::env::temp_dir().join("zephyr_daily_norotate_test");
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("test.log");
        let cfg = crate::config::LogFileConfig {
            path: path.clone(),
            rotation_enabled: true,
            rotation: RotationPolicy::Daily,
            ..Default::default()
        };

        let mut writer = FileWriter::new(&cfg).unwrap();
        writer.write_all(b"line one\n").unwrap();
        writer.write_all(b"line two\n").unwrap();
        writer.flush().unwrap();

        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("line one"));
        assert!(content.contains("line two"));
        let others = fs::read_dir(&dir).unwrap().count();
        assert_eq!(others, 1, "no rotated files expected within one period");

        fs::remove_dir_all(&dir).ok();
    }

    /// Boundary: the same machinery drives Hourly (epoch-hour index).
    #[test]
    fn hourly_rotation_uses_hour_index() {
        assert!(
            current_period_index(&RotationPolicy::Hourly)
                >= current_period_index(&RotationPolicy::Daily) * 24
        );
        // And the two indices differ in scale, so a Daily writer never
        // mistakes an hour rollover for its own.
        assert!(current_period_index(&RotationPolicy::Daily) > 0);
    }

    /// Switch: rotation disabled never rotates, even across periods.
    #[test]
    fn disabled_rotation_never_fires() {
        let dir = std::env::temp_dir().join("zephyr_norotate_off_test");
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("test.log");
        let cfg = crate::config::LogFileConfig {
            path: path.clone(),
            rotation_enabled: false,
            rotation: RotationPolicy::Daily,
            ..Default::default()
        };

        let mut writer = FileWriter::new(&cfg).unwrap();
        {
            let mut inner = writer.inner.lock().unwrap();
            inner.period_index = 0; // "long ago"
        }
        writer.write_all(b"still one file\n").unwrap();
        writer.flush().unwrap();

        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("still one file"));
        let others = fs::read_dir(&dir).unwrap().count();
        assert_eq!(others, 1, "rotation off must not produce rotated files");

        fs::remove_dir_all(&dir).ok();
    }
}
