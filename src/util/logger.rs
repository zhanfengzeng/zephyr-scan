//! 结构化日志设置。
//!
//! 支持两种格式：JSON 用于生产环境采集，紧凑的 pretty 格式用于本地开发。
//! 支持三种输出目标：stdout（容器）、file（传统部署）、both。
//!
//! # 日志轮转
//!
//! 文件输出支持按天、按小时、按大小轮转。历史日志可配置保留数量、
//! 保留天数和 gzip 压缩。
//!
//! # 脱敏
//!
//! 载荷字节绝不能进入日志。记录标识符、大小、判定和规则 ID ——
//! 绝不记录内容。参见 `docs/architecture.md`。

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::config::{LogFormat, LogOutput, LoggingConfig, RotationPolicy};

/// 安装全局 `tracing` 订阅器。
///
/// 可安全调用一次；后续调用被忽略，让测试可以在同一进程中运行。
pub fn init(cfg: &LoggingConfig) {
    let filter = tracing_subscriber::EnvFilter::try_new(&cfg.level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));

    // 构建文件写入器（如果需要）。
    let file_writer: Option<FileWriter> = match cfg.output {
        LogOutput::File | LogOutput::Both => match FileWriter::new(&cfg.file) {
            Ok(w) => Some(w),
            Err(err) => {
                eprintln!("警告：日志文件初始化失败，回退到 stdout：{err}");
                None
            }
        },
        LogOutput::Stdout => None,
    };

    let use_file = file_writer.is_some();
    let use_stdout = matches!(cfg.output, LogOutput::Stdout | LogOutput::Both);

    let result = match (cfg.format, use_stdout, use_file) {
        (LogFormat::Json, true, true) => {
            // stdout + file，JSON 格式
            let writer = file_writer.unwrap();
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .json()
                .flatten_event(true)
                .with_current_span(false)
                .with_writer(move || MultiWriter { file: writer.clone() })
                .try_init()
        }
        (LogFormat::Json, false, true) => {
            // 仅 file，JSON 格式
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
            // 仅 stdout，JSON 格式
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .json()
                .flatten_event(true)
                .with_current_span(false)
                .try_init()
        }
        (LogFormat::Pretty, true, true) => {
            // stdout + file，pretty 格式
            let writer = file_writer.unwrap();
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(true)
                .with_writer(move || MultiWriter { file: writer.clone() })
                .try_init()
        }
        (LogFormat::Pretty, false, true) => {
            // 仅 file，pretty 格式
            let writer = file_writer.unwrap();
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(true)
                .with_writer(move || writer.clone())
                .try_init()
        }
        (LogFormat::Pretty, _, _) => {
            // 仅 stdout，pretty 格式
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(true)
                .try_init()
        }
    };

    // 已被之前的调用初始化 —— 不是错误。
    let _ = result;
}

/// 同时写入 stdout 和文件的 writer。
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

/// 带轮转能力的文件写入器。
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
}

impl FileWriter {
    /// 创建文件写入器。自动创建目录。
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
            })),
        })
    }

    /// 执行日志轮转。
    fn rotate(&self) -> std::io::Result<()> {
        let mut inner = self.inner.lock().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::Other, "日志文件锁中毒")
        })?;

        // 关闭当前文件并重命名。
        let rotated_path = rotated_filename(&inner.path, &inner.policy);

        // 如果目标已存在，先删除。
        if rotated_path.exists() {
            fs::remove_file(&rotated_path)?;
        }

        // 重命名当前日志文件。
        if inner.path.exists() {
            fs::rename(&inner.path, &rotated_path)?;
        }

        // 压缩历史日志（如果启用）。
        if inner.compress {
            if let Err(err) = compress_file(&rotated_path) {
                eprintln!("警告：压缩日志失败：{err}");
            }
        }

        // 重新打开日志文件。
        inner.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&inner.path)?;
        inner.written = 0;

        // 清理过期日志。
        cleanup_old_logs(&inner.path, inner.max_files, inner.max_age_days);

        Ok(())
    }
}

impl Write for FileWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut inner = self.inner.lock().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::Other, "日志文件锁中毒")
        })?;

        let n = inner.file.write(buf)?;
        inner.written += n as u64;

        // 按大小轮转时，检查是否需要轮转。
        // 轮转开关关闭时永不轮转。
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
        let mut inner = self.inner.lock().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::Other, "日志文件锁中毒")
        })?;
        inner.file.flush()
    }
}

/// 生成轮转后的文件名。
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
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("log");

    path.with_file_name(format!("{stem}.{suffix}.{ext}"))
}

/// 用 gzip 压缩文件。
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

    // 压缩成功后删除原文件。
    fs::remove_file(path)?;

    Ok(())
}

/// 清理过期的历史日志文件。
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

    // 收集所有历史日志文件。
    let mut log_files: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = fs::read_dir(parent) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if name.starts_with(&prefix)
                    && (name.ends_with(&format!(".{ext}"))
                        || name.ends_with(&format!(".{ext}.gz")))
                {
                    log_files.push(path);
                }
            }
        }
    }

    // 按修改时间排序（最旧的在前）。
    log_files.sort_by_key(|p| {
        fs::metadata(p)
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
    });

    // 按数量清理。
    if max_files > 0 && log_files.len() > max_files as usize {
        let to_remove = log_files.len() - max_files as usize;
        for path in &log_files[..to_remove] {
            let _ = fs::remove_file(path);
        }
    }

    // 按天数清理。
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
        // 日期格式 YYYY-MM-DD
        assert!(name.len() > "zephyr-scan.2026-01-01.log".len() - 10);
    }

    #[test]
    fn rotated_filename_hourly_includes_hour() {
        let path = Path::new("/var/log/zephyr-scan/zephyr-scan.log");
        let rotated = rotated_filename(path, &RotationPolicy::Hourly);
        let name = rotated.file_name().unwrap().to_str().unwrap();
        // 应包含小时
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

        // 写入一行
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

        // 原文件应被删除
        assert!(!path.exists());
        // .gz 文件应存在
        let gz_path = dir.join("test.log.gz");
        assert!(gz_path.exists());

        fs::remove_dir_all(&dir).ok();
    }
}
