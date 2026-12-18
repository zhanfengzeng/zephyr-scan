//! 多级扫描结果缓存。
//!
//! 读取路径：**Redis（L1）→ 持久化存储（L2）→ 扫描引擎（L3）**。
//!
//! L2 命中时回填 L1，让下次请求从 Redis 返回。写入到两层；
//! 写失败只记日志并忽略 —— 缓存是优化，绝非正确性依赖。
//!
//! # 哈希
//!
//! 缓存键是载荷的 SHA-256。完整哈希随报告一起存储并在读取时校验，
//! 所以哈希碰撞无法返回为不同内容计算的判定。

pub mod mongo;
pub mod redis;
pub mod relational;

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::pipeline::ScanReport;
use crate::Result;

/// 缓存的扫描结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedEntry {
    /// 载荷的 SHA-256。读取时校验以检测碰撞。
    pub payload_hash: String,
    /// 扫描报告。
    pub report: ScanReport,
    /// 此条目的写入时间。
    pub created_at: DateTime<Utc>,
}

impl CachedEntry {
    /// 为新计算的报告构建条目。
    pub fn new(payload_hash: String, report: ScanReport) -> Self {
        Self {
            payload_hash,
            report,
            created_at: Utc::now(),
        }
    }
}

/// 缓存存储后端。
#[async_trait]
pub trait CacheStore: Send + Sync {
    /// 按键获取条目。未命中返回 `None`。
    async fn get(&self, key: &str) -> Result<Option<CachedEntry>>;

    /// 存储条目。
    async fn set(&self, key: &str, entry: &CachedEntry) -> Result<()>;

    /// 后端名称，供日志使用。
    fn name(&self) -> &str;
}

/// 多级缓存管理器。
///
/// 读取走 L1 → L2，L2 命中时回填 L1。写入扇出到两层。
pub struct CacheManager {
    redis: Option<Arc<dyn CacheStore>>,
    persistence: Option<Arc<dyn CacheStore>>,
}

impl CacheManager {
    /// 从配置的层构建管理器。
    ///
    /// 任一层都可缺失；两层都无的管理器是空操作。
    pub fn new(
        redis: Option<Arc<dyn CacheStore>>,
        persistence: Option<Arc<dyn CacheStore>>,
    ) -> Self {
        Self { redis, persistence }
    }

    /// 无层的管理器 —— 每次读取都未命中，每次写入都是空操作。
    pub fn disabled() -> Self {
        Self::new(None, None)
    }

    /// 是否有任何层处于活跃状态。
    pub fn is_enabled(&self) -> bool {
        self.redis.is_some() || self.persistence.is_some()
    }

    /// 查找缓存的报告。
    ///
    /// 先走 L1 再走 L2。L2 命中时回填 L1。哈希不匹配视为未命中 ——
    /// 该条目属于不同的内容。
    pub async fn get(&self, key: &str, payload_hash: &str) -> Option<ScanReport> {
        // L1：Redis
        if let Some(redis) = &self.redis {
            match redis.get(key).await {
                Ok(Some(entry)) => {
                    if entry.payload_hash == payload_hash {
                        return Some(entry.report);
                    }
                    tracing::warn!(
                        backend = redis.name(),
                        "L1 缓存哈希不匹配，忽略该条目"
                    );
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(backend = redis.name(), error = %err, "L1 读取失败");
                }
            }
        }

        // L2：持久化
        if let Some(db) = &self.persistence {
            match db.get(key).await {
                Ok(Some(entry)) => {
                    if entry.payload_hash != payload_hash {
                        tracing::warn!(
                            backend = db.name(),
                            "L2 缓存哈希不匹配，忽略该条目"
                        );
                        return None;
                    }

                    // 回填 L1，让下次请求从 Redis 返回。
                    if let Some(redis) = &self.redis {
                        if let Err(err) = redis.set(key, &entry).await {
                            tracing::warn!(
                                backend = redis.name(),
                                error = %err,
                                "L1 回填失败"
                            );
                        }
                    }

                    return Some(entry.report);
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(backend = db.name(), error = %err, "L2 读取失败");
                }
            }
        }

        None
    }

    /// 将报告存储到每一层。
    ///
    /// 失败只记日志并忽略 —— 缓存写入绝不能让扫描失败。
    pub async fn set(&self, key: &str, entry: &CachedEntry) {
        if let Some(redis) = &self.redis {
            if let Err(err) = redis.set(key, entry).await {
                tracing::warn!(backend = redis.name(), error = %err, "L1 写入失败");
            }
        }

        if let Some(db) = &self.persistence {
            if let Err(err) = db.set(key, entry).await {
                tracing::warn!(backend = db.name(), error = %err, "L2 写入失败");
            }
        }
    }
}

/// 计算载荷的 SHA-256，十六进制编码。
pub fn hash_payload(body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(body);
    format!("{:x}", hasher.finalize())
}

/// 为载荷构建缓存键。
///
/// 键是 SHA-256 十六进制摘要，加前缀用于命名空间隔离。
pub fn key_for(prefix: &str, body: &[u8]) -> String {
    format!("{prefix}:scan:{}", hash_payload(body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{ScanReport, Verdict};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn report() -> ScanReport {
        ScanReport {
            id: "test".into(),
            verdict: Verdict::Clean,
            score: 0.0,
            findings: Vec::new(),
            elapsed_ms: 0,
            cached: false,
        }
    }

    /// 记录调用次数并返回固定条目的存储。
    struct MockStore {
        name: &'static str,
        entry: Option<CachedEntry>,
        gets: AtomicUsize,
        sets: AtomicUsize,
    }

    impl MockStore {
        fn new(name: &'static str, entry: Option<CachedEntry>) -> Self {
            Self {
                name,
                entry,
                gets: AtomicUsize::new(0),
                sets: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl CacheStore for MockStore {
        async fn get(&self, _key: &str) -> Result<Option<CachedEntry>> {
            self.gets.fetch_add(1, Ordering::Relaxed);
            Ok(self.entry.clone())
        }

        async fn set(&self, _key: &str, _entry: &CachedEntry) -> Result<()> {
            self.sets.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn name(&self) -> &str {
            self.name
        }
    }

    #[test]
    fn hash_is_stable() {
        assert_eq!(hash_payload(b"hello"), hash_payload(b"hello"));
        assert_ne!(hash_payload(b"hello"), hash_payload(b"world"));
    }

    #[test]
    fn hash_is_sha256_length() {
        // SHA-256 十六进制是 64 个字符。
        assert_eq!(hash_payload(b"test").len(), 64);
    }

    #[test]
    fn key_is_prefixed() {
        let key = key_for("zephyr", b"payload");
        assert!(key.starts_with("zephyr:scan:"));
    }

    #[tokio::test]
    async fn disabled_manager_always_misses() {
        let manager = CacheManager::disabled();
        assert!(!manager.is_enabled());
        assert!(manager.get("k", "hash").await.is_none());
    }

    #[tokio::test]
    async fn l1_hit_short_circuits() {
        let entry = CachedEntry::new("hash".into(), report());
        let redis = Arc::new(MockStore::new("redis", Some(entry)));
        let db = Arc::new(MockStore::new("db", None));

        let manager = CacheManager::new(Some(redis.clone()), Some(db.clone()));
        let result = manager.get("k", "hash").await;

        assert!(result.is_some());
        assert_eq!(redis.gets.load(Ordering::Relaxed), 1);
        // L1 命中时不应查询 L2。
        assert_eq!(db.gets.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn l2_hit_backfills_l1() {
        let entry = CachedEntry::new("hash".into(), report());
        let redis = Arc::new(MockStore::new("redis", None));
        let db = Arc::new(MockStore::new("db", Some(entry)));

        let manager = CacheManager::new(Some(redis.clone()), Some(db.clone()));
        let result = manager.get("k", "hash").await;

        assert!(result.is_some());
        assert_eq!(db.gets.load(Ordering::Relaxed), 1);
        // L1 应被回填。
        assert_eq!(redis.sets.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn hash_mismatch_is_a_miss() {
        let entry = CachedEntry::new("other-hash".into(), report());
        let redis = Arc::new(MockStore::new("redis", Some(entry)));

        let manager = CacheManager::new(Some(redis), None);
        assert!(manager.get("k", "expected-hash").await.is_none());
    }

    #[tokio::test]
    async fn set_fans_out_to_all_layers() {
        let redis = Arc::new(MockStore::new("redis", None));
        let db = Arc::new(MockStore::new("db", None));

        let manager = CacheManager::new(Some(redis.clone()), Some(db.clone()));
        let entry = CachedEntry::new("hash".into(), report());
        manager.set("k", &entry).await;

        assert_eq!(redis.sets.load(Ordering::Relaxed), 1);
        assert_eq!(db.sets.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn miss_in_both_layers() {
        let redis = Arc::new(MockStore::new("redis", None));
        let db = Arc::new(MockStore::new("db", None));

        let manager = CacheManager::new(Some(redis), Some(db));
        assert!(manager.get("k", "hash").await.is_none());
    }
}
