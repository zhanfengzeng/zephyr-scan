//! Redis 缓存存储（L1）。

use async_trait::async_trait;
use redis::aio::ConnectionManager;
use redis::AsyncCommands;

use crate::cache::{CacheStore, CachedEntry};
use crate::config::RedisConfig;
use crate::{Error, Result};

/// Redis 支持的缓存存储。
pub struct RedisStore {
    conn: ConnectionManager,
    ttl_secs: u64,
}

impl RedisStore {
    /// 连接 Redis 并验证连接可用。
    pub async fn connect(cfg: &RedisConfig) -> Result<Self> {
        let client = redis::Client::open(cfg.url.as_str())
            .map_err(|e| Error::Cache(format!("无效的 redis url：{e}")))?;

        let mut conn = client
            .get_connection_manager()
            .await
            .map_err(|e| Error::Cache(format!("redis 连接失败：{e}")))?;

        // 往返一次 PING，让配置错误的 URL 在启动时失败，
        // 而不是在第一次扫描时。
        let _: String = redis::cmd("PING")
            .query_async(&mut conn)
            .await
            .map_err(|e| Error::Cache(format!("redis ping 失败：{e}")))?;

        Ok(Self {
            conn,
            ttl_secs: cfg.ttl_secs,
        })
    }
}

#[async_trait]
impl CacheStore for RedisStore {
    async fn get(&self, key: &str) -> Result<Option<CachedEntry>> {
        let mut conn = self.conn.clone();
        let raw: Option<String> = conn
            .get(key)
            .await
            .map_err(|e| Error::Cache(format!("redis get 失败：{e}")))?;

        match raw {
            Some(json) => {
                let entry: CachedEntry = serde_json::from_str(&json)
                    .map_err(|e| Error::Cache(format!("缓存条目损坏：{e}")))?;
                Ok(Some(entry))
            }
            None => Ok(None),
        }
    }

    async fn set(&self, key: &str, entry: &CachedEntry) -> Result<()> {
        let json = serde_json::to_string(entry)
            .map_err(|e| Error::Cache(format!("序列化条目失败：{e}")))?;

        let mut conn = self.conn.clone();
        conn.set_ex::<_, _, ()>(key, json, self.ttl_secs)
            .await
            .map_err(|e| Error::Cache(format!("redis set 失败：{e}")))?;

        Ok(())
    }

    fn name(&self) -> &str {
        "redis"
    }
}
