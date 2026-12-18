//! MongoDB 持久化存储（L2）。
//!
//! 文档存储在单个集合中，结构如下：
//!
//! ```javascript
//! {
//!     _id: "sha256...",           // 缓存键
//!     payload_hash: "sha256...",  // 读取时校验
//!     report: { ... },            // ScanReport
//!     created_at: ISODate("...")
//! }
//! ```
//!
//! 在 `created_at` 上创建索引，用于时间范围查询和清理。

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures::stream::TryStreamExt;
use mongodb::bson::{doc, Document};
use mongodb::options::IndexOptions;
use mongodb::{Client, Collection, IndexModel};

use crate::cache::{CacheStore, CachedEntry};
use crate::config::PersistenceConfig;
use crate::{Error, Result};

/// MongoDB 支持的持久化存储。
pub struct MongoStore {
    collection: Collection<Document>,
}

impl MongoStore {
    /// 连接并确保索引存在。
    pub async fn connect(cfg: &PersistenceConfig) -> Result<Self> {
        let client = Client::with_uri_str(&cfg.url)
            .await
            .map_err(|e| Error::Cache(format!("mongodb 连接失败：{e}")))?;

        let database = client
            .default_database()
            .unwrap_or_else(|| client.database("zephyr"));

        let collection = database.collection::<Document>(&cfg.table);
        let store = Self { collection };
        store.ensure_indexes().await?;
        Ok(store)
    }

    /// 创建时间范围查询使用的索引。
    async fn ensure_indexes(&self) -> Result<()> {
        let index = IndexModel::builder()
            .keys(doc! { "created_at": 1 })
            .options(IndexOptions::builder().build())
            .build();

        self.collection
            .create_index(index)
            .await
            .map_err(|e| Error::Cache(format!("mongodb 索引创建失败：{e}")))?;

        Ok(())
    }

    /// 查询时间范围内创建的条目。
    ///
    /// 用于审计和清理。返回按最旧优先排序的条目。
    pub async fn query_by_time(
        &self,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Vec<CachedEntry>> {
        let filter = doc! {
            "created_at": {
                "$gte": mongodb::bson::DateTime::from_millis(from.timestamp_millis()),
                "$lte": mongodb::bson::DateTime::from_millis(to.timestamp_millis()),
            }
        };

        let mut cursor = self
            .collection
            .find(filter)
            .sort(doc! { "created_at": 1 })
            .await
            .map_err(|e| Error::Cache(format!("mongodb 查询失败：{e}")))?;

        let mut entries = Vec::new();
        while let Some(doc) = cursor
            .try_next()
            .await
            .map_err(|e| Error::Cache(format!("mongodb 游标失败：{e}")))?
        {
            entries.push(document_to_entry(doc)?);
        }

        Ok(entries)
    }

    /// 删除早于截止时间的条目。返回删除的数量。
    pub async fn purge_older_than(&self, cutoff: DateTime<Utc>) -> Result<u64> {
        let filter = doc! {
            "created_at": {
                "$lt": mongodb::bson::DateTime::from_millis(cutoff.timestamp_millis()),
            }
        };

        let result = self
            .collection
            .delete_many(filter)
            .await
            .map_err(|e| Error::Cache(format!("mongodb 清理失败：{e}")))?;

        Ok(result.deleted_count)
    }
}

/// 将存储的文档转换为 [`CachedEntry`]。
fn document_to_entry(doc: Document) -> Result<CachedEntry> {
    let payload_hash = doc
        .get_str("payload_hash")
        .map_err(|e| Error::Cache(format!("文档缺少 payload_hash：{e}")))?
        .to_owned();

    let report_bson = doc
        .get("report")
        .ok_or_else(|| Error::Cache("文档缺少 report".into()))?;

    let report: crate::pipeline::ScanReport = mongodb::bson::from_bson(report_bson.clone())
        .map_err(|e| Error::Cache(format!("存储的报告损坏：{e}")))?;

    let created_at = doc
        .get_datetime("created_at")
        .map_err(|e| Error::Cache(format!("文档缺少 created_at：{e}")))?
        .timestamp_millis();
    let created_at = DateTime::from_timestamp_millis(created_at)
        .ok_or_else(|| Error::Cache("created_at 超出范围".into()))?;

    Ok(CachedEntry {
        payload_hash,
        report,
        created_at,
    })
}

#[async_trait]
impl CacheStore for MongoStore {
    async fn get(&self, key: &str) -> Result<Option<CachedEntry>> {
        let doc = self
            .collection
            .find_one(doc! { "_id": key })
            .await
            .map_err(|e| Error::Cache(format!("mongodb get 失败：{e}")))?;

        match doc {
            Some(doc) => Ok(Some(document_to_entry(doc)?)),
            None => Ok(None),
        }
    }

    async fn set(&self, key: &str, entry: &CachedEntry) -> Result<()> {
        let report_bson = mongodb::bson::to_bson(&entry.report)
            .map_err(|e| Error::Cache(format!("序列化报告失败：{e}")))?;

        let doc = doc! {
            "_id": key,
            "payload_hash": &entry.payload_hash,
            "report": report_bson,
            "created_at": mongodb::bson::DateTime::from_millis(entry.created_at.timestamp_millis()),
        };

        self.collection
            .replace_one(doc! { "_id": key }, doc)
            .upsert(true)
            .await
            .map_err(|e| Error::Cache(format!("mongodb set 失败：{e}")))?;

        Ok(())
    }

    fn name(&self) -> &str {
        "mongodb"
    }
}
