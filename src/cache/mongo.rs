//! MongoDB persistence store (L2).
//!
//! Documents are stored in a single collection with the shape:
//!
//! ```javascript
//! {
//!     _id: "sha256...",           // cache key
//!     payload_hash: "sha256...",  // verified on read
//!     report: { ... },            // ScanReport
//!     created_at: ISODate("...")
//! }
//! ```
//!
//! Indexes are created on `created_at` for time-range queries and cleanup.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures::stream::TryStreamExt;
use mongodb::bson::{doc, Document};
use mongodb::options::IndexOptions;
use mongodb::{Client, Collection, IndexModel};

use crate::cache::{CacheStore, CachedEntry};
use crate::config::PersistenceConfig;
use crate::{Error, Result};

/// A MongoDB-backed persistence store.
pub struct MongoStore {
    collection: Collection<Document>,
}

impl MongoStore {
    /// Connect and ensure indexes exist.
    pub async fn connect(cfg: &PersistenceConfig) -> Result<Self> {
        let client = Client::with_uri_str(&cfg.url)
            .await
            .map_err(|e| Error::Cache(format!("mongodb connect failed: {e}")))?;

        let database = client
            .default_database()
            .unwrap_or_else(|| client.database("zephyr"));

        let collection = database.collection::<Document>(&cfg.table);
        let store = Self { collection };
        store.ensure_indexes().await?;
        Ok(store)
    }

    /// Create the indexes used for time-range queries.
    async fn ensure_indexes(&self) -> Result<()> {
        let index = IndexModel::builder()
            .keys(doc! { "created_at": 1 })
            .options(IndexOptions::builder().build())
            .build();

        self.collection
            .create_index(index)
            .await
            .map_err(|e| Error::Cache(format!("mongodb index creation failed: {e}")))?;

        Ok(())
    }

    /// Query entries created within a time range.
    ///
    /// Used for audit and cleanup. Returns entries ordered oldest first.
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
            .map_err(|e| Error::Cache(format!("mongodb query failed: {e}")))?;

        let mut entries = Vec::new();
        while let Some(doc) = cursor
            .try_next()
            .await
            .map_err(|e| Error::Cache(format!("mongodb cursor failed: {e}")))?
        {
            entries.push(document_to_entry(doc)?);
        }

        Ok(entries)
    }

    /// Delete entries older than a cutoff. Returns the number removed.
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
            .map_err(|e| Error::Cache(format!("mongodb purge failed: {e}")))?;

        Ok(result.deleted_count)
    }
}

/// Convert a stored document into a [`CachedEntry`].
fn document_to_entry(doc: Document) -> Result<CachedEntry> {
    let payload_hash = doc
        .get_str("payload_hash")
        .map_err(|e| Error::Cache(format!("document missing payload_hash: {e}")))?
        .to_owned();

    let report_bson = doc
        .get("report")
        .ok_or_else(|| Error::Cache("document missing report".into()))?;

    let report: crate::pipeline::ScanReport = mongodb::bson::from_bson(report_bson.clone())
        .map_err(|e| Error::Cache(format!("stored report is corrupt: {e}")))?;

    let created_at = doc
        .get_datetime("created_at")
        .map_err(|e| Error::Cache(format!("document missing created_at: {e}")))?
        .timestamp_millis();
    let created_at = DateTime::from_timestamp_millis(created_at)
        .ok_or_else(|| Error::Cache("created_at out of range".into()))?;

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
            .map_err(|e| Error::Cache(format!("mongodb get failed: {e}")))?;

        match doc {
            Some(doc) => Ok(Some(document_to_entry(doc)?)),
            None => Ok(None),
        }
    }

    async fn set(&self, key: &str, entry: &CachedEntry) -> Result<()> {
        let report_bson = mongodb::bson::to_bson(&entry.report)
            .map_err(|e| Error::Cache(format!("serialize report failed: {e}")))?;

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
            .map_err(|e| Error::Cache(format!("mongodb set failed: {e}")))?;

        Ok(())
    }

    fn name(&self) -> &str {
        "mongodb"
    }
}
