//! In-memory `PersistentState` test helpers for unit tests in `crates/s3`.

use std::{collections::BTreeMap, sync::Arc};

use contracts::table::PlatformTableClient;
use contracts_test_support::MemTable;
use model::{DatasetId, Error, Result};

use crate::PersistentState;

pub fn mem_tables() -> PlatformTableClient {
    PlatformTableClient::from_unified(Arc::new(MemTable::new()))
}

pub fn in_memory_persistent_state() -> PersistentState {
    PersistentState {
        tables: mem_tables(),
        parts: Arc::new(contracts_test_support::MemObjects::default()),
    }
}

pub struct StaticBucketDirectory {
    buckets: parking_lot::RwLock<BTreeMap<String, DatasetId>>,
    next_id: std::sync::atomic::AtomicU64,
}

impl StaticBucketDirectory {
    pub fn new(buckets: impl IntoIterator<Item = (&'static str, DatasetId)>) -> Arc<Self> {
        let map: BTreeMap<String, DatasetId> = buckets
            .into_iter()
            .map(|(name, ds)| (name.to_owned(), ds))
            .collect();
        let max_id = map.values().map(|d| d.0).max().unwrap_or(0);
        Arc::new(Self {
            buckets: parking_lot::RwLock::new(map),
            next_id: std::sync::atomic::AtomicU64::new(max_id + 1),
        })
    }

    pub fn empty() -> Arc<Self> {
        Self::new([])
    }
}

impl contracts::containers::Directory for StaticBucketDirectory {
    fn containers(
        &self,
        kind: contracts::containers::Kind,
    ) -> Result<Vec<contracts::containers::Container>> {
        if kind != contracts::containers::Kind::Bucket {
            return Ok(Vec::new());
        }
        Ok(self
            .buckets
            .read()
            .iter()
            .map(|(name, ds)| contracts::containers::Container {
                kind: contracts::containers::Kind::Bucket,
                id: name.clone(),
                name: name.clone(),
                dataset: ds.0,
                revision: 1,
                slot: 0,
                read_only: false,
                creation_token: None,
            })
            .collect())
    }

    fn create(
        &self,
        req: contracts::containers::Create,
    ) -> Result<contracts::containers::Container> {
        let mut map = self.buckets.write();
        if map.contains_key(&req.name) {
            return Err(Error::Conflict("bucket exists".into()));
        }
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        map.insert(req.name.clone(), DatasetId(id));
        Ok(contracts::containers::Container {
            kind: contracts::containers::Kind::Bucket,
            id: req.name.clone(),
            name: req.name,
            dataset: id,
            revision: 1,
            slot: 0,
            read_only: req.read_only,
            creation_token: None,
        })
    }

    fn delete(&self, _kind: contracts::containers::Kind, name: &str, _revision: u64) -> Result<()> {
        self.buckets
            .write()
            .remove(name)
            .map(|_| ())
            .ok_or(Error::NotFound)
    }

    fn enter(&self, _dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }

    fn bucket(&self, name: &str) -> Result<DatasetId> {
        self.buckets
            .read()
            .get(name)
            .copied()
            .ok_or(Error::NotFound)
    }
}

pub struct AllowAllTestProvider {
    pub access_key: String,
    pub secret_key: String,
}

impl AllowAllTestProvider {
    pub fn arc(access_key: &str, secret_key: &str) -> Arc<dyn crate::CredentialProvider> {
        Arc::new(Self {
            access_key: access_key.to_owned(),
            secret_key: secret_key.to_owned(),
        })
    }
}

#[async_trait::async_trait]
impl crate::CredentialProvider for AllowAllTestProvider {
    async fn lookup(&self, access_key: &str) -> Result<Option<crate::SigningCredential>> {
        Ok(
            (access_key == self.access_key).then(|| crate::SigningCredential {
                secret_key: self.secret_key.as_str().into(),
                session_token: None,
                expires_at: None,
                principal: format!("user:{access_key}"),
            }),
        )
    }

    async fn authorize(&self, access_key: &str, _: Option<&str>, _: &str, _: &str) -> Result<bool> {
        Ok(access_key == self.access_key)
    }
}

#[cfg(feature = "test-support")]
impl crate::notification::SqsEventDispatcher for contracts_test_support::RecordingSqs {
    fn dispatch_event(
        &self,
        queue_arn: String,
        bucket: String,
        body_json: String,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        let res = self.record_message(contracts::sqs::SendMessageReq {
            queue_url: queue_arn,
            message_body: body_json,
            delay_seconds: None,
            message_attributes: std::collections::BTreeMap::from([(
                "bucket".to_owned(),
                contracts::sqs::SqsMessageAttributeValue {
                    data_type: "String".to_owned(),
                    string_value: Some(bucket),
                    binary_value: None,
                    string_list_values: Vec::new(),
                    binary_list_values: Vec::new(),
                },
            )]),
            message_system_attributes: std::collections::BTreeMap::new(),
            message_deduplication_id: None,
            message_group_id: None,
        });
        Box::pin(async move { res.map(|_| ()) })
    }
}

#[cfg(feature = "test-support")]
pub mod http;
