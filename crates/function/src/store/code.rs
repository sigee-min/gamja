#![forbid(unsafe_code)]

use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use contracts::ObjectService;
use model::{
    DatasetId, ErrorKind, ObjectCondition, cache::ShardedWeightedClockCache, crypto::sha256,
};

use super::service_error;
use crate::{FunctionError, FunctionResult, record::CodeArtifact};

pub struct ObjectCodeBundleStore {
    inner: Arc<BundleStorage>,
}

struct BundleStorage {
    objects: Arc<dyn ObjectService>,
    dataset: DatasetId,
    cache: ShardedWeightedClockCache<String, Bytes>,
    // Synchronize cache fills with local deletes, including when callers cancel a request.
    io: parking_lot::RwLock<()>,
}

impl ObjectCodeBundleStore {
    /// The object service must already be bound to the agent's `protocol:function` scope.
    pub fn new(objects: Arc<dyn ObjectService>, dataset: DatasetId, code_cache_bytes: u64) -> Self {
        let budget = usize::try_from(code_cache_bytes).unwrap_or(usize::MAX);
        Self {
            inner: Arc::new(BundleStorage {
                objects,
                dataset,
                cache: ShardedWeightedClockCache::with_shards_and_min(budget, 1, 1),
                io: parking_lot::RwLock::new(()),
            }),
        }
    }

    async fn blocking<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&BundleStorage) -> FunctionResult<T> + Send + 'static,
    ) -> FunctionResult<T> {
        let storage = self.inner.clone();
        tokio::task::spawn_blocking(move || operation(&storage))
            .await
            .map_err(service_error)?
    }
}

impl BundleStorage {
    fn remember(&self, key: String, bytes: Bytes) {
        let weight = bytes.len().max(1);
        self.cache.insert(key, bytes, weight);
    }
}

impl ObjectCodeBundleStore {
    pub(crate) async fn put_bundle(
        &self,
        namespace: &str,
        function_name: &str,
        revision_id: &str,
        bytes: Bytes,
    ) -> FunctionResult<CodeArtifact> {
        let key = format!("code/{namespace}/{function_name}/{revision_id}");
        self.blocking(move |storage| {
            let _guard = storage.io.read();
            let code = CodeArtifact {
                blob_key: key.clone(),
                sha256_base64: STANDARD.encode(sha256(&bytes)),
                code_size: bytes.len() as u64,
            };
            storage
                .objects
                .put_object_bytes(storage.dataset, &key, &bytes, ObjectCondition::Missing, &[])
                .map_err(service_error)?;
            storage.remember(key, bytes);
            Ok(code)
        })
        .await
    }

    pub(crate) async fn get_bundle(&self, blob_key: &str) -> FunctionResult<Bytes> {
        if let Some(bytes) = self.inner.cache.get(blob_key) {
            return Ok(bytes);
        }
        let key = blob_key.to_owned();
        self.blocking(move |storage| {
            let _guard = storage.io.read();
            if let Some(bytes) = storage.cache.get(&key) {
                return Ok(bytes);
            }
            let map_err = |error: model::Error| {
                if error.kind() == ErrorKind::NotFound {
                    FunctionError::ResourceNotFound(format!("Code bundle {key} does not exist"))
                } else {
                    service_error(error)
                }
            };
            let object = storage
                .objects
                .head_object(storage.dataset, &key)
                .map_err(map_err)?;
            let mut output = Vec::new();
            storage
                .objects
                .get_range(&object, 0, object.size, &mut output)
                .map_err(map_err)?;
            if output.len() as u64 != object.size {
                return Err(service_error("incomplete object bundle read"));
            }
            let bytes = Bytes::from(output);
            storage.remember(key, bytes.clone());
            Ok(bytes)
        })
        .await
    }

    pub(crate) async fn delete_bundles(&self, blob_keys: &[String]) -> FunctionResult<()> {
        let keys = blob_keys.to_vec();
        self.blocking(move |storage| {
            let _guard = storage.io.write();
            let mut failure = None;
            for key in keys {
                storage.cache.invalidate(&key);
                if let Err(error) =
                    storage
                        .objects
                        .delete_object(storage.dataset, &key, ObjectCondition::Any)
                    && error.kind() != ErrorKind::NotFound
                {
                    failure.get_or_insert_with(|| service_error(error));
                }
            }
            failure.map_or(Ok(()), Err)
        })
        .await
    }
}
