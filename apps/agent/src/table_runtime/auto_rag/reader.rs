use crate::{
    catalog::{Catalog, bucket::owner_source},
    runtime::microstore_routing::MicroStoreTableRouter,
};
use contracts::{
    ObjectService,
    containers::{BucketInstance, Directory},
    object_meta,
};
use model::{DatasetId, Error, Result};
use std::sync::Arc;

/// One key-ordered bucket entry returned by [`AutoRagObjectReader::list_objects`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoRagListedObject {
    pub key: String,
    pub etag: String,
    pub content_type: Option<String>,
    pub size: u64,
}

/// Abstracts object payload reads and key-ordered bucket listing for Auto-RAG ingest,
/// resumable backfill, and reconciliation.
pub trait AutoRagObjectReader: Send + Sync {
    /// Offline readers cannot attest to bucket ownership.
    fn verified_owner(&self, _bucket: &str) -> Result<Option<(String, BucketInstance)>> {
        Err(Error::Unauthorized)
    }

    /// Offline payload readers have no catalog authority.
    fn authority(self: Arc<Self>) -> Option<Arc<dyn table::auto_rag::SourceAuthority>> {
        None
    }

    /// Returns `None` when the current object exceeds the requested size limit.
    fn read_object(
        &self,
        bucket: &str,
        object_key: &str,
        dataset_hint: Option<DatasetId>,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>>;

    /// List objects in `bucket` in lexicographical key order starting strictly after `after`.
    ///
    /// Returns `(objects, next_cursor)`. Default returns empty for minimal read-only test mocks.
    fn list_objects(
        &self,
        _bucket: &str,
        _prefix: &str,
        _after: Option<&str>,
        _limit: usize,
    ) -> Result<(Vec<AutoRagListedObject>, Option<String>)> {
        Ok((Vec::new(), None))
    }
}

/// Reads and lists S3 objects directly from `Catalog` + local `ObjectService` on `gamja-agent`.
pub struct CatalogAutoRagObjectReader {
    catalog: Arc<Catalog>,
    objects: Arc<dyn ObjectService>,
    tables: std::sync::Weak<MicroStoreTableRouter>,
}

impl CatalogAutoRagObjectReader {
    pub fn new(catalog: Arc<Catalog>, objects: Arc<dyn ObjectService>) -> Self {
        Self {
            catalog,
            objects,
            tables: Default::default(),
        }
    }
    pub(crate) fn with_tables(mut self, tables: &Arc<MicroStoreTableRouter>) -> Self {
        self.tables = Arc::downgrade(tables);
        self
    }
}

impl table::auto_rag::SourceAuthority for CatalogAutoRagObjectReader {
    fn dataset(&self, bucket: &str) -> Result<DatasetId> {
        self.catalog.bucket(bucket)
    }

    fn head(&self, dataset: DatasetId, key: &str) -> Result<Option<model::ObjectInfo>> {
        match self.objects.head_object(dataset, key) {
            Ok(info) => Ok(Some(info)),
            Err(Error::NotFound) => {
                // A missing dataset or route can also return NotFound.
                // Require a successful listing in this exact dataset.
                let page = self.objects.list_objects(dataset, key, None, 1)?;
                if (page.objects.is_empty() && page.next_cursor.is_some())
                    || page
                        .objects
                        .iter()
                        .any(|o| o.key == key || o.dataset_id != dataset)
                {
                    return Err(Error::conflict("ambiguous Auto-RAG object absence"));
                }
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    fn read(&self, info: &model::ObjectInfo) -> Result<(Vec<u8>, String, Option<String>)> {
        let meta = object_meta::decode_object(info)?;
        let len = usize::try_from(info.size)
            .map_err(|_| Error::InvalidArgument("object size exceeds usize".into()))?;
        let mut buf = vec![0; len];
        let mut out = buf.as_mut_slice();
        if len > 0 {
            self.objects.get_range(info, 0, info.size, &mut out)?;
        }
        if !out.is_empty() {
            return Err(Error::conflict("short Auto-RAG object read"));
        }
        Ok((
            buf,
            meta.etag,
            (!meta.content_type.is_empty()).then_some(meta.content_type),
        ))
    }
}

impl AutoRagObjectReader for CatalogAutoRagObjectReader {
    fn verified_owner(&self, bucket: &str) -> Result<Option<(String, BucketInstance)>> {
        let current = match self.catalog.bucket_instance(bucket) {
            Ok(instance) => instance,
            Err(Error::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        owner_source(&self.tables.upgrade().ok_or(Error::Unauthorized)?)
            .verified_owner(bucket, current)
    }

    fn authority(self: Arc<Self>) -> Option<Arc<dyn table::auto_rag::SourceAuthority>> {
        Some(self)
    }

    fn read_object(
        &self,
        bucket: &str,
        key: &str,
        hint: Option<DatasetId>,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        use table::auto_rag::SourceAuthority;
        let dataset = self.dataset(bucket)?;
        if hint.is_some_and(|id| id != dataset) {
            return Err(Error::conflict("Auto-RAG bucket binding changed"));
        }
        let info = self.head(dataset, key)?.ok_or(Error::NotFound)?;
        if info.size > max_bytes {
            return Ok(None);
        }
        self.read(&info).map(|(bytes, _, _)| Some(bytes))
    }

    fn list_objects(
        &self,
        bucket: &str,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<AutoRagListedObject>, Option<String>)> {
        if limit == 0 {
            return Ok((Vec::new(), None));
        }
        let dataset = self.catalog.bucket(bucket)?;
        let page = self.objects.list_objects(dataset, prefix, after, limit)?;
        let mut out = Vec::with_capacity(page.objects.len());
        for info in page.objects {
            let meta = object_meta::decode_object(&info)?;
            let content_type = (!meta.content_type.is_empty()).then_some(meta.content_type);
            out.push(AutoRagListedObject {
                key: info.key,
                etag: meta.etag,
                content_type,
                size: info.size,
            });
        }
        Ok((out, page.next_cursor))
    }
}
