use crate::{
    catalog::{Catalog, bucket::owner_source},
    runtime::microstore_routing::MicroStoreTableRouter,
};
use contracts::{
    MAX_OBJECT_BATCH, ObjectService,
    auto_rag::AutoRagPolicy,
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
        if !within_object_limit(info.size, max_bytes) {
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

/// Single agent-side object size gate shared by live reads, backfill, and reconcile.
pub(super) fn within_object_limit(size: u64, max_bytes: u64) -> bool {
    size <= max_bytes
}

/// Ordered, coalesced, pairwise-disjoint UTF-8 byte-prefix ranges for `policy`.
///
/// An empty `Vec` means the intersection of `prefix_filter` and `include_prefixes` is empty
/// (distinct from unrestricted `[""]`).
fn policy_ranges(policy: &AutoRagPolicy) -> Vec<String> {
    if !policy.enabled {
        return Vec::new();
    }
    let mandatory = policy.prefix_filter.as_str();
    let mut candidates: Vec<&str> = if policy.include_prefixes.is_empty() {
        vec![mandatory]
    } else {
        policy
            .include_prefixes
            .iter()
            .filter_map(|inc| {
                let inc = inc.as_str();
                if inc.starts_with(mandatory) {
                    Some(inc)
                } else if mandatory.starts_with(inc) {
                    Some(mandatory)
                } else {
                    None
                }
            })
            .collect()
    };
    candidates.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let mut coalesced: Vec<String> = Vec::with_capacity(candidates.len());
    for pfx in candidates {
        if coalesced
            .last()
            .is_some_and(|prev| pfx.starts_with(prev.as_str()))
        {
            continue;
        }
        coalesced.push(pfx.to_owned());
    }
    coalesced
}

fn validate_listed_page(
    prefix: &str,
    after: Option<&str>,
    limit: usize,
    page: &[AutoRagListedObject],
    next_cursor: Option<&str>,
) -> Result<()> {
    if page.len() > limit {
        return Err(Error::corruption(
            "auto-rag object listing exceeded requested page limit",
        ));
    }
    if page.is_empty() && next_cursor.is_some() {
        return Err(Error::corruption(
            "auto-rag object listing returned an empty page with a continuation cursor",
        ));
    }
    let mut prev = after;
    for obj in page {
        if !obj.key.starts_with(prefix) {
            return Err(Error::corruption(
                "auto-rag object listing returned a key outside the requested prefix",
            ));
        }
        if let Some(prev_key) = prev
            && obj.key.as_bytes() <= prev_key.as_bytes()
        {
            return Err(Error::corruption(
                "auto-rag object listing was not strictly ordered or made no progress",
            ));
        }
        prev = Some(obj.key.as_str());
    }
    if let Some(cursor) = next_cursor {
        if !cursor.starts_with(prefix) {
            return Err(Error::corruption(
                "auto-rag object listing cursor escaped the requested prefix",
            ));
        }
        if let Some(prev_key) = after
            && cursor.as_bytes() <= prev_key.as_bytes()
        {
            return Err(Error::corruption(
                "auto-rag object listing cursor made no progress",
            ));
        }
        if let Some(last) = page.last()
            && cursor.as_bytes() != last.key.as_bytes()
        {
            return Err(Error::corruption(
                "auto-rag object listing cursor did not match last object key",
            ));
        }
    }
    Ok(())
}

/// Look up `key` by exact prefix listing of limit 1, rejecting invalid or non-progress pages.
pub(super) fn list_exact_object(
    reader: &dyn AutoRagObjectReader,
    bucket: &str,
    key: &str,
) -> Result<Option<AutoRagListedObject>> {
    let (page, next) = reader.list_objects(bucket, key, None, 1)?;
    validate_listed_page(key, None, 1, &page, next.as_deref())?;
    Ok(page.into_iter().next().filter(|obj| obj.key == key))
}

/// One bounded, globally key-ordered page returned by [`PolicyObjectCursor`].
pub(super) struct PolicyObjectPage {
    pub(super) objects: Vec<AutoRagListedObject>,
    pub(super) cursor_after_key: Option<String>,
    pub(super) has_more: bool,
    pub(super) raw_count: usize,
}

/// Single ordered, resumable listing cursor over a policy's coalesced prefix ranges.
pub(super) struct PolicyObjectCursor {
    ranges: Vec<String>,
    next_range: usize,
    range_after: Option<String>,
    last_cursor: Option<String>,
}

impl PolicyObjectCursor {
    pub(super) fn new(policy: &AutoRagPolicy, after: Option<&str>) -> Self {
        let ranges = policy_ranges(policy);
        let (next_range, range_after) = match after {
            None => (0, None),
            Some(cursor) => {
                let mut idx = 0;
                while idx < ranges.len()
                    && cursor.as_bytes() > ranges[idx].as_bytes()
                    && !cursor.starts_with(ranges[idx].as_str())
                {
                    idx += 1;
                }
                if idx < ranges.len() && cursor.starts_with(ranges[idx].as_str()) {
                    (idx, Some(cursor.to_owned()))
                } else {
                    (idx, None)
                }
            }
        };
        Self {
            ranges,
            next_range,
            range_after,
            last_cursor: after.map(str::to_owned),
        }
    }

    pub(super) fn is_done(&self) -> bool {
        self.next_range >= self.ranges.len()
    }

    /// Fetch one validated, policy-filtered listing page from the current prefix range.
    pub(super) fn next_range_page(
        &mut self,
        reader: &dyn AutoRagObjectReader,
        policy: &AutoRagPolicy,
        limit: usize,
    ) -> Result<PolicyObjectPage> {
        let Some(prefix) = self.ranges.get(self.next_range) else {
            return Ok(PolicyObjectPage {
                objects: Vec::new(),
                cursor_after_key: self.last_cursor.clone(),
                has_more: false,
                raw_count: 0,
            });
        };
        let limit = limit.clamp(1, MAX_OBJECT_BATCH);
        let bucket = &policy.source_bucket;
        let after = self.range_after.as_deref();
        let (raw, raw_next) = reader.list_objects(bucket, prefix, after, limit)?;
        validate_listed_page(prefix, after, limit, &raw, raw_next.as_deref())?;
        let raw_count = raw.len();
        let last_raw = raw.last().map(|o| o.key.clone());
        let range_next =
            raw_next.or_else(|| (raw_count >= limit).then(|| last_raw.clone()).flatten());
        let objects = raw
            .into_iter()
            .filter(|obj| policy.matches_object(bucket, &obj.key))
            .collect();
        if let Some(next_key) = range_next {
            self.range_after = Some(next_key.clone());
            self.last_cursor = Some(next_key);
        } else {
            if let Some(last) = last_raw {
                self.last_cursor = Some(last);
            }
            self.next_range += 1;
            self.range_after = None;
        }
        Ok(PolicyObjectPage {
            objects,
            cursor_after_key: self.last_cursor.clone(),
            has_more: !self.is_done(),
            raw_count,
        })
    }

    /// Fetch at most `page_limit.clamp(1, MAX_OBJECT_BATCH)` raw objects across ordered ranges,
    /// filtering matches with [`AutoRagPolicy::matches_object`] while preserving cursor progress.
    pub(super) fn next_page(
        &mut self,
        reader: &dyn AutoRagObjectReader,
        policy: &AutoRagPolicy,
        page_limit: usize,
    ) -> Result<PolicyObjectPage> {
        let mut objects = Vec::new();
        let mut remaining = page_limit.clamp(1, MAX_OBJECT_BATCH);
        let mut raw_count = 0usize;
        while !self.is_done() && remaining > 0 {
            let page = self.next_range_page(reader, policy, remaining)?;
            raw_count += page.raw_count;
            objects.extend(page.objects);
            remaining = remaining.saturating_sub(page.raw_count);
            if self.range_after.is_some() {
                break;
            }
        }
        Ok(PolicyObjectPage {
            objects,
            cursor_after_key: self.last_cursor.clone(),
            has_more: !self.is_done(),
            raw_count,
        })
    }
}
