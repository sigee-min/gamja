//! Pool `BranchStore`/`BranchOverlayView` bridge and `BranchObjectRouter` for `apps/agent`.

use contracts::{
    ObjectService,
    branch::{AsOfPoint, BRANCH_ENVELOPE_PREFIX, BranchId, BranchSelector},
    puts::VerifiedBufferedPut,
    shard::ReadReply,
};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectMutation, ObjectPage, PreparedReceipt,
    Result,
};
use objects::{
    BranchedObjectService, ObjectBranchStore, ObjectBranchView, decode_branch_object_key,
    encode_branch_object_key,
};
use parking_lot::Mutex;
use pool::{
    MicroStoreRouter, MicroStoreShard,
    branch::{BranchOverlayView, BranchStore},
};
use std::{
    collections::HashMap,
    io::{Read, Write},
    sync::Arc,
};

/// [`ObjectBranchView`] backed by Wave 1's [`pool::branch::BranchOverlayView`].
pub struct PoolObjectBranchView(BranchOverlayView);

impl ObjectBranchView for PoolObjectBranchView {
    fn branch_id(&self) -> &BranchId {
        self.0.branch_id()
    }

    fn as_of_generation(&self) -> u64 {
        self.0.as_of_generation()
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.0.get(key)
    }

    fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.0.put(key, value)
    }

    fn put_receipt(
        &self,
        key: &[u8],
        receipt: &PreparedReceipt,
        app_meta: &[u8],
        classify: &dyn Fn(Option<&[u8]>) -> Result<ObjectMutation>,
    ) -> Result<ObjectMutation> {
        self.0.put_receipt_with(key, receipt, app_meta, classify)
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        self.0.delete(key)
    }

    fn scan_prefix(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.0.scan_merged(prefix, after, limit)
    }
}

/// [`ObjectBranchStore`] backed by one [`MicroStoreShard`]'s replicated [`BranchStore`].
///
/// Every COW overlay mutation commits through the shard's [`KvDurabilityPort`] (`Runtime`):
/// Tier-1 quorum replication in `Primary` mode, fail-closed write fencing on `Follower`s.
#[derive(Clone)]
pub struct PoolObjectBranchStore {
    catalog: BranchStore,
}

impl PoolObjectBranchStore {
    /// Bind to `shard`'s replicated branch catalog (never a raw `volume::Store` handle).
    pub fn for_shard(shard: &MicroStoreShard) -> Self {
        Self {
            catalog: shard.branch_store(),
        }
    }
}

impl ObjectBranchStore for PoolObjectBranchStore {
    fn open_view(
        &self,
        branch_id: &BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<Arc<dyn ObjectBranchView>> {
        let view = self.catalog.open_view(branch_id, as_of)?;
        Ok(Arc::new(PoolObjectBranchView(view)))
    }

    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        self.catalog.resolve_as_of(as_of)
    }
}

struct ShardedBranchBackend {
    router: Arc<MicroStoreRouter>,
    inner: Arc<dyn ObjectService>,
    shards: Mutex<HashMap<u32, Arc<BranchedObjectService>>>,
}

impl ShardedBranchBackend {
    fn resolve(&self, dataset: DatasetId) -> Result<Arc<BranchedObjectService>> {
        self.on_shard(dataset, self.router.shard_for_dataset_healthy(dataset)?)
    }

    fn resolve_for_write(&self, dataset: DatasetId) -> Result<Arc<BranchedObjectService>> {
        self.on_shard(dataset, self.router.pin_dataset_healthy(dataset)?)
    }

    fn on_shard(
        &self,
        dataset: DatasetId,
        shard: Arc<MicroStoreShard>,
    ) -> Result<Arc<BranchedObjectService>> {
        shard.branch_store().check_dataset_history(dataset)?;
        let mut guard = self.shards.lock();
        if let Some(existing) = guard.get(&shard.shard_id) {
            return Ok(Arc::clone(existing));
        }
        let branch_store: Arc<dyn ObjectBranchStore> =
            Arc::new(PoolObjectBranchStore::for_shard(&shard));
        let svc = Arc::new(BranchedObjectService::new(
            Arc::clone(&self.inner),
            branch_store,
            shard.pool().blob(),
            shard.pool().metadata(),
        ));
        guard.insert(shard.shard_id, Arc::clone(&svc));
        Ok(svc)
    }
}

/// Zero-overhead `ObjectService` router: `main` requests bypass at `0ns`; `\x1ebr\x1e`
/// branch-qualified requests route through [`BranchedObjectService`] + [`PoolObjectBranchStore`].
pub struct BranchObjectRouter {
    inner: Arc<dyn ObjectService>,
    backend: ShardedBranchBackend,
}

impl BranchObjectRouter {
    /// Multi-disk constructor resolving `(store, blob, metadata)` per [`DatasetId`] from `router`.
    pub fn with_microstore(inner: Arc<dyn ObjectService>, router: Arc<MicroStoreRouter>) -> Self {
        Self {
            inner: Arc::clone(&inner),
            backend: ShardedBranchBackend {
                router,
                inner,
                shards: Mutex::new(HashMap::new()),
            },
        }
    }

    fn split_key(key: &str) -> Result<Option<(BranchSelector, &str)>> {
        if !key.starts_with(BRANCH_ENVELOPE_PREFIX) {
            return Ok(None);
        }
        decode_branch_object_key(key)
    }
}

impl ObjectService for BranchObjectRouter {
    fn merge_object(&self, request: contracts::branch_merge::ObjectMerge<'_>) -> Result<()> {
        if Self::split_key(request.key)?.is_some() {
            return Err(Error::InvalidArgument("merge target must be main".into()));
        }
        self.inner.merge_object(request)
    }

    contracts::delegate_object_service!(self => self.inner; cloning, publication);
    contracts::delegate_object_service!(
        self, key => when !key.starts_with(BRANCH_ENVELOPE_PREFIX) => self.inner;
        verified_frames,
        prepare_put,
    );

    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        if !key.starts_with(BRANCH_ENVELOPE_PREFIX) {
            return self.inner.open_read(dataset, key);
        }
        match decode_branch_object_key(key) {
            Ok(Some((sel, inner_key))) => {
                let branched = match self.backend.resolve(dataset) {
                    Ok(b) => b,
                    Err(e) => return Some(Err(e)),
                };
                branched
                    .open_read_branch(dataset, inner_key, Some(&sel))
                    .map(|res| {
                        res.map(|mut reply| {
                            reply.object.key = key.to_owned();
                            reply
                        })
                    })
            }
            Ok(None) => self.inner.open_read(dataset, key),
            Err(e) => Some(Err(e)),
        }
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        match Self::split_key(key)? {
            Some((sel, inner_key)) => {
                let mut info = self.backend.resolve(dataset)?.head_object_branch(
                    dataset,
                    inner_key,
                    Some(&sel),
                )?;
                info.key = key.to_owned();
                Ok(info)
            }
            None => self.inner.head_object(dataset, key),
        }
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        match Self::split_key(key)? {
            Some((sel, inner_key)) => {
                let outcome = self.backend.resolve_for_write(dataset)?.put_object_branch(
                    dataset,
                    inner_key,
                    input,
                    condition,
                    metadata,
                    Some(&sel),
                )?;
                outcome.map_info(|mut info| {
                    info.key = key.to_owned();
                    Ok(info)
                })
            }
            None => self
                .inner
                .put_object(dataset, key, input, condition, metadata),
        }
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        if !key.starts_with(BRANCH_ENVELOPE_PREFIX) {
            return self
                .inner
                .put_object_bytes(dataset, key, input, condition, metadata);
        }
        let mut slice = input;
        self.put_object(dataset, key, &mut slice, condition, metadata)
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        if !key.starts_with(BRANCH_ENVELOPE_PREFIX) {
            return self
                .inner
                .put_verified_buffered(dataset, key, input, condition, metadata);
        }
        let mut slice = input.as_slice();
        self.put_object(dataset, key, &mut slice, condition, metadata)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        match Self::split_key(&object.key)? {
            Some((sel, inner_key)) => {
                let mut clean = object.clone();
                clean.key = inner_key.to_owned();
                self.backend.resolve(object.dataset_id)?.get_range_branch(
                    &clean,
                    offset,
                    length,
                    output,
                    Some(&sel),
                )
            }
            None => self.inner.get_range(object, offset, length, output),
        }
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        match Self::split_key(key)? {
            Some((sel, inner_key)) => self.backend.resolve(dataset)?.delete_object_branch(
                dataset,
                inner_key,
                condition,
                Some(&sel),
            ),
            None => self.inner.delete_object(dataset, key, condition),
        }
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let Some((sel, inner_prefix)) = Self::split_key(prefix)? else {
            return self.inner.list_objects(dataset, prefix, after, limit);
        };
        let inner_after = match after {
            Some(a) => match Self::split_key(a)? {
                Some((_, ia)) => Some(ia.to_owned()),
                None => Some(a.to_owned()),
            },
            None => None,
        };
        let mut page = self.backend.resolve(dataset)?.list_objects_branch(
            dataset,
            inner_prefix,
            inner_after.as_deref(),
            limit,
            Some(&sel),
        )?;
        for obj in &mut page.objects {
            obj.key = encode_branch_object_key(&sel, &obj.key)?;
        }
        if let Some(cur) = page.next_cursor.as_mut() {
            *cur = encode_branch_object_key(&sel, cur)?;
        }
        Ok(page)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        match (Self::split_key(source)?, Self::split_key(destination)?) {
            (None, None) => self.inner.rename_object(dataset, source, destination),
            (Some((src_sel, inner_src)), Some((dst_sel, inner_dst))) if src_sel == dst_sel => self
                .backend
                .resolve_for_write(dataset)?
                .rename_object_branch(dataset, inner_src, inner_dst, Some(&src_sel)),
            _ => Err(Error::InvalidArgument(
                "rename source and destination must use the same branch selector".into(),
            )),
        }
    }
}
