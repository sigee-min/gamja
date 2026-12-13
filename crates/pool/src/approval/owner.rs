//! Unified live serving owner facade wrapping `Arc<Runtime>`.
use super::{DrainedShared, Runtime};
use crate::{Files, Pool};
use contracts::{ObjectService, block::BlockOwner, routing::ShardId};
use model::{DatasetId, Error, Result};
use std::{path::PathBuf, sync::Arc, time::Duration};
use volume::{Limits, Store, device::Group};

/// Unified live serving owner for both regular images and raw block devices.
pub struct Owner(Arc<Runtime>);

impl Owner {
    /// Open a bound Pool for live serving in one exclusive `Group` open.
    /// Fails closed if `BINDING` is missing or embedded approval lanes are missing/corrupt.
    pub fn open_for_serving(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        Self::open_for_serving_with_fabric(paths, limits, None)
    }

    pub fn open_for_serving_with_fabric(
        paths: &[PathBuf],
        limits: Limits,
        fabric: Option<Arc<replication::slab::SlabFabric>>,
    ) -> Result<Self> {
        let store = Pool::open_store(Group::open(paths)?, limits)?;
        crate::owner::lifecycle::approve_store_backings(&store)?;
        Self::open_bound_store_with_fabric(store, fabric)
    }

    /// Open a bound Pool for live serving with an explicit [`volume::StoreRuntimeProfile`]
    /// applied uniformly before serving traffic (`DeviceQueue`, `CommitQueue`, Zero-Knob budget,
    /// and shared `NodeJournalAdmission`). The primary catalog supplies retirement fences for
    /// quota baseline initialization on secondary shards, before journal recovery.
    pub fn open_for_serving_with_profile(
        paths: &[PathBuf],
        limits: Limits,
        fabric: Option<Arc<replication::slab::SlabFabric>>,
        profile: &volume::StoreRuntimeProfile,
        catalog: Option<&Store>,
    ) -> Result<Self> {
        let store = Pool::open_store_with_profile(Group::open(paths)?, limits, profile)?;
        crate::owner::lifecycle::approve_store_backings(&store)?;
        Pool::initialize_quota_baselines_on_store(&store, catalog)?;
        Self::open_bound_store_with_fabric(store, fabric)
    }

    pub fn open_bound_store_with_fabric(
        store: Arc<Store>,
        fabric: Option<Arc<replication::slab::SlabFabric>>,
    ) -> Result<Self> {
        let bound = Pool::open_bound_shared_with_fabric(store, fabric)?;
        bound.pool.reconcile_publication_outbox()?;
        Ok(Self(Runtime::from_shared_pool(bound)?))
    }

    pub fn pool(&self) -> &Pool {
        self.0.pool()
    }

    pub fn runtime(&self) -> &Arc<Runtime> {
        &self.0
    }

    pub fn into_runtime(self) -> Arc<Runtime> {
        self.0
    }

    pub fn id(&self) -> [u8; 16] {
        self.pool().id()
    }

    #[cfg(any(test, feature = "test-raw-store"))]
    pub fn raw_store(&self) -> Arc<Store> {
        self.pool().raw_store()
    }

    #[cfg(not(any(test, feature = "test-raw-store")))]
    pub(crate) fn raw_store(&self) -> Arc<Store> {
        self.pool().raw_store()
    }

    #[doc(hidden)]
    pub fn raw_store_with_cap(&self, cap: volume::RawStoreTestCapability) -> Arc<Store> {
        self.pool().raw_store_with_cap(cap)
    }

    pub fn stats(&self) -> Result<volume::device::Stats> {
        self.pool().stats()
    }

    pub fn validate_device_replacement(&self, device: u32) -> Result<()> {
        self.pool().validate_device_replacement(device)
    }

    pub fn contains_filesystem(&self, dataset: DatasetId) -> Result<bool> {
        self.pool().contains_filesystem(dataset)
    }

    pub fn filesystem(&self, dataset: DatasetId, create: bool) -> Result<Arc<Files>> {
        self.0.filesystem(dataset, create)
    }

    pub fn user_objects(&self) -> Arc<dyn ObjectService> {
        self.0.user_objects()
    }

    pub fn protocol_objects(&self, scope: &str) -> Result<Arc<dyn ObjectService>> {
        if scope == "registry" {
            return self.0.scoped_objects(scope);
        }
        self.pool().protocol_objects(scope)
    }

    pub fn tenant_protocol_objects(&self, scope: &str) -> Result<Arc<dyn ObjectService>> {
        self.pool().tenant_protocol_objects(scope)
    }

    pub fn block_owner(
        &self,
        shard: ShardId,
        frame_format: contracts::branch::BranchFrameFormatSource,
    ) -> Arc<dyn BlockOwner> {
        Arc::new(self.0.block_owner(shard, frame_format))
    }

    /// Drain this owner after ingress and approval workers have stopped, returning a
    /// guard keeping `Pool` and bound journal segments open for maintenance operations.
    pub fn drain_for_maintenance(self, timeout: Duration) -> Result<DrainedShared> {
        let runtime = Arc::try_unwrap(self.0).map_err(|_| {
            Error::Conflict("shared approval Runtime still has active references".into())
        })?;
        runtime.drain_into_maintenance(timeout)
    }

    /// Unwrap sole `Arc<Owner>` ownership and drain for maintenance.
    pub fn drain_arc_for_maintenance(owner: Arc<Self>, timeout: Duration) -> Result<DrainedShared> {
        let owner = Arc::try_unwrap(owner)
            .map_err(|_| Error::Conflict("serving Owner still has active references".into()))?;
        owner.drain_for_maintenance(timeout)
    }

    pub fn drain(self, timeout: Duration) -> Result<u64> {
        Ok(self.drain_for_maintenance(timeout)?.generation())
    }
}
