//! Pool creation, opening, component wiring, outbox recovery, and device lifecycle operations.

use crate::blob::NativeBlob;
use arc_swap::ArcSwapOption;
use contracts::replication::ReplicaId;
use filesystem::metadata::MetadataStore;
use model::{CachePadded, Error, ExponentialBackoff, Result};
use replication::slab::{BlockTransport, ShardTransport, SlabConfig, SlabFabric};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use volume::{Limits, Store, device::Group};

use super::{
    MAX_REGISTERED_ENTRIES, Pool, ShardedWeakRegistry,
    format::{self, FORMAT, FORMAT_KEY},
};

/// Live deferred-publication retry cadence after delivery or acknowledgement failures.
const PUBLICATION_RETRY_BACKOFF: ExponentialBackoff = ExponentialBackoff::from_millis(100, 10_000);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MetadataRole {
    User,
    System,
}

impl MetadataRole {
    const fn namespace(self) -> &'static [u8] {
        match self {
            Self::User => b"metadata",
            Self::System => b"system_metadata",
        }
    }
}

struct PoolMetadataStores {
    user: Arc<MetadataStore>,
    system: Arc<MetadataStore>,
}

impl PoolMetadataStores {
    fn open_with(
        store: &Arc<Store>,
        blob: &Arc<NativeBlob>,
        mut open_store: impl FnMut(volume::kv::Database) -> Result<MetadataStore>,
    ) -> Result<Self> {
        let allocator = Arc::clone(blob) as Arc<dyn contracts::OperationAllocator>;
        let mut attach = |role: MetadataRole| -> Result<Arc<MetadataStore>> {
            let db = volume::kv::Database::raw(Arc::clone(store), role.namespace())?;
            Ok(Arc::new(
                open_store(db)?
                    .with_operation_allocator(Arc::clone(&allocator))
                    .with_dataset_byte_accounting(role == MetadataRole::User),
            ))
        };
        Ok(Self {
            user: attach(MetadataRole::User)?,
            system: attach(MetadataRole::System)?,
        })
    }
}

impl Pool {
    pub fn create_image(path: impl AsRef<Path>, capacity: u64, limits: Limits) -> Result<Self> {
        Self::initialize_with_fabric(Group::create_image(path, capacity)?, limits, None)
    }

    pub fn create_self_contained_image(
        path: impl AsRef<Path>,
        capacity: u64,
        limits: Limits,
    ) -> Result<Self> {
        Self::initialize_with_fabric(
            Group::create_self_contained_image(path, capacity)?,
            limits,
            None,
        )
    }

    /// Destructive self-contained raw-device formatting is explicit; callers must obtain operator authorization.
    pub fn format_device(path: impl AsRef<Path>, limits: Limits) -> Result<Self> {
        Self::initialize_with_fabric(Group::format_self_contained_raw(path)?, limits, None)
    }

    pub fn format_device_if_blank(path: impl AsRef<Path>, limits: Limits) -> Result<Self> {
        Self::initialize_with_fabric(
            Group::format_self_contained_raw_if_blank(path)?,
            limits,
            None,
        )
    }

    pub(crate) fn initialize_with_fabric(
        group: Group,
        limits: Limits,
        fabric: Option<Arc<replication::slab::SlabFabric>>,
    ) -> Result<Self> {
        let pool = Self::initialize_store_with_slab(group, limits, fabric)?;
        let lanes = pool.bind_to_shared()?;
        drop(lanes);
        Ok(pool)
    }

    pub fn initialize_store_with_slab(
        group: Group,
        limits: Limits,
        fabric: Option<Arc<replication::slab::SlabFabric>>,
    ) -> Result<Self> {
        if group.root().is_some() {
            return Err(Error::Conflict(
                "volume already contains application data".into(),
            ));
        }
        let store = Arc::new(Store::new(group, limits)?);
        approve_store_backings(&store)?;
        let fabric = match fabric {
            Some(f) => f,
            None => open_pool_slab_fabric(&store)?,
        };
        let blob = Arc::new(NativeBlob::initialize_with_fabric(
            Arc::clone(&store),
            fabric,
        )?);
        let metadata = PoolMetadataStores::open_with(&store, &blob, MetadataStore::initialize)?;
        store.transaction(|tx| tx.put(FORMAT_KEY, FORMAT))?;
        Ok(Self::from_components(
            store,
            blob,
            metadata.user,
            metadata.system,
        ))
    }

    /// Open a settled Pool for direct COW tests and benchmarks.
    /// Fails closed if `BINDING` is missing, approval lanes are missing, or approvals are unsettled.
    pub fn open(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        Self::open_with_fabric(paths, limits, None)
    }

    pub fn open_with_fabric(
        paths: &[PathBuf],
        limits: Limits,
        fabric: Option<Arc<replication::slab::SlabFabric>>,
    ) -> Result<Self> {
        let store = Self::open_store(Group::open(paths)?, limits)?;
        if !Self::has_shared_binding_in(&store)? {
            return Err(Error::Conflict(
                "Pool has no shared approval binding".into(),
            ));
        }
        approve_store_backings(&store)?;
        let pool = Self::from_open_store_with_slab(store, fabric)?;
        let instance = pool.shared_binding()?;
        let lanes = pool.open_settled_lanes(instance)?;
        drop(lanes);
        pool.reconcile_publication_outbox()?;
        Ok(pool)
    }

    pub fn open_store(group: Group, limits: Limits) -> Result<Arc<Store>> {
        let store = Arc::new(Store::new(group, limits)?);
        format::check(store.get(FORMAT_KEY)?.as_deref())?;
        Ok(store)
    }

    pub fn open_store_with_profile(
        group: Group,
        limits: Limits,
        profile: &volume::StoreRuntimeProfile,
    ) -> Result<Arc<Store>> {
        let store = Arc::new(Store::new_with_profile(group, limits, profile)?);
        format::check(store.get(FORMAT_KEY)?.as_deref())?;
        Ok(store)
    }

    pub fn from_open_store_with_slab(
        store: Arc<Store>,
        fabric: Option<Arc<replication::slab::SlabFabric>>,
    ) -> Result<Self> {
        let fabric = match fabric {
            Some(f) => f,
            None => open_pool_slab_fabric(&store)?,
        };
        let blob = Arc::new(NativeBlob::open_with_fabric(Arc::clone(&store), fabric)?);
        let metadata = PoolMetadataStores::open_with(&store, &blob, MetadataStore::open_database)?;
        Ok(Self::from_components(
            store,
            blob,
            metadata.user,
            metadata.system,
        ))
    }

    fn from_components(
        store: Arc<Store>,
        blob: Arc<NativeBlob>,
        metadata: Arc<MetadataStore>,
        system_metadata: Arc<MetadataStore>,
    ) -> Self {
        let objects = Arc::new(crate::storage::Storage::new(
            Arc::clone(&metadata),
            Arc::clone(&blob),
        ));
        let system_objects = Arc::new(crate::storage::Storage::new(
            Arc::clone(&system_metadata),
            Arc::clone(&blob),
        ));
        let default_user_objects =
            Self::build_user_service(&objects, &metadata, &blob, crate::blob::MAX_SMALL_BYTES);
        let protocol_service: Arc<dyn contracts::ObjectService> =
            Arc::new(crate::objects::SmallObjects::new(
                Arc::clone(&system_objects),
                system_metadata,
                Arc::clone(&blob),
                64 * 1024,
            ));
        Self {
            store,
            metadata,
            blob,
            objects,
            system_objects,
            default_user_objects,
            protocol_service,
            files: ShardedWeakRegistry::new(MAX_REGISTERED_ENTRIES),
            files_approval: CachePadded::new(ArcSwapOption::empty()),
            publication_retry: crate::storage::PublicationRetry::new(PUBLICATION_RETRY_BACKOFF),
        }
    }

    pub fn reconcile_publication_outbox(&self) -> Result<()> {
        for role in [self.objects.as_ref(), self.system_objects.as_ref()] {
            let mut recovered = 0usize;
            loop {
                let batch = role.reconcile_outbox(contracts::MAX_DECISION_BATCH)?;
                if batch.scanned == 0 {
                    break;
                }
                recovered = recovered.checked_add(batch.scanned).ok_or_else(|| {
                    Error::Corruption("decision outbox recovery count overflow".into())
                })?;
                if recovered > contracts::MAX_DECISION_OUTBOX {
                    return Err(Error::Corruption(
                        "decision outbox recovery exceeded capacity".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Live counterpart of the open-time [`Self::reconcile_publication_outbox`]: retry deferred
    /// publication notifications and acknowledgements on a running owner, one bounded batch per
    /// armed metadata role, with exponential backoff after failures.
    pub fn retry_deferred_publications(
        &self,
        now: Instant,
    ) -> Option<crate::storage::PublicationRetryAttempt> {
        self.publication_retry
            .tick(&[self.objects.as_ref(), self.system_objects.as_ref()], now)
    }

    pub fn publication_retry_progress(&self) -> crate::storage::PublicationRetryProgress {
        self.publication_retry.progress()
    }

    pub fn id(&self) -> [u8; 16] {
        self.store.id()
    }

    #[cfg(any(test, feature = "test-raw-store"))]
    pub fn raw_store(&self) -> Arc<Store> {
        Arc::clone(&self.store)
    }

    #[cfg(not(any(test, feature = "test-raw-store")))]
    pub(crate) fn raw_store(&self) -> Arc<Store> {
        Arc::clone(&self.store)
    }

    /// Extract the underlying [`Store`] for storage integration tests holding a compile-time
    /// [`volume::RawStoreTestCapability`] token.
    #[doc(hidden)]
    pub fn raw_store_with_cap(&self, _cap: volume::RawStoreTestCapability) -> Arc<Store> {
        Arc::clone(&self.store)
    }

    pub fn metadata(&self) -> Arc<MetadataStore> {
        Arc::clone(&self.metadata)
    }

    pub fn blob(&self) -> Arc<NativeBlob> {
        Arc::clone(&self.blob)
    }

    pub fn checkpoint(&self) -> Result<u64> {
        self.store.checkpoint()
    }

    pub fn drain(&self, timeout: Duration) -> Result<u64> {
        self.store.drain(timeout)
    }

    pub fn join_image(&self, path: impl AsRef<Path>, capacity: u64) -> Result<u32> {
        let id = self.store.join_image(path, capacity)?;
        self.blob.refresh_slab_capacity();
        Ok(id)
    }

    pub fn join_device(&self, path: impl AsRef<Path>) -> Result<u32> {
        let id = self.store.join_device(path)?;
        self.blob.refresh_slab_capacity();
        Ok(id)
    }

    pub fn grow_image(&self, device: u32, capacity: u64) -> Result<u64> {
        let generation = self.store.grow_image(device, capacity)?;
        self.blob.refresh_slab_capacity();
        Ok(generation)
    }

    pub fn grow_device(&self, device: u32) -> Result<u64> {
        let generation = self.store.grow_device(device)?;
        self.blob.refresh_slab_capacity();
        Ok(generation)
    }

    pub fn stats(&self) -> Result<volume::device::Stats> {
        self.store.stats()
    }

    pub fn validate_device_replacement(&self, device: u32) -> Result<()> {
        if device == 0 {
            return Err(Error::Conflict(
                "control member 0 hosts the embedded BlockContainer (MetaWal, approval lanes, and slab region) and cannot be replaced in place; drain and rebuild the replica via cluster recovery".into(),
            ));
        }
        Ok(())
    }

    /// Replace a member after the Pool has drained. Path-bound roles still own their devices.
    pub fn replace_device(
        &self,
        device: u32,
        target: impl AsRef<Path>,
        image_capacity: Option<u64>,
        progress: impl FnMut(u64, u64) -> Result<()>,
    ) -> Result<volume::device::ReplacementStats> {
        self.validate_device_replacement(device)?;
        let target_path = target.as_ref().to_path_buf();
        let stats = self.store.maintenance(|maintenance| {
            let _memory = maintenance.reserve_memory(3 * 1024 * 1024)?;
            maintenance
                .group()
                .replace_device(device, &target_path, image_capacity, progress)
        })?;
        self.blob.refresh_slab_capacity();
        Ok(stats)
    }
}
fn open_pool_slab_fabric(store: &Arc<Store>) -> Result<Arc<SlabFabric>> {
    let container = store.block_container();
    let replica = ReplicaId(container.replica_id());
    let transport = Arc::new(BlockTransport::new());
    transport.register_disk(
        replica,
        Arc::clone(container.slab_region()),
        container.disk_id(),
    );
    let capacity_bytes = container.superblock().capacity.max(1);
    let target =
        placement::replication::ReplicaTarget::local(replica, &container.pool_id(), capacity_bytes);
    let mut cfg = SlabConfig::new(vec![target]);
    cfg.fault_tolerance = 0;
    cfg.primary_hint = Some(replica);
    cfg.cache_budget_bytes = store.limits().cache_bytes;
    cfg.volume_store = Some(Arc::clone(store));
    cfg.meta_ring = Some(Arc::clone(
        container.ring_wal(volume::block_container::RingLane::MetaWal),
    ));
    Ok(Arc::new(SlabFabric::new(
        cfg,
        transport as Arc<dyn ShardTransport>,
    )?))
}

pub(crate) fn approve_store_backings(store: &Store) -> Result<()> {
    let backings = store.stable_backing_ids()?.ok_or_else(|| {
        Error::Conflict("opened Store backing devices have unknown identities".into())
    })?;
    store.approve_backings(&backings)
}

