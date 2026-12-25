//! Physical disk-to-Micro-Store linear scaling, shared-fabric composition, and consistent routing.
//!
//! Each physical disk maps to one or more independent [`MicroStoreShard`] instances:
//! - [`MediaClass::Hdd`] ALWAYS maps to strictly `1` Micro-Store per disk.
//! - [`MediaClass::Ssd`] and [`MediaClass::Nvme`] map to `shards_override.unwrap_or(...)`
//!   independent Micro-Stores, each backed by a self-contained 4-region block container
//!   with embedded approval lanes and zero cross-shard lock contention.
#![forbid(unsafe_code)]

mod disks;
mod health;
mod provision;
mod quorum_sync;
mod routing;
pub(crate) use routing::read_persisted_shard_id;
mod shard;

#[cfg(any(test, feature = "test-raw-store"))]
pub use provision::create_missing_images;
pub use provision::{
    ClaimedDisk, DiskSpec, PrimaryDiskMicroStoreSpec, PrimaryMicroStoreSpec, claim_disks,
    open_primary_shard_store,
};
pub use routing::{projection_route_key, sqs_queue_route_key};

use crate::{
    Pool,
    approval::{Owner, Runtime},
};
use arc_swap::ArcSwap;
use contracts::{
    replication::ReplicaId, s3_events::S3EventSubscriberLookup, storage::KvDurabilityPort,
};
use disks::DUPLICATE_DISK_ID;
use model::{CachePadded, DatasetId, Error, Result};
use placement::MediaClass;
use provision::open_disk_shards;
use replication::slab::SlabFabric;
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
use std::{
    collections::BTreeSet,
    ops::Deref,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, OnceLock, atomic::AtomicU32},
};
use volume::{
    Limits, Store, StoreRuntimeProfile, block_container::BlockSlabRegion, budget::MemoryBudget,
};

/// Configuration controlling Micro-Store provisioning per media class.
#[derive(Clone, Debug)]
pub struct MicroStoreConfig {
    pub limits: Limits,
    pub runtime_profile: StoreRuntimeProfile,
    pub nvme_shards_per_disk: usize,
    pub ssd_shards_per_disk: usize,
}

impl Default for MicroStoreConfig {
    fn default() -> Self {
        let limits = Limits::default();
        let runtime_profile = StoreRuntimeProfile::from_limits(&limits);
        Self {
            limits,
            runtime_profile,
            nvme_shards_per_disk: 1,
            ssd_shards_per_disk: 1,
        }
    }
}

impl MicroStoreConfig {
    /// Validate configuration bounds.
    pub fn validate(&self) -> Result<()> {
        self.runtime_profile.validate()?;
        if self.nvme_shards_per_disk == 0 || self.ssd_shards_per_disk == 0 {
            return Err(Error::InvalidArgument(
                "micro-store shards per disk must be >= 1".into(),
            ));
        }
        Ok(())
    }

    /// Resolve the number of independent Micro-Store shards created for `disk`.
    ///
    /// [`MediaClass::Hdd`] ALWAYS yields `1` shard per disk regardless of `shards_override`.
    pub fn shard_count_for(&self, disk: &DiskSpec) -> Result<usize> {
        if disk.shards_override == Some(0) {
            return Err(Error::InvalidArgument(
                "micro-store shards_override must be >= 1".into(),
            ));
        }
        let count = match disk.media_class {
            MediaClass::Hdd => 1,
            MediaClass::Ssd => disk.shards_override.unwrap_or(self.ssd_shards_per_disk),
            MediaClass::Nvme => disk.shards_override.unwrap_or(self.nvme_shards_per_disk),
        };
        if count == 0 {
            return Err(Error::InvalidArgument(
                "micro-store shard count must be >= 1".into(),
            ));
        }
        Ok(count)
    }
}

/// One independent Micro-Store shard owning its own COW root, approval journal, and physical I/O.
pub struct MicroStoreShard {
    pub shard_id: u32,
    pub disk_id: String,
    pub media_class: MediaClass,
    pub replica_id: ReplicaId,
    pub slab_region: Arc<BlockSlabRegion>,
    pub(crate) store: Arc<Store>,
    /// First-class shared-approval serving [`Owner`] backed by this shard's embedded
    /// `BlockContainer` approval lanes (`ApprovalLane0` / `ApprovalLane1`).
    pub owner: Arc<Owner>,
    pub(crate) health: health::ShardHealthState,
}

impl MicroStoreShard {
    /// Borrow the underlying [`Pool`] owned by this shard's [`Owner`].
    pub fn pool(&self) -> &Pool {
        self.owner.pool()
    }

    /// Borrow this shard's Tier-1 [`Runtime`].
    pub fn runtime(&self) -> &Arc<Runtime> {
        self.owner.runtime()
    }

    /// Return this shard's canonical [`KvDurabilityPort`] backed by its [`Runtime`].
    pub fn kv_durability(&self) -> Arc<dyn KvDurabilityPort> {
        Arc::clone(self.owner.runtime()) as Arc<dyn KvDurabilityPort>
    }

    /// Return this shard's approved user object service.
    pub fn user_objects(&self) -> Arc<dyn contracts::ObjectService> {
        self.owner.user_objects()
    }

    /// Return a tenant-scoped protocol object service (`tenant:s3-parts`, `tenant:web-multipart-parts`).
    pub fn tenant_protocol_objects(
        &self,
        scope: &str,
    ) -> Result<Arc<dyn contracts::ObjectService>> {
        self.owner.tenant_protocol_objects(scope)
    }

    /// Return a system-scoped protocol object service without shared approval.
    pub fn protocol_objects(&self, scope: &str) -> Result<Arc<dyn contracts::ObjectService>> {
        self.owner.protocol_objects(scope)
    }

    /// Open or create a POSIX filesystem on this shard through its [`Owner`].
    pub fn filesystem(&self, dataset: DatasetId, create: bool) -> Result<Arc<crate::Files>> {
        self.owner.filesystem(dataset, create)
    }

    /// Open or create a `FilesPort` on this shard through its [`Owner`].
    pub fn files_port(
        &self,
        dataset: DatasetId,
        create: bool,
    ) -> Result<Arc<dyn contracts::files::FilesPort>> {
        Ok(self.filesystem(dataset, create)?)
    }

    /// Open an approved [`crate::approval::Block`] handle on this shard.
    pub fn block_owner(&self, shard: contracts::routing::ShardId) -> crate::approval::Block {
        self.owner.runtime().block_owner(shard)
    }

    /// Open a shard-scoped [`crate::projection::ProjectionStore`] wired to this shard's [`KvDurabilityPort`].
    pub fn projection_store(&self) -> crate::projection::ProjectionStore {
        self.owner
            .pool()
            .projection_store()
            .with_durability(self.kv_durability())
    }

    /// Open a shard-scoped [`crate::branch::BranchStore`] wired to this shard's [`Runtime`].
    pub fn branch_store(&self) -> crate::branch::BranchStore {
        crate::branch::BranchStore::with_runtime(
            Arc::clone(&self.store),
            Arc::clone(self.owner.runtime()),
        )
    }

    /// Open a shard-scoped [`crate::backup::WormLockStore`] wired to this shard's [`SlabPort`]
    /// and replicated [`KvDurabilityPort`].
    pub fn worm_lock_store(&self) -> crate::backup::WormLockStore {
        crate::backup::WormLockStore::with_slab(
            Arc::clone(&self.store),
            Arc::clone(self.pool().blob().slab()),
        )
        .with_durability(self.kv_durability())
    }
}

/// Borrowed guard exposing the currently mounted [`MicroStoreShard`] slice without incrementing `Arc` refcounts.
struct ShardSliceGuard(arc_swap::Guard<Arc<routing::RouterTopology>>);

impl Deref for ShardSliceGuard {
    type Target = [Arc<MicroStoreShard>];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.0.shards.as_slice()
    }
}

/// Consistent BLAKE3 router across physical-disk-backed [`MicroStoreShard`] instances with
/// live hot-disk addition, durable route pinning, single node-wide [`MemoryBudget`], and
/// per-shard health isolation.
///
/// Canonical lock order: `add_lock` -> `route_lock` -> `registered_disks`.
pub struct MicroStoreRouter {
    topology: CachePadded<ArcSwap<routing::RouterTopology>>,
    config: MicroStoreConfig,
    memory_budget: Arc<MemoryBudget>,
    shared_fabric: Option<Arc<SlabFabric>>,
    next_shard_id: CachePadded<AtomicU32>,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
    registered_disks: Mutex<BTreeSet<String>>,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for MicroStoreRouter route pin mutation.
    route_lock: Mutex<()>,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
    add_lock: Mutex<()>,
    s3_event_subscribers: OnceLock<Arc<dyn S3EventSubscriberLookup>>,
}

pub(crate) type BranchWriter =
    Arc<OnceLock<std::sync::Weak<dyn contracts::table::decision::BranchWriterPort>>>;

impl MicroStoreRouter {
    pub fn mounted_writer(
        &self,
    ) -> Result<Option<Arc<dyn contracts::table::decision::BranchWriterPort>>> {
        self.primary_shard().branch_store().mounted_writer()
    }

    pub fn mount_writer(
        &self,
        port: Arc<dyn contracts::table::decision::BranchWriterPort>,
    ) -> Result<()> {
        let _guard = self
            .add_lock
            .lock()
            .map_err(|_| Error::conflict("disk registry poisoned"))?;
        for shard in self.shards().iter() {
            shard
                .runtime()
                .branch_writer
                .set(Arc::downgrade(&port))
                .map_err(|_| Error::conflict("branch writer already mounted"))?;
        }
        Ok(())
    }

    /// Open the existing Micro-Store shards of `disks`.
    pub fn open(config: MicroStoreConfig, disks: Vec<DiskSpec>) -> Result<Self> {
        Self::open_with_fabric(config, disks, None)
    }

    /// Open the existing Micro-Store shards sharing one node-wide [`SlabFabric`].
    pub fn open_with_fabric(
        config: MicroStoreConfig,
        disks: Vec<DiskSpec>,
        fabric: Option<Arc<SlabFabric>>,
    ) -> Result<Self> {
        if disks.is_empty() {
            return Err(Error::InvalidArgument(
                "micro-store router requires at least one DiskSpec".into(),
            ));
        }
        let claimed = claim_disks(&config, &disks, None)?;
        let memory_budget = Arc::new(MemoryBudget::new(config.limits.clone())?);
        Self::open_router(config, memory_budget, fabric, None, claimed)
    }

    /// Open a router whose Shard `0` binds directly to an already-open primary
    /// [`crate::approval::Owner`] (zero double-opening of Disk 0), optionally accompanied by
    /// additional independent physical `extra_disks` sharing `fabric` and one node-wide [`MemoryBudget`].
    pub fn open_with_primary_and_fabric(spec: PrimaryMicroStoreSpec) -> Result<Self> {
        let memory_budget = Arc::new(MemoryBudget::new(spec.config.limits.clone())?);
        if spec
            .extra_disks
            .iter()
            .any(|disk| disk.disk_id == spec.primary_disk_id)
        {
            return Err(Error::InvalidArgument(DUPLICATE_DISK_ID.into()));
        }
        let extra_disks = claim_disks(&spec.config, &spec.extra_disks, None)?;
        let primary_disk = ClaimedDisk {
            spec: DiskSpec {
                disk_id: spec.primary_disk_id,
                control_path: PathBuf::from("/"),
                devices: Vec::new(),
                media_class: spec.primary_media_class,
                shards_override: Some(1),
            },
            shards: Vec::new(),
        };
        Self::open_with_primary_disk(PrimaryDiskMicroStoreSpec {
            config: spec.config,
            primary_owner: spec.primary_owner,
            primary_disk,
            primary_replica_id: None,
            extra_disks,
            fabric: spec.fabric,
            memory_budget,
        })
    }

    /// Open a unified multi-shard router anchored on Shard `0`'s already-open [`Owner`], opening
    /// any remaining shards `1..count-1` on `primary_disk` plus `extra_disks` under the shared
    /// node-wide `memory_budget` (1.0x `limits.memory_bytes` across all `K` shards).
    pub fn open_with_primary_disk(spec: PrimaryDiskMicroStoreSpec) -> Result<Self> {
        spec.config.validate()?;
        Self::open_router(
            spec.config,
            spec.memory_budget,
            spec.fabric,
            Some((
                spec.primary_disk,
                spec.primary_owner,
                spec.primary_replica_id,
            )),
            spec.extra_disks,
        )
    }

    fn open_router(
        config: MicroStoreConfig,
        memory_budget: Arc<MemoryBudget>,
        fabric: Option<Arc<SlabFabric>>,
        primary: Option<(ClaimedDisk, Arc<Owner>, Option<ReplicaId>)>,
        remaining_disks: Vec<ClaimedDisk>,
    ) -> Result<Self> {
        let primary_locked_zero = primary.is_some();
        let mut initial_shards = Vec::new();
        let mut seen_disks = BTreeSet::new();
        let mut next_id = 0u32;

        if let Some((primary_disk, primary_owner, primary_replica_id)) = primary {
            let store = primary_owner.raw_store();
            primary_owner.runtime().set_shard_id(0);
            let container = store.block_container();
            let replica_id =
                primary_replica_id.unwrap_or_else(|| ReplicaId(container.replica_id()));
            let slab_region = Arc::clone(container.slab_region());
            seen_disks.insert(primary_disk.spec.disk_id.clone());
            initial_shards.push(MicroStoreShard {
                shard_id: 0,
                disk_id: primary_disk.spec.disk_id.clone(),
                media_class: primary_disk.spec.media_class,
                replica_id,
                slab_region,
                store,
                owner: primary_owner,
                health: health::ShardHealthState::new(),
            });
            next_id = 1;
            initial_shards.extend(open_disk_shards(
                &config,
                primary_disk,
                fabric.as_ref(),
                &memory_budget,
                &mut next_id,
            )?);
        }

        for disk in remaining_disks {
            seen_disks.insert(disk.spec.disk_id.clone());
            initial_shards.extend(open_disk_shards(
                &config,
                disk,
                fabric.as_ref(),
                &memory_budget,
                &mut next_id,
            )?);
        }

        let (topology, next_id) =
            routing::bootstrap_topology_and_routes(initial_shards, primary_locked_zero)?;

        Ok(Self {
            topology: CachePadded::new(ArcSwap::from_pointee(topology)),
            config,
            memory_budget,
            shared_fabric: fabric,
            next_shard_id: CachePadded::new(AtomicU32::new(next_id)),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
            registered_disks: Mutex::new(seen_disks),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for MicroStoreRouter route pin mutation.
            route_lock: Mutex::new(()),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
            add_lock: Mutex::new(()),
            s3_event_subscribers: OnceLock::new(),
        })
    }

    /// Construct a single-shard router bound directly to `primary_owner` (zero double-opening).
    pub fn for_primary_owner(primary_owner: Arc<crate::approval::Owner>) -> Result<Self> {
        Self::open_with_primary_and_fabric(PrimaryMicroStoreSpec {
            config: MicroStoreConfig::default(),
            primary_owner,
            primary_disk_id: "disk-00".into(),
            primary_media_class: MediaClass::Nvme,
            extra_disks: Vec::new(),
            fabric: None,
        })
    }

    pub fn config(&self) -> &MicroStoreConfig {
        &self.config
    }

    /// Borrow the single node-wide [`MemoryBudget`] shared across all `MicroStoreShard`s.
    pub fn memory_budget(&self) -> &Arc<MemoryBudget> {
        &self.memory_budget
    }

    /// Borrow the currently mounted [`MicroStoreShard`] slice via wait-free `ArcSwap::load()`.
    pub fn shards(&self) -> impl Deref<Target = [Arc<MicroStoreShard>]> + '_ {
        ShardSliceGuard(self.topology.load())
    }

    /// Return Shard `0` (the primary Raft-anchor shard of this node).
    pub fn primary_shard(&self) -> Arc<MicroStoreShard> {
        let topo = self.topology.load();
        debug_assert!(!topo.shards.is_empty());
        Arc::clone(&topo.shards[0])
    }

    /// Return Shard `0`'s serving [`Owner`].
    pub fn primary_owner(&self) -> Arc<Owner> {
        Arc::clone(&self.primary_shard().owner)
    }

    /// Lookup a mounted shard by its numeric `shard_id`.
    pub fn shard_by_id(&self, shard_id: u32) -> Option<Arc<MicroStoreShard>> {
        self.topology.load().shard_by_id(shard_id)
    }

    /// Deterministically route an arbitrary byte `key` via pinned assignment or BLAKE3 rendezvous hashing.
    pub fn shard_for_key(&self, key: &[u8]) -> Arc<MicroStoreShard> {
        self.topology.load().resolve_key(key)
    }

    /// Deterministically route a [`DatasetId`] via pinned assignment or BLAKE3 rendezvous hashing.
    pub fn shard_for_dataset(&self, id: DatasetId) -> Arc<MicroStoreShard> {
        self.topology.load().resolve_dataset(id)
    }

    pub(crate) fn lock_routes(&self) -> Result<MutexGuard<'_, ()>> {
        self.route_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("micro-store route lock poisoned".into()))
    }

    /// Install the hydrated lookup on every current and future shard before exposing it.
    pub fn attach_s3_event_subscribers(
        &self,
        lookup: Arc<dyn S3EventSubscriberLookup>,
    ) -> Result<()> {
        let _add_guard = self
            .add_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("micro-store add_disk lock poisoned".into()))?;
        self.s3_event_subscribers
            .set(Arc::clone(&lookup))
            .map_err(|_| {
                Error::conflict("micro-store S3 subscriber lookup is already installed")
            })?;
        for shard in &self.topology.load().shards {
            shard.attach_s3_event_subscribers(Arc::clone(&lookup));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::Path};

    const CAP: u64 = volume::block_container::MIN_CONTAINER_CAPACITY;

    fn disk(dir: &Path, id: &str, shards: usize) -> DiskSpec {
        DiskSpec {
            disk_id: id.into(),
            control_path: dir.join(id),
            devices: Vec::new(),
            media_class: MediaClass::Nvme,
            shards_override: Some(shards),
        }
    }

    fn read(path: impl AsRef<Path>) -> Result<Vec<u8>> {
        model::fs::read_bounded(path.as_ref(), CAP as usize)
    }

    fn tree(root: &Path) -> Result<Vec<(PathBuf, Vec<u8>)>> {
        let mut seen = Vec::new();
        for entry in fs::read_dir(root)? {
            let path = entry?.path();
            if path.is_dir() {
                seen.extend(tree(&path)?);
                seen.push((path, Vec::new()));
            } else {
                seen.push((path.clone(), read(path)?));
            }
        }
        seen.sort();
        Ok(seen)
    }

    #[test]
    fn a_start_opens_only_the_storage_it_inspected() -> Result<()> {
        let (dir, cfg) = (tempfile::tempdir()?, MicroStoreConfig::default());
        let path = |name: &str| dir.path().join(name);
        let d = |id, n| disk(dir.path(), id, n);
        create_missing_images(&cfg, &[d("a", 2), d("b", 1), d("c", 1)], CAP)?;
        volume::device::Group::open(&[path("c")])?.join_image(path("data"), CAP / 16)?;
        let refused = |disks: &[DiskSpec], advised, named: &[&str]| {
            let before = tree(dir.path()).unwrap();
            let claim = claim_disks(&cfg, disks, Some([7; 16]));
            let refusal = claim.err().unwrap().to_string();
            assert!(named.iter().all(|n| refusal.contains(n)), "{refusal}");
            assert_eq!(refusal.contains("create-image"), advised, "{refusal}");
            assert!(tree(dir.path()).unwrap() == before);
            refusal
        };
        let group = |devices| DiskSpec {
            devices,
            ..d("group", 1)
        };
        let named = ["disk `data` shard 0", "exactly one control"];
        refused(&[d("a", 2), d("data", 1)], false, &named);
        let mixed = group(vec![path("b"), path("data")]);
        refused(&[d("a", 2), mixed], false, &["different groups"]);
        let (image, page) = (read(path("c"))?, &read(path("data"))?[..4096]);
        let at = image.chunks(4096).position(|p| p[..8] == page[..8]);
        let at = 4096 * at.unwrap();
        let mut boxed = image.clone();
        boxed[at..at + 4096].copy_from_slice(page);
        model::fs::atomic_write(&path("boxed"), &boxed, None)?;
        model::fs::atomic_write(&path("bare"), &image[at..][..(CAP / 16) as usize], None)?;
        for split in [["boxed", "bare"], ["bare", "boxed"]] {
            refused(&[group(split.map(path).to_vec())], false, &["superblock"]);
        }
        claim_disks(&cfg, &[group(vec![path("data"), path("c")])], None)?;
        let many: Vec<_> = (0..33).map(|i| path(&format!("m{i}"))).collect();
        many.iter()
            .try_for_each(|m| fs::copy(path("data"), m).map(drop))?;
        refused(&[d("a", 2), group(many)], false, &["1..=32"]);
        // One image as disk zero: the next disk is not held to expected_pool_id.
        let raised = refused(&[d("c", 2), d("b", 1)], false, &["one image"]);
        assert!(!raised.contains("expected_pool_id"), "{raised}");
        create_missing_images(&cfg, &[d("c", 2)], CAP)?;
        fs::remove_dir_all(path("c.shards/shard-001"))?;
        refused(&[d("c", 2)], false, &["one image", "shard-001"]);
        fs::rename(path("c"), path("kept"))?;
        refused(&[d("c", 2)], false, &["is gone"]);
        refused(&[d("c", 1)], false, &["is gone"]);
        fs::rename(path("kept"), path("c"))?;
        fs::remove_dir_all(path("a/shard-001"))?;
        fs::rename(path("b"), path("kept"))?;
        let named = ["expected_pool_id", "disk `a` shard 1", "disk `b` shard 0"];
        refused(&[d("a", 2), d("b", 1)], true, &named);

        // The inspected handle is the one served, whatever the path names afterwards.
        fs::rename(path("kept"), path("b"))?;
        let inspected = volume::device::LockedMember::lock(&path("b"))?.pool_id();
        let mut claimed = claim_disks(&cfg, &[d("b", 1)], inspected)?.remove(0);
        fs::rename(path("b"), path("moved"))?;
        fs::rename(path("c"), path("b"))?;
        let budget = Arc::new(MemoryBudget::new(cfg.limits.clone())?);
        let store = open_primary_shard_store(&cfg, &mut claimed, &budget)?;
        assert_eq!(Some(store.id()), inspected);
        Ok(())
    }

    #[test]
    fn open_router_mode_errors_and_expansion() -> Result<()> {
        let (dir, cfg) = (tempfile::tempdir()?, MicroStoreConfig::default());
        let d = |id: &str, n| disk(dir.path(), id, n);
        let check = |r: &MicroStoreRouter, p, e, n| {
            let s = r.shards();
            let ids: Vec<_> = s.iter().map(|x| (x.shard_id, x.disk_id.as_str())).collect();
            assert_eq!(ids, [(0, p), (1, p), (2, e)]);
            create_missing_images(&cfg, &[d(n, 1)], CAP).unwrap();
            assert_eq!(r.add_disk(d(n, 1)).unwrap(), [3]);
        };
        let dup = |r: Result<MicroStoreRouter>| {
            let want = format!("invalid argument: {DUPLICATE_DISK_ID}");
            assert_eq!(r.err().unwrap().to_string(), want);
        };
        let open_f = |ds: Vec<DiskSpec>| {
            create_missing_images(&cfg, &ds, CAP)?;
            MicroStoreRouter::open(cfg.clone(), ds)
        };
        dup(open_f(vec![d("f0", 1), d("f0", 1)]));
        drop(open_f(vec![d("f0", 2), d("f1", 1)])?);
        check(&open_f(vec![d("f1", 1), d("f0", 2)])?, "f0", "f1", "f2");
        let (budget, p0) = (Arc::new(MemoryBudget::new(cfg.limits.clone())?), d("p0", 2));
        let open_p = |extra_disks: Vec<DiskSpec>| -> Result<_> {
            let disks = [vec![p0.clone()], extra_disks].concat();
            create_missing_images(&cfg, &disks, CAP)?;
            let mut extra_disks = claim_disks(&cfg, &disks, None)?;
            let mut primary = extra_disks.remove(0);
            let store = open_primary_shard_store(&cfg, &mut primary, &budget)?;
            let primary_owner = Arc::new(Owner::open_bound_store_with_fabric(store, None)?);
            MicroStoreRouter::open_with_primary_disk(PrimaryDiskMicroStoreSpec {
                config: cfg.clone(),
                primary_owner,
                primary_disk: primary,
                primary_replica_id: None,
                extra_disks,
                fabric: None,
                memory_budget: Arc::clone(&budget),
            })
        };
        dup(open_p(vec![d("p0", 1)]));
        check(&open_p(vec![d("p1", 1)])?, "p0", "p1", "p2");
        Ok(())
    }
}
