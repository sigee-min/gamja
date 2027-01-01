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
use model::{CachePadded, DatasetId, Error, Result};
use placement::MediaClass;
use provision::open_disk_shards;
use replication::slab::SlabFabric;
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence for MicroStoreRouter route pin mutation.
use std::{
    ops::Deref,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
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
        crate::projection::ProjectionStore::new(self.runtime().clone())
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
        .with_runtime(self.runtime().clone())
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
/// durable route pinning, single node-wide [`MemoryBudget`], and per-shard health isolation.
pub struct MicroStoreRouter {
    topology: CachePadded<ArcSwap<routing::RouterTopology>>,
    config: MicroStoreConfig,
    memory_budget: Arc<MemoryBudget>,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for MicroStoreRouter route pin mutation.
    route_lock: Mutex<()>,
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
        disks::validate_disks(
            std::iter::once(&spec.primary_disk.spec)
                .chain(spec.extra_disks.iter().map(|d| &d.spec)),
        )?;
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
        let mut next_id = 0u32;

        if let Some((primary_disk, primary_owner, primary_replica_id)) = primary {
            let store = primary_owner.raw_store();
            primary_owner.runtime().set_shard_id(0);
            let container = store.block_container();
            let replica_id =
                primary_replica_id.unwrap_or_else(|| ReplicaId(container.replica_id()));
            let slab_region = Arc::clone(container.slab_region());
            initial_shards.push(MicroStoreShard {
                shard_id: 0,
                disk_id: primary_disk.spec.disk_id.clone(),
                media_class: primary_disk.spec.media_class,
                replica_id,
                slab_region,
                store,
                owner: primary_owner,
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
            initial_shards.extend(open_disk_shards(
                &config,
                disk,
                fabric.as_ref(),
                &memory_budget,
                &mut next_id,
            )?);
        }

        let topology = routing::bootstrap_topology_and_routes(initial_shards, primary_locked_zero)?;
        let node: Vec<_> = topology
            .shards
            .iter()
            .map(|shard| Arc::downgrade(shard.runtime()))
            .collect();
        for shard in &topology.shards {
            shard.runtime().join_node(node.clone());
        }

        Ok(Self {
            topology: CachePadded::new(ArcSwap::from_pointee(topology)),
            config,
            memory_budget,
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for MicroStoreRouter route pin mutation.
            route_lock: Mutex::new(()),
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

    /// Install the hydrated lookup on every shard, once.
    pub fn attach_s3_event_subscribers(
        &self,
        lookup: Arc<dyn S3EventSubscriberLookup>,
    ) -> Result<()> {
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
    fn open_router_modes_order_and_errors() -> Result<()> {
        let (dir, cfg) = (tempfile::tempdir()?, MicroStoreConfig::default());
        let d = |id: &str, n| disk(dir.path(), id, n);
        let check = |r: &MicroStoreRouter, p, e| {
            let s = r.shards();
            let ids: Vec<_> = s.iter().map(|x| (x.shard_id, x.disk_id.as_str())).collect();
            assert_eq!(ids, [(0, p), (1, p), (2, e)]);
            use model::{DatasetId, ObjectCondition::Missing};
            let held = s[0].user_objects();
            let put = |objects: &dyn contracts::ObjectService| {
                objects.put_object_bytes(DatasetId(1), "lane", b"sample", Missing, b"")
            };
            let queued = s[1].clone();
            let race = volume::journal::approval::with_dispatch(
                move || {
                    queued.fence("maintenance");
                    queued
                        .runtime()
                        .dispatch_batch(std::time::Duration::ZERO)
                        .unwrap();
                },
                || put(s[1].user_objects().as_ref()),
            );
            assert!(matches!(race, Err(model::Error::Conflict(_))));
            assert_eq!(r.fence_disk(p, "test").len(), 2);
            assert!(s[0].is_fenced() && s[1].is_fenced() && !s[2].is_fenced());
            for service in [held, s[0].user_objects()] {
                assert!(matches!(
                    put(service.as_ref()),
                    Err(model::Error::Conflict(_))
                ));
            }
        };
        let dup = |r: Result<MicroStoreRouter>| {
            let want = format!("invalid argument: {}", disks::DUPLICATE_DISK_ID);
            assert_eq!(r.err().unwrap().to_string(), want);
        };
        let open_f = |ds: Vec<DiskSpec>| {
            create_missing_images(&cfg, &ds, CAP)?;
            MicroStoreRouter::open(cfg.clone(), ds)
        };
        dup(open_f(vec![d("f0", 1), d("f0", 1)]));
        drop(open_f(vec![d("f0", 2), d("f1", 1)])?);
        check(&open_f(vec![d("f1", 1), d("f0", 2)])?, "f0", "f1");
        let (budget, p0) = (Arc::new(MemoryBudget::new(cfg.limits.clone())?), d("p0", 2));
        let claim = |disk: &DiskSpec| -> Result<_> {
            Ok(claim_disks(&cfg, std::slice::from_ref(disk), None)?.remove(0))
        };
        let disks = [p0, d("p1", 1), d("p2", 1)];
        create_missing_images(&cfg, &disks, CAP)?;
        for duplicate in [Some("p1"), Some("p0"), None] {
            let mut primary = claim(&disks[0])?;
            let store = open_primary_shard_store(&cfg, &mut primary, &budget)?;
            let owner = Arc::new(Owner::open_bound_store_with_fabric(store, None)?);
            owner.runtime().set_shard_id(7);
            let open = |extra_disks| {
                MicroStoreRouter::open_with_primary_disk(PrimaryDiskMicroStoreSpec {
                    config: cfg.clone(),
                    primary_owner: Arc::clone(&owner),
                    primary_disk: primary,
                    primary_replica_id: None,
                    extra_disks,
                    fabric: None,
                    memory_budget: Arc::clone(&budget),
                })
            };
            if let Some(id) = duplicate {
                let other = DiskSpec {
                    disk_id: id.into(),
                    ..disks[2].clone()
                };
                dup(open(vec![claim(&disks[1])?, claim(&other)?]));
                assert_eq!(owner.runtime().shard_id(), 7);
                drop(MicroStoreRouter::for_primary_owner(owner)?);
            } else {
                let result =
                    MicroStoreRouter::open_with_primary_and_fabric(PrimaryMicroStoreSpec {
                        config: cfg.clone(),
                        primary_owner: Arc::clone(&owner),
                        primary_disk_id: String::new(),
                        primary_media_class: disks[0].media_class,
                        extra_disks: vec![],
                        fabric: None,
                    });
                assert!(
                    matches!(result, Err(Error::InvalidArgument(msg)) if msg == "invalid MicroStore DiskSpec disk_id")
                );
                assert_eq!(owner.runtime().shard_id(), 7);
                check(&open(vec![claim(&disks[1])?])?, "p0", "p1");
                drop(owner);
            }
            claim_disks(&cfg, &disks, None)?;
        }
        Ok(())
    }
}
