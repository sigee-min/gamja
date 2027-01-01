//! Core `SlabFabric` orchestrator implementing `contracts::slab::SlabPort`
//! with pipelined lock-free Stage B/C pre-encoding, `< 200 ns` `StripePacker` staging,
//! intra-batch deduplication, bounded streaming, and `SF-26`/`SF-30` cluster readiness.
#![forbid(unsafe_code)]

use super::{
    cache::{CacheStats, ReadCache},
    cas::CasIndex,
    cas_pins::SlabWritePinGuard,
    codec::DeltaIndex,
    compaction::Listing,
    format::SlabBinding,
    packer::{PackedStripe, StripePacker, replica_slab_prefix},
    reader::{ReadOpts, ReadStats, Reader},
    topology::{PlacementPlan, plan_placement_for_binding},
    transport::ShardTransport,
    wal::MetaWal,
    writer::{StripeDir, StripeRecord},
};
use arc_swap::ArcSwap;
use bytes::Bytes;
use contracts::{
    replication::ReplicaId,
    slab::forward::MoveLedger,
    slab::{ContentId, ExtentPtr, Generation, SlabId, SlabLoc, SlabRef, StoreId},
};
use model::{Error, Result, cache::ClockCache, cdc::FastCdcParams};
use parking_lot::{Mutex, RwLock, RwLockReadGuard};
use placement::{ClusterMap, PlacementPolicy, replication::ReplicaTarget};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    collections::{HashMap, HashSet},
    sync::{
        Arc, Weak,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
};
use volume::{
    Store,
    block_container::{RingWal, mint_store_id},
};

const SLAB_PLAN_CACHE_CAPACITY: usize = 64;
pub(super) const SLAB_STREAM_WINDOW_CHUNKS: usize = 16;
pub(super) const SLAB_STREAM_WINDOW_BYTES: usize = 1024 * 1024;

/// Configuration for [`SlabFabric`].
#[derive(Clone)]
pub struct SlabConfig {
    pub targets: Vec<ReplicaTarget>,
    pub cluster_map: Option<ClusterMap>,
    pub primary_hint: Option<ReplicaId>,
    pub fault_tolerance: usize,
    pub cache_budget_bytes: usize,
    pub super_feature_cache_entries: usize,
    pub volume_store: Option<Arc<Store>>,
    pub max_slab_bytes: Option<u64>,
    pub fastcdc_params: FastCdcParams,
    /// The durable metadata log and the identity of the store that holds it.
    /// A fabric without one is a new store on every open.
    pub meta_ring: Option<(Arc<RingWal>, StoreId)>,
    pub placement_policy: Arc<ArcSwap<PlacementPolicy>>,
}

impl SlabConfig {
    pub fn new(targets: Vec<ReplicaTarget>) -> Self {
        Self {
            targets,
            cluster_map: None,
            primary_hint: None,
            fault_tolerance: 1,
            cache_budget_bytes: 16 * 1024 * 1024,
            super_feature_cache_entries: 512,
            volume_store: None,
            max_slab_bytes: None,
            fastcdc_params: FastCdcParams::DEFAULT,
            meta_ring: None,
            placement_policy: Arc::new(ArcSwap::from_pointee(PlacementPolicy::default())),
        }
    }
}

/// Combined observability snapshot of `SlabFabric`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlabStats {
    pub cas_epoch: u64,
    pub cas_dedup_hits: u64,
    pub zero_extents_emitted: u64,
    pub delta_extents_emitted: u64,
    pub zstd_extents_emitted: u64,
    pub raw_extents_emitted: u64,
    pub cache: CacheStats,
    pub reads: ReadStats,
}

#[derive(Default)]
pub(super) struct WriteMetrics {
    pub(super) zero_extents: AtomicU64,
    pub(super) delta_extents: AtomicU64,
    pub(super) zstd_extents: AtomicU64,
    pub(super) raw_extents: AtomicU64,
}

/// Serializes placement admission with topology and plan-cache transitions.
/// Every transition invalidates outstanding candidates, even if membership
/// returns to an identical set of targets.
pub(super) struct PlacementAdmission {
    pub(super) generation: PlacementGeneration,
    blocked: bool,
    pub(super) excluded: Exclusion,
}

/// Disks that take no new fragment.
#[derive(Clone, Default, PartialEq)]
pub(super) struct Exclusion {
    /// Disks of members that leave or have left.
    leaving: BTreeSet<ReplicaId>,
    /// The listed disks of each member node; its other disks are not yet in.
    member_disks: BTreeMap<String, BTreeSet<ReplicaId>>,
}

impl Exclusion {
    fn disks(&self, targets: &[ReplicaTarget]) -> BTreeSet<ReplicaId> {
        let unlisted = targets.iter().filter(|target| {
            let listed = self.member_disks.get(&target.node);
            listed.is_some_and(|disks| !disks.contains(&target.replica))
        });
        let unlisted = unlisted.map(|target| target.replica);
        self.leaving.iter().copied().chain(unlisted).collect()
    }
}

/// Identity token retained by outstanding placements. Pointer identity cannot
/// wrap or be reused while an older generation is still referenced.
#[derive(Clone)]
pub(super) struct PlacementGeneration(Arc<()>);

impl PlacementGeneration {
    fn new() -> Self {
        Self(Arc::new(()))
    }
}

impl PlacementAdmission {
    fn advance(&mut self, blocked: bool) {
        self.generation = PlacementGeneration::new();
        self.blocked = blocked;
    }

    fn check(&self, generation: Option<&PlacementGeneration>) -> Result<()> {
        if self.blocked
            || generation.is_some_and(|expected| !Arc::ptr_eq(&expected.0, &self.generation.0))
        {
            return Err(Error::ResourceExhausted(
                "slab placement admission is blocked or superseded".into(),
            ));
        }
        Ok(())
    }
}

/// Clean-slate universal KV-separated `CAS-EC` `SlabFabric` engine.
pub struct SlabFabric {
    pub(super) config: Arc<RwLock<SlabConfig>>,
    // Lock order: packer -> compaction_packer -> retired_slabs -> admission -> config/plan cache;
    //             packer -> compaction_packer -> retired_slabs -> base_pins.state -> abandoned_slabs / cas.slabs.
    admission: RwLock<PlacementAdmission>,
    /// Serializes fragment installs by member proofs.
    pub(super) restore: Mutex<()>,
    /// Where the last pass over the shards of replaced disks stopped.
    pub(super) released_after: Mutex<Option<(ReplicaId, SlabRef, u8)>>,
    /// How far the slab lists of the other members' disks are read.
    pub(super) listing: Mutex<Listing>,
    pub(super) cached_volume_capacity: AtomicU64,
    pub(super) replica_prefix: u32,
    pub(super) next_local_seq: Arc<AtomicU32>,
    pub(super) unhealthy_replicas: Arc<RwLock<HashSet<ReplicaId>>>,
    pub(super) transport: Arc<dyn ShardTransport>,
    pub(super) cas: Arc<CasIndex>,
    pub(super) delta_index: Arc<DeltaIndex>,
    pub(super) packer: Mutex<StripePacker>,
    pub(super) compaction_packer: Mutex<Option<StripePacker>>,
    pub(super) slab_plans: Mutex<ClockCache<SlabRef, Arc<PlacementPlan>>>,
    pub(super) retired_slabs: RwLock<HashSet<SlabRef>>,
    pub(super) abandoned_slabs: Mutex<HashMap<SlabRef, Arc<SlabLoc>>>,
    pub(super) superseded_shards: AtomicU64,
    pub(super) unlinked_bytes: AtomicU64,
    pub(super) pending_deletes: Mutex<HashMap<SlabRef, Arc<SlabLoc>>>,
    pub(super) directory: Arc<StripeDir>,
    /// The order of every lane that shares this fabric.
    pub(super) ledgers: Mutex<BTreeMap<u32, Weak<dyn MoveLedger>>>,
    /// Held by the one pass that closes a slab and decides its move.
    pub(super) passes: Mutex<()>,
    cache: Arc<ReadCache>,
    pub(super) reader: Reader,
    pub(super) wal: Option<MetaWal>,
    /// The identity and generation every slab of this open is allocated under.
    pub(super) origin: (StoreId, Generation),
    pub(super) metrics: WriteMetrics,
}

impl SlabFabric {
    pub fn new(config: SlabConfig, transport: Arc<dyn ShardTransport>) -> Result<Self> {
        if config.targets.is_empty() {
            return Err(Error::InvalidArgument(
                "SlabFabric requires at least one target".into(),
            ));
        }
        let directory = Arc::new(StripeDir::new());
        let cas = Arc::new(CasIndex::new(Arc::clone(&directory)));
        let pending_deletes = Mutex::new(HashMap::new());
        let wal = match &config.meta_ring {
            Some((ring, store)) => Some(MetaWal::open_and_replay_ring(
                Arc::clone(ring),
                *store,
                config.volume_store.as_deref(),
                &directory,
                &cas,
                &pending_deletes,
            )?),
            None => None,
        };
        let origin = match &wal {
            Some(wal) => wal.origin(),
            None => (mint_store_id()?, Generation::FIRST),
        };
        let local_replica = config.primary_hint.unwrap_or(config.targets[0].replica);
        let replica_prefix = replica_slab_prefix(local_replica);
        let reconciled = super::degrade::reconcile_on_open(
            wal.as_ref()
                .map(MetaWal::unresolved_reservations)
                .unwrap_or_default(),
            &directory,
            &cas,
            &pending_deletes,
        );
        let next_seq = wal
            .as_ref()
            .map_or(0, |log| log.max_local_seq(replica_prefix))
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("slab ID namespace exhausted".into()))?;
        let next_local_seq = Arc::new(AtomicU32::new(next_seq));
        let unhealthy_set: HashSet<ReplicaId> = config
            .targets
            .iter()
            .filter(|t| t.unhealthy || t.draining)
            .map(|t| t.replica)
            .collect();
        let unhealthy_replicas = Arc::new(RwLock::new(unhealthy_set));

        let cache = Arc::new(ReadCache::new(
            config.cache_budget_bytes,
            config.volume_store.clone(),
        ));
        let mut config = config;
        config.cluster_map = resolve_cluster_map(&config.targets, config.cluster_map.take())?;
        let sf_cap = config.super_feature_cache_entries;
        let delta_index = Arc::new(DeltaIndex::new(sf_cap));
        let cached_volume_capacity =
            AtomicU64::new(query_volume_capacity(config.volume_store.as_ref()));
        let shared_config = Arc::new(RwLock::new(config));
        let reader = Reader::new(
            Arc::clone(&directory),
            Arc::clone(&transport),
            Arc::clone(&cache),
            Arc::clone(&cas),
            Arc::clone(&delta_index),
            Arc::clone(&unhealthy_replicas),
            Arc::clone(&shared_config),
        );
        let packer = StripePacker::with_shared_seq(
            origin,
            replica_prefix,
            Arc::clone(&next_local_seq),
            Arc::new(SlabBinding::General),
        );
        let fabric = Self {
            config: shared_config,
            restore: Mutex::new(()),
            released_after: Mutex::default(),
            listing: Mutex::default(),
            admission: RwLock::new(PlacementAdmission {
                generation: PlacementGeneration::new(),
                blocked: false,
                excluded: Exclusion::default(),
            }),
            cached_volume_capacity,
            replica_prefix,
            next_local_seq,
            unhealthy_replicas,
            transport,
            cas,
            delta_index,
            packer: Mutex::new(packer),
            compaction_packer: Mutex::new(None),
            slab_plans: Mutex::new(ClockCache::new(SLAB_PLAN_CACHE_CAPACITY)),
            retired_slabs: RwLock::new(reconciled.retired_slabs),
            abandoned_slabs: Mutex::new(reconciled.abandoned_slabs),
            superseded_shards: AtomicU64::new(0),
            unlinked_bytes: AtomicU64::new(0),
            pending_deletes,
            directory,
            ledgers: Mutex::default(),
            passes: Mutex::default(),
            cache,
            reader,
            wal,
            origin,
            metrics: WriteMetrics::default(),
        };
        fabric.forget_listing();
        fabric.load_forwards()?;
        if fabric.wal.is_some() {
            fabric.nominate_unpublished_tails()?;
        }
        fabric.transport.bind_allocations(Arc::clone(&fabric.cas));
        // Best-effort startup replay of any physical shard deletes interrupted after MetaWal commit;
        // transient transport failures remain queued and retry idempotently on subsequent compactions.
        let _ = fabric.drain_pending_shard_deletes();
        Ok(fabric)
    }

    pub(super) fn checkpoint_wal_if_needed(&self) -> Result<()> {
        let Some(wal) = &self.wal else {
            return Ok(());
        };
        let store = self.config.read().volume_store.clone();
        wal.checkpoint_if_needed(
            &self.directory,
            &self.cas,
            &self.pending_deletes,
            store.as_deref(),
        )
    }

    /// Project an approved pin and its receipt in a single MetaWal frame.
    pub fn apply_acquisition(&self, token: [u8; 32], ptr: ExtentPtr) -> Result<()> {
        let wal = self
            .wal
            .as_ref()
            .ok_or_else(|| Error::Conflict("acquisition requires MetaWal".into()))?;
        self.checkpoint_wal_if_needed()?;
        wal.pin_frame(&self.cas, &[ptr], true, Some((token, ptr)))?;
        Ok(())
    }

    pub fn acquisition_marker(&self, token: &[u8; 32]) -> Option<ExtentPtr> {
        self.cas.acquisitions.lock().get(token).copied()
    }

    /// Current occupied bytes in the embedded `RingLane::MetaWal` (`0` when unattached).
    pub fn meta_wal_used_bytes(&self) -> u64 {
        self.wal.as_ref().map_or(0, MetaWal::used_bytes)
    }

    /// Data capacity in bytes of the embedded `RingLane::MetaWal` (`0` when unattached).
    pub fn meta_wal_capacity_bytes(&self) -> u64 {
        self.wal.as_ref().map_or(0, MetaWal::capacity_bytes)
    }

    /// Last durable checkpoint sequence of the embedded `RingLane::MetaWal`.
    pub fn meta_wal_checkpoint_seq(&self) -> u64 {
        self.wal.as_ref().map_or(0, MetaWal::checkpoint_seq)
    }

    /// Number of live slab IDs currently tracked in `MetaWal::logged_slabs`.
    pub fn meta_wal_logged_slab_count(&self) -> usize {
        self.wal.as_ref().map_or(0, MetaWal::logged_slab_count)
    }

    /// Update cluster target health/topology (e.g. during rolling restarts or node recovery).
    pub fn update_targets(
        &self,
        targets: Vec<ReplicaTarget>,
        cluster_map: Option<ClusterMap>,
    ) -> Result<()> {
        if targets.is_empty() {
            return Err(Error::InvalidArgument(
                "SlabFabric targets cannot be empty".into(),
            ));
        }
        let cached_map = resolve_cluster_map(&targets, cluster_map)?;
        let fault_tolerance = usize::from(targets.len() >= 2);
        // Each disk with whether it is silent; draining changes no content.
        let health = |targets: &[ReplicaTarget]| -> BTreeMap<_, _> {
            let disks = targets.iter();
            disks.map(|t| (t.replica, t.unhealthy)).collect()
        };
        let before = health(&self.targets_snapshot());
        let after = health(&targets);
        self.rotate_placement(|admission| {
            self.install_targets(admission, targets, cached_map, fault_tolerance, false);
        });
        if before != after {
            // A disk that is new or back may hold what no list showed.
            let back: BTreeSet<_> = after
                .iter()
                .filter(|&(disk, &silent)| !silent && before.get(disk) != Some(&false))
                .map(|(&disk, _)| disk)
                .collect();
            self.relist(&back);
        }
        Ok(())
    }

    // Each writer flushes into its private batch or discards the tail before
    // releasing the packer. Rotation never takes ownership of writer I/O.
    fn rotate_placement(&self, change: impl FnOnce(&mut PlacementAdmission)) {
        let mut packer = self.packer.lock();
        debug_assert!(!packer.has_pending());
        let mut comp_packer = self.compaction_packer.lock();
        let mut retired = self.retired_slabs.write();
        retired.insert(packer.active_slab_id());
        if let Some(cp) = comp_packer.take() {
            debug_assert!(!cp.has_pending());
            retired.insert(cp.active_slab_id());
        }
        drop(retired);
        packer.rotate_slab();
        change(&mut self.admission.write());
    }

    /// Reject new placements when a controller inventory cannot be represented.
    /// Retain the last representable membership, marking it unavailable rather
    /// than installing a reduced or ambiguous topology.
    /// This transition is infallible and does not flush or discard staged data.
    pub fn block_placement(&self) {
        let _packer = self.packer.lock();
        let mut admission = self.admission.write();
        let (mut targets, fault_tolerance) = {
            let cfg = self.config.read();
            (cfg.targets.clone(), cfg.fault_tolerance)
        };
        for target in &mut targets {
            target.unhealthy = true;
        }
        self.install_targets(&mut admission, targets, None, fault_tolerance, true);
    }

    /// True until a complete replacement topology has been accepted.
    pub fn is_placement_blocked(&self) -> bool {
        self.admission.read().blocked
    }

    pub(super) fn admitted_placement(&self) -> Result<RwLockReadGuard<'_, PlacementAdmission>> {
        let admission = self.admission.read();
        admission.check(None)?;
        Ok(admission)
    }

    pub(super) fn validate_placement_generation(
        &self,
        generation: &PlacementGeneration,
    ) -> Result<()> {
        self.admission.read().check(Some(generation))
    }

    /// Publish a candidate only if no intervening admission transition occurred.
    pub(super) fn publish_degraded_placement(
        &self,
        candidate: super::degrade::DegradedPlacement,
        old_slab: SlabRef,
        new_slab: SlabRef,
    ) -> Result<(PlacementGeneration, Arc<PlacementPlan>)> {
        let mut packer = self.packer.lock();
        let mut comp_packer = self.compaction_packer.lock();
        let mut retired = self.retired_slabs.write();
        let mut admission = self.admission.write();
        admission.check(Some(&candidate.generation))?;
        let fault_tolerance = self.config.read().fault_tolerance;
        self.install_targets(
            &mut admission,
            candidate.targets,
            candidate.cluster_map,
            fault_tolerance,
            false,
        );
        retired.insert(old_slab);
        if packer.active_slab_id() == old_slab {
            packer.rotate_slab();
        }
        if comp_packer
            .as_ref()
            .is_some_and(|cp| cp.active_slab_id() == old_slab)
        {
            *comp_packer = None;
        }
        self.slab_plans
            .lock()
            .insert(new_slab, Arc::clone(&candidate.plan));
        Ok((admission.generation.clone(), candidate.plan))
    }

    // The admission write lock must cover membership, health, and cache updates.
    fn install_targets(
        &self,
        admission: &mut PlacementAdmission,
        targets: Vec<ReplicaTarget>,
        cached_map: Option<ClusterMap>,
        fault_tolerance: usize,
        blocked: bool,
    ) {
        let next_unhealthy: HashSet<ReplicaId> = targets
            .iter()
            .filter(|t| t.unhealthy || t.draining)
            .map(|t| t.replica)
            .collect();
        *self.unhealthy_replicas.write() = next_unhealthy;
        let mut cfg = self.config.write();
        cfg.fault_tolerance = fault_tolerance;
        cfg.targets = targets;
        cfg.cluster_map = cached_map;
        drop(cfg);
        self.slab_plans.lock().clear();
        admission.advance(blocked);
    }

    /// Snapshot the current set of unhealthy/draining replica IDs tracked by this fabric.
    pub fn unhealthy_replicas_snapshot(&self) -> HashSet<ReplicaId> {
        self.unhealthy_replicas.read().clone()
    }

    /// Place nothing new on `leaving`, or on a disk of a member node that
    /// `member_disks` does not list. The open slab is sealed first. Until this
    /// succeeds the next call tries again.
    pub fn leave_disks(
        &self,
        leaving: BTreeSet<ReplicaId>,
        member_disks: BTreeMap<String, BTreeSet<ReplicaId>>,
    ) {
        let excluded = Exclusion {
            leaving,
            member_disks,
        };
        {
            let mut admission = self.admission.write();
            if admission.excluded == excluded {
                return;
            }
            if admission.blocked {
                // The next inventory seals and replans before it unblocks.
                admission.excluded = excluded;
                return;
            }
        }
        self.rotate_placement(|admission| {
            admission.excluded = excluded;
            self.slab_plans.lock().clear();
            admission.advance(admission.blocked);
        });
        self.forget_listing();
    }

    /// Held while new fragments on `disks` are published. A write placed on a
    /// disk before the disk was excluded is refused, so that nothing appears
    /// there after `leave_disks` returned.
    pub(super) fn publication<'a>(
        &self,
        locations: impl Iterator<Item = &'a SlabLoc>,
    ) -> Result<RwLockReadGuard<'_, PlacementAdmission>> {
        let admission = self.admission.read();
        let excluded = admission.excluded.disks(&self.config.read().targets);
        let mut shards = locations.flat_map(|location| &location.shards);
        if shards.any(|shard| excluded.contains(&ReplicaId(shard.replica))) {
            return Err(Error::conflict("the write was placed before its disk left"));
        }
        Ok(admission)
    }

    pub(crate) fn excluded_disks(&self) -> BTreeSet<ReplicaId> {
        let admission = self.admission.read();
        admission.excluded.disks(&self.config.read().targets)
    }

    /// Snapshot the current placement targets tracked by this fabric.
    pub fn targets_snapshot(&self) -> Vec<ReplicaTarget> {
        self.config.read().targets.clone()
    }

    /// Expose the underlying [`CasIndex`] for epoch/state diagnostics.
    pub fn cas_index(&self) -> &CasIndex {
        &self.cas
    }

    /// A copy of `content` that a write in the present scope may refer to instead of
    /// storing it. A slab first met through a pointer is asked for what it was opened
    /// for; a copy bound to a profile, or of unknown binding, never serves another write.
    pub fn dedup_candidate(&self, content: ContentId) -> Option<ExtentPtr> {
        if super::profile_write::active_profile_write_scope().is_some() {
            return None;
        }
        self.cas.lookup_live_ptr(content).or_else(|| {
            let unknown = self.cas.unknown_slabs(content);
            unknown.into_iter().find_map(|slab| {
                self.reader.discover_slab_directory(slab).ok()?;
                self.cas.lookup_live_ptr(content)
            })
        })
    }

    /// Expose the underlying [`ReadCache`] for hit/miss/promotion checks.
    pub fn read_cache(&self) -> &ReadCache {
        &self.cache
    }

    /// Expose the underlying [`StripeDir`] for stripe/profile inspection.
    pub fn directory(&self) -> &StripeDir {
        &self.directory
    }

    /// Expose the shard transport for scrubbers and self-healing.
    pub fn transport(&self) -> &Arc<dyn ShardTransport> {
        &self.transport
    }

    /// Expose the shared hedged stripe reader.
    pub fn reader(&self) -> &Reader {
        &self.reader
    }

    /// Return the local replica ID prefix used when minting local `SlabRef`s.
    pub fn replica_prefix(&self) -> u32 {
        self.replica_prefix
    }

    /// The whole identity of a slab this fabric allocates in `slot` during this open.
    pub fn slab_ref(&self, slot: SlabId) -> SlabRef {
        let (store, generation) = self.origin;
        SlabRef {
            store,
            slot,
            generation,
        }
    }

    /// Return the currently active slab ID staged inside `StripePacker`.
    pub fn active_slab_id(&self) -> SlabRef {
        self.packer.lock().active_slab_id()
    }

    /// Load the active [`PlacementPolicy`] governing new slab placement (`SF-90`).
    pub fn placement_policy(&self) -> Arc<PlacementPolicy> {
        self.config.read().placement_policy.load_full()
    }

    /// Update the live [`PlacementPolicy`] and seal/rotate the active slab so subsequent writes
    /// pick up the updated policy immediately (`SF-90`).
    pub fn update_placement_policy(&self, policy: PlacementPolicy) -> Result<()> {
        policy.validate()?;
        let _ = self.seal_active_slab()?;
        *self.compaction_packer.lock() = None;
        let mut admission = self.admission.write();
        self.config.read().placement_policy.store(Arc::new(policy));
        self.slab_plans.lock().clear();
        let blocked = admission.blocked;
        admission.advance(blocked);
        Ok(())
    }

    /// Fragments this member knows are garbage and may not remove: those a
    /// repair left behind, and those of abandoned slabs no decision has retired.
    pub fn left_behind_shards(&self) -> u64 {
        let abandoned = self.abandoned_slabs.lock();
        let abandoned: usize = abandoned.values().map(|loc| loc.shards.len()).sum();
        self.superseded_shards.load(Ordering::Relaxed) + abandoned as u64
    }

    pub fn stats(&self) -> SlabStats {
        SlabStats {
            cas_epoch: self.cas.epoch(),
            cas_dedup_hits: self.cas.dedup_hits(),
            zero_extents_emitted: self.metrics.zero_extents.load(Ordering::Relaxed),
            delta_extents_emitted: self.metrics.delta_extents.load(Ordering::Relaxed),
            zstd_extents_emitted: self.metrics.zstd_extents.load(Ordering::Relaxed),
            raw_extents_emitted: self.metrics.raw_extents.load(Ordering::Relaxed),
            cache: self.cache.stats(),
            reads: self.reader.stats(),
        }
    }

    /// Seal the currently active slab so it becomes eligible for compaction.
    pub fn seal_active_slab(&self) -> Result<SlabRef> {
        let mut slab_pins = self.cas.slab_write_pins();
        let (current, maybe_packed) = {
            let mut packer = self.packer.lock();
            let current = packer.active_slab_id();
            let packed = self.take_packer_flush(&mut packer, &mut slab_pins)?;
            packer.rotate_slab();
            (current, packed)
        };
        if let Some(packed) = maybe_packed {
            self.commit_packed_stripe(packed, self.cas.epoch(), None, slab_pins)?;
        }
        Ok(current)
    }

    /// Read an extent explicitly bypassing the `S3-FIFO` cache (non-cache-polluting scan).
    pub fn get_extent_bypass_cache(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.reader.get(ptr, ReadOpts { bypass_cache: true })
    }

    pub(super) fn read_verified_stripe_payload(&self, record: &StripeRecord) -> Result<Bytes> {
        self.reader.read_verified_stripe_payload(record)
    }

    pub(super) fn record_zero_extent(&self) {
        self.metrics.zero_extents.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn ensure_plan_for_slab(
        &self,
        slab_id: SlabRef,
        binding: &SlabBinding,
    ) -> Result<Arc<PlacementPlan>> {
        let admission = self.admitted_placement()?;
        self.plan_under_admission(slab_id, binding, &admission)
    }

    pub(super) fn plan_for_admission(
        &self,
        slab_id: SlabRef,
        binding: &SlabBinding,
    ) -> Result<(PlacementGeneration, Arc<PlacementPlan>)> {
        let admission = self.admitted_placement()?;
        let plan = self.plan_under_admission(slab_id, binding, &admission)?;
        Ok((admission.generation.clone(), plan))
    }

    fn plan_under_admission(
        &self,
        slab_id: SlabRef,
        binding: &SlabBinding,
        admission: &PlacementAdmission,
    ) -> Result<Arc<PlacementPlan>> {
        if let Some(existing) = self.slab_plans.lock().get(&slab_id) {
            return Ok(Arc::clone(existing));
        }
        let plan = {
            let cfg = self.config.read();
            let (targets, map) =
                placement_view(&admission.excluded, &cfg.targets, cfg.cluster_map.as_ref())?;
            Arc::new(plan_placement_for_binding(
                slab_id,
                &targets,
                map.as_deref(),
                (cfg.primary_hint, cfg.fault_tolerance),
                &cfg.placement_policy.load(),
                binding,
            )?)
        };
        let mut plans = self.slab_plans.lock();
        if let Some(existing) = plans.get(&slab_id) {
            return Ok(Arc::clone(existing));
        }
        plans.insert(slab_id, Arc::clone(&plan));
        Ok(plan)
    }

    /// Flush the packer tail, write-pinning its slab while `packer` is still held.
    pub(super) fn take_packer_flush(
        &self,
        packer: &mut StripePacker,
        slab_pins: &mut SlabWritePinGuard<'_>,
    ) -> Result<Option<PackedStripe>> {
        if !packer.has_pending() {
            return Ok(None);
        }
        let plan = self.ensure_plan_for_slab(packer.active_slab_id(), packer.binding())?;
        let packed = packer.flush_with_profile(plan.profile)?;
        if let Some(packed) = &packed {
            slab_pins.pin(packed.header.slab_id)?;
        }
        Ok(packed)
    }
}

pub(super) use super::degrade::{query_volume_capacity, resolve_cluster_map};

type PlacementView<'a> = (Cow<'a, [ReplicaTarget]>, Option<Cow<'a, ClusterMap>>);

/// What new fragments are planned on: the whole inventory with the excluded
/// disks draining, and its map with the overrides that do not name them.
pub(super) fn placement_view<'a>(
    excluded: &Exclusion,
    targets: &'a [ReplicaTarget],
    map: Option<&'a ClusterMap>,
) -> Result<PlacementView<'a>> {
    let excluded = excluded.disks(targets);
    if excluded.is_empty() {
        return Ok((Cow::Borrowed(targets), map.map(Cow::Borrowed)));
    }
    let mut draining = targets.to_vec();
    for target in &mut draining {
        target.draining |= excluded.contains(&target.replica);
    }
    let map = map
        .map(|map| {
            let mut overrides = map.overrides().clone();
            overrides.retain(|_, members| !members.iter().any(|id| excluded.contains(id)));
            ClusterMap::build(map.epoch(), draining.clone(), overrides).map(Cow::Owned)
        })
        .transpose()?;
    Ok((Cow::Owned(draining), map))
}

impl SlabFabric {
    pub fn hold_unreceipted(&self, token: [u8; 32], ptr: ExtentPtr) -> Result<()> {
        self.apply_acquisition(token, ptr)?;
        self.cas.unreceipted.lock().insert(token);
        Ok(())
    }
    /// A replacement checkpoint can omit rows that were live locally.
    pub fn reset_receipt_index(&self, shard: u32) {
        let range = issued_range(shard, u64::MAX);
        self.cas.terminal.lock().retain(|t| !range.contains(t));
        let markers = self.cas.acquisitions.lock();
        self.cas
            .unreceipted
            .lock()
            .extend(markers.keys().filter(|t| range.contains(*t)).copied());
    }
    pub fn observe_receipt(&self, token: [u8; 32], terminal: bool) {
        self.cas.unreceipted.lock().remove(&token);
        if terminal {
            self.cas.terminal.lock().insert(token);
        }
    }
    pub fn removed_receipt(&self, token: [u8; 32]) {
        self.cas.terminal.lock().remove(&token);
        if self.acquisition_marker(&token).is_some() {
            self.cas.unreceipted.lock().insert(token);
        }
    }
    pub fn terminal_page(&self, shard: u32, start: u64) -> Vec<[u8; 32]> {
        self.cas
            .terminal
            .lock()
            .range(issued_range(shard, start))
            .take(64)
            .copied()
            .collect()
    }

    /// Recheck absence against the projected ledger, including during WAL
    /// recovery when replayed local markers have not yet seen their receipts.
    pub fn reconcile_issuance(
        &self,
        shard: u32,
        start: u64,
        mut retained: impl FnMut(&[u8; 32]) -> Result<bool>,
    ) -> Result<()> {
        let candidates: Vec<_> = self
            .cas
            .unreceipted
            .lock()
            .range(issued_range(shard, start))
            .copied()
            .collect();
        let mut absent = Vec::new();
        for token in candidates {
            if retained(&token)? {
                self.cas.unreceipted.lock().remove(&token);
            } else if let Some(ptr) = self.acquisition_marker(&token) {
                absent.push((token, ptr));
            }
        }
        if !absent.is_empty() {
            let wal = self
                .wal
                .as_ref()
                .ok_or_else(|| Error::corruption("issuance without MetaWal"))?;
            for page in absent.chunks(64) {
                contracts::slab::SlabPort::release_idempotent_batch(self, page)?;
                wal.forget_settled(&self.cas, page)?;
            }
        }
        Ok(())
    }
}

fn issued_range(shard: u32, start: u64) -> std::ops::Range<[u8; 32]> {
    let mut lo = [0; 32];
    lo[..4].copy_from_slice(&shard.to_be_bytes());
    lo[4..8].copy_from_slice(b"ORD1");
    let mut hi = lo;
    hi[8..16].copy_from_slice(&start.to_be_bytes());
    lo..hi
}
