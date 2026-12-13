//! Core `SlabFabric` orchestrator implementing `contracts::slab::SlabPort`
//! with pipelined lock-free Stage B/C pre-encoding, `< 200 ns` `StripePacker` staging,
//! intra-batch deduplication, bounded streaming, and `SF-26`/`SF-30` cluster readiness.
#![forbid(unsafe_code)]

use super::{
    cache::{CacheStats, ReadCache},
    cas::CasIndex,
    cas_pins::SlabWritePinGuard,
    codec::DeltaIndex,
    packer::{PackedStripe, StripePacker, replica_slab_prefix},
    reader::{ReadOpts, ReadStats, Reader},
    topology::{PlacementPlan, plan_placement_with_policy},
    transport::ShardTransport,
    wal::MetaWal,
    writer::{StripeDir, StripeRecord},
};
use arc_swap::ArcSwap;
use bytes::Bytes;
use contracts::{
    replication::ReplicaId,
    slab::{ExtentPtr, SlabId, SlabLoc},
};
use model::{Error, Result, cache::ClockCache, cdc::FastCdcParams};
use parking_lot::{Mutex, RwLock, RwLockReadGuard};
use placement::{ClusterMap, PlacementPolicy, replication::ReplicaTarget};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
};
use volume::{Store, block_container::RingWal};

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
    pub meta_ring: Option<Arc<RingWal>>,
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
    pub(super) cached_volume_capacity: AtomicU64,
    pub(super) replica_prefix: u32,
    pub(super) next_local_seq: Arc<AtomicU32>,
    pub(super) unhealthy_replicas: Arc<RwLock<HashSet<ReplicaId>>>,
    pub(super) transport: Arc<dyn ShardTransport>,
    pub(super) cas: Arc<CasIndex>,
    pub(super) delta_index: Arc<DeltaIndex>,
    pub(super) packer: Mutex<StripePacker>,
    pub(super) compaction_packer: Mutex<Option<StripePacker>>,
    pub(super) slab_plans: Mutex<ClockCache<SlabId, Arc<PlacementPlan>>>,
    pub(super) retired_slabs: RwLock<HashSet<SlabId>>,
    pub(super) abandoned_slabs: Mutex<HashMap<SlabId, Arc<SlabLoc>>>,
    pub(super) pending_deletes: Mutex<HashMap<SlabId, Arc<SlabLoc>>>,
    pub(super) directory: Arc<StripeDir>,
    cache: Arc<ReadCache>,
    pub(super) reader: Reader,
    pub(super) wal: Option<MetaWal>,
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
        let cas = Arc::new(CasIndex::new());
        let pending_deletes = Mutex::new(HashMap::new());
        let wal = match &config.meta_ring {
            Some(ring) => Some(MetaWal::open_and_replay_ring(
                Arc::clone(ring),
                config.volume_store.as_deref(),
                &directory,
                &cas,
                &pending_deletes,
            )?),
            None => None,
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
        let packer = StripePacker::with_shared_seq(replica_prefix, Arc::clone(&next_local_seq));
        let fabric = Self {
            config: shared_config,
            admission: RwLock::new(PlacementAdmission {
                generation: PlacementGeneration::new(),
                blocked: false,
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
            pending_deletes,
            directory,
            cache,
            reader,
            wal,
            metrics: WriteMetrics::default(),
        };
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

    /// Prune a retired `SlabId` once all of its physical shards have been deleted.
    pub fn prune_retired_slab(&self, slab_id: SlabId) -> bool {
        self.retired_slabs.write().remove(&slab_id)
    }

    /// Count of currently tracked retired slab IDs awaiting physical shard deletion.
    pub fn retired_slab_count(&self) -> usize {
        self.retired_slabs.read().len()
    }

    /// Project an approved pin and its receipt in a single MetaWal frame.
    pub fn apply_acquisition(&self, token: [u8; 32], ptr: ExtentPtr) -> Result<()> {
        let wal = self
            .wal
            .as_ref()
            .ok_or_else(|| Error::Conflict("acquisition requires MetaWal".into()))?;
        self.checkpoint_wal_if_needed()?;
        wal.pin_frame(&self.cas, &[ptr], true, Some((token, ptr)))?;
        self.checkpoint_wal_if_needed()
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
        let mut slab_pins = self.cas.slab_write_pins();
        let maybe_packed = {
            let mut packer = self.packer.lock();
            let active = packer.active_slab_id();
            let packed = self.take_packer_flush(&mut packer, &mut slab_pins)?;
            let mut comp_packer = self.compaction_packer.lock();
            let mut retired = self.retired_slabs.write();
            retired.insert(active);
            if let Some(cp) = comp_packer.take() {
                retired.insert(cp.active_slab_id());
            }
            drop(retired);
            packer.rotate_slab();
            let mut admission = self.admission.write();
            let fault_tolerance = usize::from(targets.len() >= 2);
            self.install_targets(&mut admission, targets, cached_map, fault_tolerance, false);
            packed
        };
        if let Some(packed) = maybe_packed {
            let max_bytes = self.effective_max_slab_bytes();
            self.commit_packed_stripe(packed, self.cas.epoch(), max_bytes, slab_pins)?;
        }
        Ok(())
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
        old_slab: SlabId,
        new_slab: SlabId,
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

    /// Expose the underlying [`CasIndex`] for epoch/state diagnostics.
    pub fn cas_index(&self) -> &CasIndex {
        &self.cas
    }

    /// Expose the underlying [`ReadCache`] for hit/miss/promotion checks.
    pub fn read_cache(&self) -> &ReadCache {
        &self.cache
    }

    /// Expose the underlying [`StripeDir`] for stripe/profile inspection.
    pub fn directory(&self) -> &StripeDir {
        &self.directory
    }

    /// Expose the shard transport for scrubbers, self-healing, and reverse-scrubbing.
    pub fn transport(&self) -> &Arc<dyn ShardTransport> {
        &self.transport
    }

    /// Expose the shared hedged stripe reader.
    pub fn reader(&self) -> &Reader {
        &self.reader
    }

    /// Return the local replica ID prefix used when minting local `SlabId`s.
    pub fn replica_prefix(&self) -> u32 {
        self.replica_prefix
    }

    /// Return the currently active slab ID staged inside `StripePacker`.
    pub fn active_slab_id(&self) -> SlabId {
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
    pub fn seal_active_slab(&self) -> Result<SlabId> {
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

    pub(super) fn ensure_plan_for_slab(&self, slab_id: SlabId) -> Result<Arc<PlacementPlan>> {
        let admission = self.admitted_placement()?;
        self.plan_under_admission(slab_id, &admission)
    }

    pub(super) fn plan_for_admission(
        &self,
        slab_id: SlabId,
    ) -> Result<(PlacementGeneration, Arc<PlacementPlan>)> {
        let admission = self.admitted_placement()?;
        let plan = self.plan_under_admission(slab_id, &admission)?;
        Ok((admission.generation.clone(), plan))
    }

    fn plan_under_admission(
        &self,
        slab_id: SlabId,
        _admission: &PlacementAdmission,
    ) -> Result<Arc<PlacementPlan>> {
        if let Some(existing) = self.slab_plans.lock().get(&slab_id) {
            return Ok(Arc::clone(existing));
        }
        let plan = {
            let cfg = self.config.read();
            let policy = cfg.placement_policy.load();
            Arc::new(plan_placement_with_policy(
                slab_id,
                &cfg.targets,
                cfg.cluster_map.as_ref(),
                cfg.primary_hint,
                cfg.fault_tolerance,
                &policy,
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
        let plan = self.ensure_plan_for_slab(packer.active_slab_id())?;
        let packed = packer.flush_with_profile(plan.profile)?;
        if let Some(packed) = &packed {
            slab_pins.pin(packed.header.slab_id)?;
        }
        Ok(packed)
    }
}

pub(super) use super::degrade::{query_volume_capacity, resolve_cluster_map};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slab::{BlockTransport, packer::StagedChunk};
    use contracts::slab::{Codec, ContentId};

    fn target(id: u8) -> ReplicaTarget {
        ReplicaTarget {
            replica: ReplicaId([id; 16]),
            pool: ReplicaId([id; 16]).to_hex(),
            node: format!("node-{id}"),
            zone: None,
            rack: None,
            backing_devices: Vec::new(),
            capacity_bytes: 100 << 30,
            unavailable_bytes: 0,
            weight: 1,
            media_class: placement::MediaClass::default(),
            tier_role: placement::TierRole::default(),
            labels: Default::default(),
            primary_affinity: placement::default_primary_affinity(),
            draining: false,
            unhealthy: false,
        }
    }

    #[test]
    fn rejected_and_replaced_inventory_fence_outstanding_degraded_placements() -> Result<()> {
        let initial = vec![target(1), target(2), target(3), target(4)];
        let replacement = vec![target(5), target(6), target(7), target(8)];
        let mut cfg = SlabConfig::new(initial.clone());
        cfg.cache_budget_bytes = 0;
        let fabric = SlabFabric::new(cfg, Arc::new(BlockTransport::new()))?;
        let slab_id = fabric.active_slab_id();
        let (_, old_plan) = fabric.plan_for_admission(slab_id)?;
        let mut packer = StripePacker::new(slab_id.0);
        let bytes = vec![0x42; 1024];
        assert!(
            packer
                .push_chunk(
                    StagedChunk {
                        content_id: ContentId::from_bytes(&bytes),
                        codec: Codec::Raw,
                        raw_len: bytes.len() as u32,
                        stored_len: bytes.len() as u32,
                        delta_base: None,
                        stored_bytes: bytes,
                        unique_idx: 0,
                        refs: 1,
                    },
                    old_plan.profile
                )?
                .is_none()
        );
        let packed = packer.flush_with_profile(old_plan.profile)?.unwrap();

        let retry_slab = SlabId(slab_id.0 + 100);
        let failed = [initial[0].replica];
        // Split the real degraded write path at its publication and retry
        // boundaries: no timing or artificially inserted cache entries.
        let accepted = fabric.plan_degraded_targets(retry_slab, &failed)?;
        let (generation, retry_plan) =
            fabric.publish_degraded_placement(accepted, slab_id, retry_slab)?;
        let late_slab = SlabId(slab_id.0 + 101);
        let later_failure = [initial[1].replica];
        let late_after_block = fabric.plan_degraded_targets(late_slab, &later_failure)?;
        let late_after_replacement = fabric.plan_degraded_targets(late_slab, &later_failure)?;
        let retry = || {
            fabric.retry_fresh_slab(
                packed.clone(),
                retry_slab,
                &retry_plan,
                &generation,
                fabric.cas.epoch(),
            )
        };
        let reject = |candidate| fabric.publish_degraded_placement(candidate, slab_id, late_slab);

        fabric.block_placement();
        assert!(matches!(
            reject(late_after_block),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(retry(), Err(Error::ResourceExhausted(_))));
        assert!(fabric.is_placement_blocked());
        assert!(matches!(
            fabric.current_profile(),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(fabric.unhealthy_replicas_snapshot().len(), initial.len());
        assert!(
            fabric
                .topology_snapshot()?
                .targets()
                .iter()
                .all(|t| t.unhealthy)
        );
        assert!(matches!(
            fabric.ensure_plan_for_slab(slab_id),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(fabric.slab_plans.lock().get(&late_slab).is_none());

        fabric.update_targets(replacement.clone(), None)?;
        let active = fabric.active_slab_id();
        let plan = fabric.ensure_plan_for_slab(active)?;
        assert!(matches!(
            reject(late_after_replacement),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(retry(), Err(Error::ResourceExhausted(_))));
        assert!(!fabric.is_placement_blocked());
        assert!(fabric.unhealthy_replicas_snapshot().is_empty());
        assert_eq!(
            fabric.topology_snapshot()?.targets(),
            replacement.as_slice()
        );
        assert_eq!(fabric.current_profile()?, plan.profile);
        assert!(Arc::ptr_eq(&plan, &fabric.ensure_plan_for_slab(active)?));
        assert!(fabric.slab_plans.lock().get(&late_slab).is_none());
        assert_eq!(fabric.active_slab_id(), active);
        Ok(())
    }
}
