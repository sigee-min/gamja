//! Fail-closed `SlabFabric` stripe remapping and topology degradation without
//! poisoning `cfg.targets` or `unhealthy_replicas` on sub-quorum write failures.
#![forbid(unsafe_code)]

use super::{
    cas::CasIndex,
    cas_pins::{ActiveDeleteGuard, SlabWritePinGuard},
    format::{ErasureProfile, SlabBinding, StripeHeader},
    packer::{PackedStripe, StripePacker},
    store::{PlacementGeneration, SlabFabric},
    topology::{PlacementPlan, plan_placement_for_binding},
    wal::MetaWal,
    writer::{
        StagedStripe, StripeDir, StripeRecord, StripeWriteFailure, write_packed_stripe_inner,
    },
};
use contracts::{
    replication::ReplicaId,
    slab::{SlabId, SlabLoc, SlabRef},
};
use model::Result;
use parking_lot::Mutex;
use placement::{ClusterMap, replication::ReplicaTarget};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::Ordering},
};

pub(super) struct ReconciledOpenState {
    pub(super) abandoned_slabs: HashMap<SlabRef, Arc<SlabLoc>>,
    pub(super) retired_slabs: HashSet<SlabRef>,
}

/// Reconcile durable `OP_RESERVE_SLAB` allocations and replayed pending deletes against
/// authoritative `MetaWal` publication before minting any new `SlabRef`. Every reservation never
/// resolved by publication or a deletion record is an abandoned slab whose complete attempted
/// layout (every participating replica, not only local shards) is recovered from the WAL itself,
/// so recovery never depends on a local-only physical shard scan.
pub(super) fn reconcile_on_open(
    reservations: HashMap<SlabRef, Arc<SlabLoc>>,
    directory: &StripeDir,
    cas: &CasIndex,
    pending_deletes: &Mutex<HashMap<SlabRef, Arc<SlabLoc>>>,
) -> ReconciledOpenState {
    let pending_ids: HashSet<SlabRef> = pending_deletes.lock().keys().copied().collect();
    let mut retired_slabs = HashSet::new();
    for &slab_id in &pending_ids {
        retired_slabs.insert(slab_id);
        cas.seal_slab_for_delete(slab_id);
    }
    let mut abandoned_slabs = HashMap::new();
    for (slab_id, loc) in reservations {
        if directory.locate_arc(slab_id).is_some()
            || cas.slab_live_extents(slab_id).is_some()
            || pending_ids.contains(&slab_id)
        {
            continue;
        }
        abandoned_slabs.insert(slab_id, loc);
        retired_slabs.insert(slab_id);
        cas.seal_slab_for_delete(slab_id);
    }
    ReconciledOpenState {
        abandoned_slabs,
        retired_slabs,
    }
}

pub(super) struct DegradedPlacement {
    pub(super) generation: PlacementGeneration,
    pub(super) targets: Vec<ReplicaTarget>,
    pub(super) cluster_map: Option<ClusterMap>,
    pub(super) plan: Arc<PlacementPlan>,
}

impl SlabFabric {
    pub(super) fn remap_to_fresh_slab(
        &self,
        packed: PackedStripe,
        epoch: u64,
        slab_pins: &mut SlabWritePinGuard<'_>,
    ) -> Result<StagedStripe> {
        let new_slab_id = self.mint_pinned_slab(slab_pins)?;
        let (generation, plan) = self.plan_for_admission(new_slab_id, &packed.binding)?;
        match self.retry_fresh_slab(packed, new_slab_id, &plan, &generation, epoch)? {
            Ok(out) => Ok(out),
            Err(failure) => self.degrade_write_failure(failure, epoch, slab_pins),
        }
    }

    /// Mint a fresh local `SlabRef`, write-pinned before any shard append or `MetaWal` publication
    /// exposes it in CAS usage, so compaction cannot drain it at `0%` live before `insert_live`.
    fn mint_pinned_slab(&self, slab_pins: &mut SlabWritePinGuard<'_>) -> Result<SlabRef> {
        let seq = self.next_local_seq.fetch_add(1, Ordering::AcqRel).max(1);
        let new_slab_id = self.slab_ref(SlabId(
            (u64::from(self.replica_prefix) << 32) | u64::from(seq),
        ));
        slab_pins.pin(new_slab_id)?;
        Ok(new_slab_id)
    }

    /// Rotate `packer` away from any retired, closed, or deletion-sealed slab before staging new
    /// chunks so neither foreground nor compaction packers can reuse a slab undergoing retirement.
    pub(super) fn ensure_open_packer_slab(&self, packer: &mut StripePacker) {
        if packer.has_pending() {
            return;
        }
        loop {
            let slab_id = packer.active_slab_id();
            if self.retired_slabs.read().contains(&slab_id)
                || self.cas.is_slab_sealed_for_delete(slab_id)
                || self.cas.slab_is_closed(slab_id)
                || self.writable(slab_id).is_err()
            {
                packer.rotate_slab();
            } else {
                break;
            }
        }
    }

    pub(super) fn plan_degraded_targets(
        &self,
        slab_id: SlabRef,
        binding: &SlabBinding,
        failed_replicas: &[ReplicaId],
    ) -> Result<DegradedPlacement> {
        let (
            generation,
            mut candidate_targets,
            excluded,
            primary_hint,
            fault_tolerance,
            policy,
            map_meta,
        ) = {
            let admission = self.admitted_placement()?;
            let cfg = self.config.read();
            let map_meta = cfg
                .cluster_map
                .as_ref()
                .map(|m| (m.epoch(), m.overrides().clone()));
            (
                admission.generation.clone(),
                cfg.targets.clone(),
                admission.excluded.clone(),
                cfg.primary_hint,
                cfg.fault_tolerance,
                cfg.placement_policy.load_full(),
                map_meta,
            )
        };
        for target in &mut candidate_targets {
            if failed_replicas.contains(&target.replica) {
                target.unhealthy = true;
            }
        }
        let (epoch, overrides) = map_meta.unwrap_or((1, Default::default()));
        let candidate_map = ClusterMap::build(epoch, candidate_targets.clone(), overrides)?;
        let (targets, map) =
            super::store::placement_view(&excluded, &candidate_targets, Some(&candidate_map))?;
        let plan = plan_placement_for_binding(
            slab_id,
            &targets,
            map.as_deref(),
            (primary_hint, fault_tolerance),
            &policy,
            binding,
        )?;
        Ok(DegradedPlacement {
            generation,
            targets: candidate_targets,
            cluster_map: Some(candidate_map),
            plan: Arc::new(plan),
        })
    }

    /// Fresh-slab retries have their own admission point; an earlier admitted
    /// write or published candidate is not authority to append under a newer
    /// topology. Do not hold topology locks across fan-out transport I/O.
    pub(super) fn retry_fresh_slab(
        &self,
        packed: PackedStripe,
        new_slab_id: SlabRef,
        plan: &Arc<PlacementPlan>,
        generation: &PlacementGeneration,
        epoch: u64,
    ) -> Result<std::result::Result<StagedStripe, StripeWriteFailure>> {
        let remapped = remap_packed_stripe(packed, new_slab_id, plan.profile)?;
        self.validate_placement_generation(generation)?;
        self.reserve_slab_layouts([plan])?;
        Ok(write_packed_stripe_inner(
            remapped,
            plan,
            epoch,
            &self.transport,
        ))
    }

    /// Canonical pre-I/O allocation fence: durably reserve every slab layout a shard append is
    /// about to target before any transport I/O, failing closed (no append) if the reservation
    /// cannot be made durable. Every fabric stripe write funnels through this gate.
    pub(super) fn reserve_slab_layouts<'a>(
        &self,
        plans: impl IntoIterator<Item = &'a Arc<PlacementPlan>>,
    ) -> Result<()> {
        if let Some(wal) = &self.wal {
            for plan in plans {
                wal.reserve_slab_layout(&self.directory, &plan.location)?;
            }
        }
        Ok(())
    }

    /// Record a slab that had transport I/O attempted (or staged stripes aborted before publication).
    /// Lane 0 retires it once no writer holds it.
    pub(super) fn record_abandoned_slab(&self, slab_id: SlabRef, loc: Arc<SlabLoc>) {
        if slab_id.is_zero() {
            return;
        }
        self.abandoned_slabs.lock().entry(slab_id).or_insert(loc);
    }

    pub(super) fn record_abandoned_failure(&self, failure: &StripeWriteFailure) {
        if let Some(loc) = &failure.location {
            self.record_abandoned_slab(failure.packed.header.slab_id, Arc::clone(loc));
        }
    }

    pub(super) fn record_abandoned_records<'a>(
        &self,
        records: impl IntoIterator<Item = &'a StripeRecord>,
    ) {
        for record in records {
            self.record_abandoned_slab(record.header.slab_id, Arc::clone(&record.location));
        }
    }

    /// Drop every fragment of a retired slab this member holds, continuing past a
    /// failing disk and treating `Error::NotFound` as already unlinked.
    pub(super) fn delete_slab_shards(&self, slab_id: SlabRef, loc: &SlabLoc) -> Result<()> {
        let mut first_err: Option<model::Error> = None;
        for shard in &loc.shards {
            match self.transport.delete_shard(
                contracts::replication::ReplicaId(shard.replica),
                slab_id,
                shard.index,
            ) {
                Ok(bytes) => {
                    self.unlinked_bytes
                        .fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
                }
                Err(model::Error::NotFound) => {}
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Abandoned slabs that no writer holds, each sealed against a new one. Only
    /// a decided retirement removes their fragments.
    pub(super) fn unheld_abandoned(&self) -> Vec<SlabRef> {
        let fenced = self.wal.as_ref().is_some_and(MetaWal::is_fenced);
        if fenced || self.abandoned_slabs.lock().is_empty() {
            return Vec::new();
        }
        let mut unheld = Vec::new();
        let mut packer = self.packer.lock();
        let mut comp_packer = self.compaction_packer.lock();
        // Lock order: packer -> compaction_packer -> base_pins.state
        //             -> abandoned_slabs / directory / cas.slabs.
        self.cas.with_pin_state_mut(|pinned_slabs, sealed, _| {
            self.abandoned_slabs.lock().retain(|&slab_id, _| {
                // Any slab with committed stripes belongs to StripeDir / CasIndex / GC,
                // never to uncommitted abandoned-slab cleanup.
                if self.directory.locate_arc(slab_id).is_some()
                    || self.cas.slab_live_extents(slab_id).is_some()
                {
                    self.cas.nominate_tail(slab_id);
                    return false;
                }
                // Seal both foreground and compaction packers away from this slab before
                // relinquishing ownership so no new writer can pack or pin into it.
                if packer.active_slab_id() == slab_id {
                    if packer.has_pending() {
                        return true;
                    }
                    packer.rotate_slab();
                }
                if let Some(cp) = comp_packer.as_ref()
                    && cp.active_slab_id() == slab_id
                {
                    if cp.has_pending() {
                        return true;
                    }
                    *comp_packer = None;
                }
                if !pinned_slabs.contains_key(&slab_id) && unheld.len() < 32 {
                    sealed.insert(slab_id);
                    unheld.push(slab_id);
                }
                true
            });
        });
        unheld
    }

    /// Execute physical shard deletion and durable `OP_COMPLETE_DELETE_SLAB` completion for an
    /// exclusively claimed pending-delete slab. Keeps `sealed_for_delete` and `retired_slabs`
    /// active until both physical unlinks and durable completion succeed.
    pub(super) fn execute_pending_slab_delete(
        &self,
        slab_id: SlabRef,
        guard: ActiveDeleteGuard<'_>,
        checkpoint_after: bool,
    ) -> Result<bool> {
        // Read the authoritative pending layout only AFTER the exclusive claim. The
        // WAL may have merged additional attempted layouts when enqueueing this slab.
        let loc = self.pending_deletes.lock().get(&slab_id).cloned();
        let Some(loc) = loc else {
            guard.finish_completed();
            return Ok(false);
        };
        if self.cas.slab_pinned(slab_id) {
            return Err(model::Error::Conflict(
                format!("refusing to delete write-pinned slab {slab_id}").into(),
            ));
        }
        self.delete_slab_shards(slab_id, &loc)?;
        if let Some(wal) = &self.wal {
            wal.apply_complete_delete_slab(&self.pending_deletes, slab_id)?;
        } else {
            self.pending_deletes.lock().remove(&slab_id);
        }
        self.slab_plans.lock().remove(&slab_id);
        self.retired_slabs.write().remove(&slab_id);
        guard.finish_completed();
        if checkpoint_after && self.wal.is_some() {
            self.checkpoint_wal_if_needed()?;
        }
        Ok(true)
    }

    pub(super) fn degrade_write_failure(
        &self,
        failure: StripeWriteFailure,
        epoch: u64,
        slab_pins: &mut SlabWritePinGuard<'_>,
    ) -> Result<StagedStripe> {
        self.record_abandoned_failure(&failure);
        if let model::Error::ResourceExhausted(ref msg) = failure.error {
            if msg.contains("slot capacity") {
                let old_slab = failure.packed.header.slab_id;
                {
                    let mut packer = self.packer.lock();
                    let mut comp_packer = self.compaction_packer.lock();
                    self.retired_slabs.write().insert(old_slab);
                    if packer.active_slab_id() == old_slab {
                        packer.rotate_slab();
                    }
                    if comp_packer
                        .as_ref()
                        .is_some_and(|cp| cp.active_slab_id() == old_slab)
                    {
                        *comp_packer = None;
                    }
                }
                let new_slab_id = self.mint_pinned_slab(slab_pins)?;
                let (generation, plan) =
                    self.plan_for_admission(new_slab_id, &failure.packed.binding)?;
                return self
                    .retry_fresh_slab(*failure.packed, new_slab_id, &plan, &generation, epoch)?
                    .map_err(|f| {
                        self.record_abandoned_failure(&f);
                        f.error
                    });
            }
            return Err(failure.error);
        }
        if failure.failed_replicas.is_empty() {
            return Err(failure.error);
        }
        let new_slab_id = self.mint_pinned_slab(slab_pins)?;
        let binding = Arc::clone(&failure.packed.binding);
        let candidate =
            self.plan_degraded_targets(new_slab_id, &binding, &failure.failed_replicas)?;
        let (generation, new_plan) =
            self.publish_degraded_placement(candidate, failure.packed.header.slab_id, new_slab_id)?;
        match self.retry_fresh_slab(*failure.packed, new_slab_id, &new_plan, &generation, epoch)? {
            Ok(out) => Ok(out),
            Err(f) => {
                self.record_abandoned_failure(&f);
                self.slab_plans.lock().remove(&new_slab_id);
                if !f.failed_replicas.is_empty()
                    && let Err(plan_err) =
                        self.plan_degraded_targets(new_slab_id, &binding, &f.failed_replicas)
                {
                    return Err(plan_err);
                }
                Err(f.error)
            }
        }
    }
}

fn remap_packed_stripe(
    mut packed: PackedStripe,
    new_slab_id: SlabRef,
    new_profile: ErasureProfile,
) -> Result<PackedStripe> {
    let old_header = packed.header;
    let payload_len = old_header.payload_bytes as usize;
    let (shard_bytes, padded_stripe_bytes) =
        StripePacker::stripe_geometry(payload_len, new_profile.data_shards())?;
    packed.stripe_bytes.truncate(payload_len);
    packed.stripe_bytes.resize(padded_stripe_bytes as usize, 0);
    let old_logical_offset = old_header.logical_offset;
    for ext in &mut packed.extents {
        ext.slab_id = new_slab_id;
        ext.byte_offset -= old_logical_offset;
    }
    packed.header = StripeHeader {
        version: StripeHeader::VERSION,
        slab_id: new_slab_id,
        stripe_index: 0,
        logical_offset: 0,
        payload_bytes: old_header.payload_bytes,
        padded_stripe_bytes,
        shard_bytes,
        profile: new_profile,
    };
    Ok(packed)
}

pub(super) fn query_volume_capacity(store: Option<&std::sync::Arc<volume::Store>>) -> u64 {
    store.map_or(0, |s| {
        let extra = s.stats().ok().map_or(0, |st| {
            st.devices
                .into_iter()
                .filter(|d| d.id > 0)
                .fold(0u64, |a, d| a.saturating_add(d.capacity))
        });
        s.block_container()
            .superblock()
            .capacity
            .saturating_add(extra)
    })
}

pub(super) fn resolve_cluster_map(
    targets: &[placement::replication::ReplicaTarget],
    existing: Option<placement::ClusterMap>,
) -> Result<Option<placement::ClusterMap>> {
    match existing {
        Some(map) if map.matches_targets(targets) => Ok(Some(map)),
        Some(map) if map.covers_membership(targets) => Ok(Some(placement::ClusterMap::build(
            map.epoch(),
            targets.to_vec(),
            map.overrides().clone(),
        )?)),
        Some(_) => Err(model::Error::InvalidArgument(
            "ClusterMap membership disagrees with SlabFabric targets".into(),
        )),
        None => Ok(Some(placement::ClusterMap::build(
            1,
            targets.to_vec(),
            Default::default(),
        )?)),
    }
}
