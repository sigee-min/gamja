//! Dedicated-packer batch slab compaction reclaiming fragmented `.slab` space without
//! polluting `S3-FIFO` or clobbering the foreground `StripePacker` (`SF-12`).
#![forbid(unsafe_code)]

use super::{
    cas_pins::SlabWritePinGuard,
    forward::Lanes,
    member::covers,
    packer::{PackedStripe, StagedChunk, StripePacker},
    store::SlabFabric,
    topology::PlacementPlan,
    transport::LocalSlabShard,
    writer::{StripeRecord, write_packed_stripes_batch},
};
use contracts::{
    replication::Configuration,
    slab::{
        CompactReport, ContentId, ExtentPtr, SlabRef,
        forward::{CLOSED_KEY, Write, closed_with, retired_version},
    },
};
use model::{Error, Result};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

struct ClearCompactionPacker<'a>(&'a SlabFabric);

impl Drop for ClearCompactionPacker<'_> {
    fn drop(&mut self) {
        *self.0.compaction_packer.lock() = None;
    }
}

/// A pass that moved its slab leaves nothing to reopen; any other way out does.
struct ReopenDrained<'a>(&'a SlabFabric, SlabRef);

impl Drop for ReopenDrained<'_> {
    fn drop(&mut self) {
        self.0.cas.abort_drain_slab(self.1);
    }
}

/// Where the last of `records` ends in fragment `index`.
fn written_end(records: &[Arc<StripeRecord>], index: u8) -> Option<u64> {
    let ends = records.iter().filter_map(|stripe| {
        let offset = stripe.shard_disk_offsets.get(usize::from(index));
        offset
            .copied()
            .flatten()?
            .checked_add(u64::from(stripe.header.shard_bytes))
    });
    ends.max()
}

impl SlabFabric {
    /// Of a slab another store wrote, a member logs no stripe: it holds the
    /// fragment and counts the references. The writer made the fragments durable
    /// before any pointer into them was decided, so the records, and with them
    /// the slab's size, are read from there and logged as the writer logged
    /// them. Evidence that is short of a holder, of what a disk here holds or of
    /// a reference leaves the slab for a later pass.
    fn record_held_slabs(&self, membership: Option<&[u8]>) -> Result<()> {
        // A holder is reached at the disks the ordered membership lists.
        if let Some(held) = membership {
            self.name_disks(&Configuration::decode(held)?.disks);
        }
        let Some(wal) = &self.wal else {
            return Ok(());
        };
        let _pass = self.passes.lock();
        let mut held = BTreeMap::<SlabRef, Vec<LocalSlabShard>>::new();
        for shard in self.transport.list_local_shards()? {
            if shard.slab_id.store != self.origin.0 {
                held.entry(shard.slab_id).or_default().push(shard);
            }
        }
        for (id, shards) in held {
            let reaches = |records: &[Arc<StripeRecord>]| {
                shards
                    .iter()
                    .all(|shard| written_end(records, shard.shard_index) >= Some(shard.size_bytes))
            };
            if self.cas.forwards.read().retired(id)
                || self.pending_deletes.lock().contains_key(&id)
                || reaches(&self.directory.slab_stripes(id))
            {
                continue;
            }
            let Ok((_, records)) = self.reader.held_stripes(id, None) else {
                continue;
            };
            let records: Vec<_> = records.into_iter().map(Arc::new).collect();
            // A holder that did not answer shows no stripe of its fragment.
            let answered = records.first().is_some_and(|first| {
                (0..first.shard_disk_offsets.len()).all(|index| {
                    records
                        .iter()
                        .any(|record| record.shard_disk_offsets[index].is_some())
                })
            });
            let referred = self.cas.slab_pointers(id);
            let covered = referred
                .iter()
                .all(|&ptr| records.iter().any(|record| covers(&record.header, ptr)));
            if !(answered && covered && reaches(&records)) {
                continue;
            }
            for page in records.chunks(256) {
                self.checkpoint_wal_if_needed()?;
                wal.apply_stripes(&self.directory, &self.cas, page)?;
            }
        }
        Ok(())
    }

    /// A crash can leave an append beyond the last published stripe on a
    /// destination that already holds live data. Only nominate it. The same
    /// lane decision and pin checks govern the whole slab as for any move.
    /// Without a restart, abandoning the append nominates it instead.
    pub(super) fn nominate_unpublished_tails(&self) -> Result<()> {
        for shard in self.transport.list_local_shards()? {
            let id = shard.slab_id;
            if id.store != self.origin.0 {
                continue;
            }
            let end = written_end(&self.directory.slab_stripes(id), shard.shard_index);
            if end.is_some_and(|end| end < shard.size_bytes) {
                self.cas.nominate_tail(id);
            }
        }
        Ok(())
    }

    pub fn compact_page(
        &self,
        cursor: &mut (usize, Option<SlabRef>),
        limit: usize,
        held: &mut BTreeMap<&'static str, u64>,
    ) -> Result<(CompactReport, u64)> {
        // Replay any physical shard deletes queued before a previous crash even when no new
        // slabs qualify for compaction.
        self.drain_pending_shard_deletes()?;
        // The member that decides moves weighs every slab it holds.
        if *cursor == Default::default()
            && let Some(lanes) = self.move_plan()?
        {
            self.record_held_slabs(lanes[0].1.configuration.as_deref())?;
        }

        let active_slab = {
            let mut packer = self.packer.lock();
            let active = packer.active_slab_id();
            if let Some((total, live)) = self.cas.slab_usage(active)
                && total > 0
                && live.saturating_mul(100) / total < 50
            {
                let mut slab_pins = self.cas.slab_write_pins();
                if let Some(packed) = self.take_packer_flush(&mut packer, &mut slab_pins)? {
                    drop(packer);
                    self.commit_packed_stripe(packed, self.cas.epoch(), None, slab_pins)?;
                    let mut packer = self.packer.lock();
                    packer.rotate_slab();
                } else {
                    packer.rotate_slab();
                }
                None
            } else {
                Some(active)
            }
        };

        let (scanned_slabs, eligible_slabs, partial) =
            self.cas.compaction_page(active_slab, cursor, limit, held);
        let mut report = CompactReport {
            scanned_slabs,
            eligible_slabs,
            compacted_slabs: 0,
            reclaimed_bytes: 0,
            relocated_extents: 0,
        };

        // Dedicated compaction packer isolated from foreground `self.packer` yet tracked by
        // `self.compaction_packer` so degradation, topology changes, and abandoned-slab
        // reclamation can seal it before relinquishing slab ownership.
        let _clear_comp_packer = ClearCompactionPacker(self);
        for idx in 0..report.eligible_slabs.len() {
            let old_slab_id = report.eligible_slabs[idx];
            if let Some(reason) = self.compact_single_slab(old_slab_id, &mut report)?
                && let Some((total, live)) = self.cas.slab_usage(old_slab_id)
            {
                let bytes = held.entry(reason).or_default();
                *bytes = bytes.saturating_add(total.saturating_sub(live));
            }
        }
        // Only an index removal credits bytes. Replayed or deferred unlinks credit zero.
        report.reclaimed_bytes = self
            .unlinked_bytes
            .swap(0, std::sync::atomic::Ordering::Relaxed);
        Ok((report, partial))
    }

    fn compact_single_slab(
        &self,
        old_slab_id: SlabRef,
        report: &mut CompactReport,
    ) -> Result<Option<&'static str>> {
        // Profile-bound slabs must never be repacked into the default shared compaction packer
        // (that would bypass disk_class, tier_role, or durability policy). Unreferenced (0 live)
        // profile slabs fall through to durable retirement and shard deletion below.
        if let Some(bound_profile) = self.slab_storage_profile(old_slab_id) {
            let live_bytes = self.cas.slab_usage(old_slab_id).map_or(0, |(_, live)| live);
            if live_bytes > 0 {
                let _ = self.plan_for_storage_profile(old_slab_id, &bound_profile)?;
                return Ok(Some("profile"));
            }
        }
        // Only its writer logged which storage profile a slab is bound to. A
        // member that took one over moves none of its content: the slab goes
        // once nothing refers into it.
        if old_slab_id.store != self.origin.0
            && self
                .cas
                .slab_usage(old_slab_id)
                .is_some_and(|(_, live)| live > 0)
        {
            return Ok(Some("writer_binding"));
        }
        // Never drain an active packer slab: its stripes are write-pinned only as they are
        // packed. Once rotated/sealed away a slab is never reactivated, and every stripe packed
        // for it was pinned under its packer before this check, so `begin_drain_slab` waits for
        // all of them. Both packers are released before waiting (lock order:
        // `packer -> compaction_packer -> base_pins.state`).
        {
            let packer = self.packer.lock();
            let comp_packer = self.compaction_packer.lock();
            if packer.active_slab_id() == old_slab_id
                || comp_packer
                    .as_ref()
                    .is_some_and(|cp| cp.active_slab_id() == old_slab_id)
            {
                return Ok(Some("active"));
            }
        }
        // Yield this candidate while a reader, writer or handoff pins it.
        // The drain still synchronizes against a pin taken after this check.
        if self.cas.slab_pinned(old_slab_id) {
            return Ok(Some("slab_pin"));
        }
        // Moving and retiring are ledger decisions.
        let _pass = self.passes.lock();
        let Some(lanes) = self.move_plan()? else {
            return Ok(Some("lane_ownership"));
        };
        let moved = self.close_and_move(old_slab_id, &lanes, report);
        if moved.is_err() {
            // A refusal ends with the pass; a later tick retries this.
            let _ = self.give_up_passes();
        }
        moved.map(|()| None)
    }

    fn close_and_move(
        &self,
        old_slab_id: SlabRef,
        lanes: &Lanes,
        report: &mut CompactReport,
    ) -> Result<()> {
        let (ledger, plan) = &lanes[0];
        // Read before the live entries: a pass planned while an earlier decision
        // is undecided is then refused by its guard on the list.
        let listed = self.cas.forwards.read().retired_list();
        let version = retired_version(&listed);
        // Closed first in every other lane: whoever leads one later has
        // projected it, so it neither deduplicates nor packs into the slab.
        for (lane, plan) in &lanes[1..] {
            if plan.epoch.term.is_some() {
                let before = lane.closed()?;
                let held = before.as_deref().unwrap_or_default();
                let after = Some(closed_with(held, old_slab_id, version));
                let key = CLOSED_KEY.to_vec();
                lane.decide(plan, &[Write { key, before, after }])?;
            }
        }
        self.delta_index.invalidate_slab(old_slab_id);
        let mut live_extents = self.cas.begin_drain_slab(old_slab_id);
        let _reopen = ReopenDrained(self, old_slab_id);
        // Stripes and their rows come out in offset order.
        live_extents.sort_unstable_by_key(|(_, ptr, _)| ptr.byte_offset);
        type StripeLiveChunks = BTreeMap<u32, (Arc<StripeRecord>, Vec<ExtentPtr>)>;
        let mut by_stripe: StripeLiveChunks = BTreeMap::new();
        for (_, old_ptr, _rc) in live_extents {
            let record = self
                .directory
                .lookup_stripe(old_slab_id, old_ptr.byte_offset)?;
            by_stripe
                .entry(record.header.logical_offset)
                .or_insert_with(|| (record, Vec::new()))
                .1
                .push(old_ptr);
        }

        // Live chunks move as they are stored: a delta keeps naming its base,
        // whose new place the resolver knows.
        let mut old_by_cid: HashMap<ContentId, ExtentPtr> = HashMap::new();
        let mut staged_chunks: Vec<StagedChunk> = Vec::new();
        for (record, stripe_extents) in by_stripe.values() {
            let stripe_bytes = self.read_verified_stripe_payload(record)?;
            for &old_ptr in stripe_extents {
                let stored = old_ptr
                    .byte_offset
                    .checked_sub(record.header.logical_offset)
                    .and_then(|start| {
                        let start = start as usize;
                        stripe_bytes.get(start..start + old_ptr.stored_len as usize)
                    })
                    .ok_or_else(|| {
                        Error::Corruption("compaction extent exceeds verified stripe bounds".into())
                    })?;
                old_by_cid.insert(old_ptr.content_id, old_ptr);
                staged_chunks.push(StagedChunk {
                    content_id: old_ptr.content_id,
                    codec: old_ptr.codec,
                    raw_len: old_ptr.raw_len,
                    stored_len: old_ptr.stored_len,
                    delta_base: old_ptr.delta_base,
                    stored_bytes: stored.to_vec(),
                    unique_idx: 0,
                    refs: 1,
                });
            }
        }

        // Pin compaction destination slabs while `compaction_packer` is held (before unlocking),
        // keeping those write pins through `MetaWal` commit so reclamation cannot claim them.
        let mut slab_pins = self.cas.slab_write_pins();
        let packed_stripes = self.pack_compaction_chunks(staged_chunks, &mut slab_pins)?;
        let mut relocations: Vec<(ExtentPtr, ExtentPtr)> = Vec::with_capacity(old_by_cid.len());
        let new_stripes = self.flush_compaction_stripes(
            packed_stripes,
            &old_by_cid,
            &mut relocations,
            &mut slab_pins,
        )?;

        if let Err(err) = self.publish_moved_stripes(&new_stripes) {
            self.record_abandoned_records(new_stripes.iter().map(Arc::as_ref));
            return Err(err);
        }
        let new_by_cid: HashMap<ContentId, ExtentPtr> = relocations
            .iter()
            .map(|(old, new)| (old.content_id, *new))
            .collect();
        // Stripes are keyed by offset and hold offsets in order.
        let moved: Vec<(ExtentPtr, ExtentPtr)> = by_stripe
            .values()
            .flat_map(|(_, stripe)| stripe)
            .filter_map(|old| new_by_cid.get(&old.content_id).map(|new| (*old, *new)))
            .collect();
        let rows = self.cas.forwards.read().plan(listed, old_slab_id, &moved);
        // Projecting the decision moves the entries and drops the old slab.
        ledger.decide(plan, &rows)?;
        drop(slab_pins);
        report.relocated_extents += relocations.len();

        // Physical shard unlinks execute strictly AFTER durable MetaWal commit and are replayed
        // idempotently on restart if interrupted.
        self.drain_pending_shard_deletes()?;

        report.compacted_slabs += 1;
        Ok(())
    }

    /// Stripes written for a move are recorded before it is decided, so a
    /// refused decision leaves them for the next pass to retire.
    fn publish_moved_stripes(&self, stripes: &[Arc<StripeRecord>]) -> Result<()> {
        self.checkpoint_wal_if_needed()?;
        let _published = self.publication(stripes.iter().map(|record| &*record.location))?;
        if let Some(wal) = &self.wal {
            return wal.apply_stripes(&self.directory, &self.cas, stripes);
        }
        for rec in stripes {
            self.directory.enter(Arc::clone(rec), &self.cas);
        }
        Ok(())
    }

    fn pack_compaction_chunks(
        &self,
        staged_chunks: Vec<StagedChunk>,
        slab_pins: &mut SlabWritePinGuard<'_>,
    ) -> Result<Vec<PackedStripe>> {
        if staged_chunks.is_empty() {
            return Ok(Vec::new());
        }
        let mut guard = self.compaction_packer.lock();
        let comp_packer = guard.get_or_insert_with(|| {
            StripePacker::with_shared_seq(
                self.origin,
                self.replica_prefix,
                Arc::clone(&self.next_local_seq),
            )
        });
        self.ensure_open_packer_slab(comp_packer);
        let mut packed_stripes = Vec::new();
        let result = (|| -> Result<()> {
            for staged in staged_chunks {
                let plan = self.ensure_plan_for_slab(comp_packer.active_slab_id())?;
                if let Some(packed) = comp_packer.push_chunk(staged, plan.profile)? {
                    slab_pins.pin(packed.header.slab_id)?;
                    packed_stripes.push(packed);
                }
            }
            if let Some(packed) = self.take_packer_flush(comp_packer, slab_pins)? {
                packed_stripes.push(packed);
            }
            Ok(())
        })();
        if result.is_err() {
            comp_packer.discard_pending();
        }
        result?;
        Ok(packed_stripes)
    }

    /// Idempotently unlink all physical slab shards recorded in the durable pending-delete queue,
    /// persisting `CompleteDeleteSlab` to `MetaWal` after every shard of a queued slab is deleted.
    pub fn drain_pending_shard_deletes(&self) -> Result<usize> {
        if self.wal.is_some() && !self.pending_deletes.lock().is_empty() {
            let _ = self.checkpoint_wal_if_needed();
        }
        let pending: Vec<SlabRef> = self.pending_deletes.lock().keys().copied().collect();
        let mut completed = 0usize;
        let mut first_err: Option<Error> = None;
        for slab_id in pending {
            let Some(guard) = self.cas.try_claim_pending_delete(slab_id) else {
                continue;
            };
            match self.execute_pending_slab_delete(slab_id, guard, true) {
                Ok(deleted) => completed += usize::from(deleted),
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(completed)
    }

    /// Count of slabs currently queued for physical shard deletion after compaction commit.
    pub fn pending_shard_delete_count(&self) -> usize {
        self.pending_deletes.lock().len()
    }

    fn flush_compaction_stripes(
        &self,
        packed_stripes: Vec<PackedStripe>,
        old_by_cid: &HashMap<ContentId, ExtentPtr>,
        relocations: &mut Vec<(ExtentPtr, ExtentPtr)>,
        slab_pins: &mut SlabWritePinGuard<'_>,
    ) -> Result<Vec<Arc<StripeRecord>>> {
        if packed_stripes.is_empty() {
            return Ok(Vec::new());
        }
        let epoch = self.cas.epoch();
        let mut direct_batch: Vec<(PackedStripe, Arc<PlacementPlan>)> =
            Vec::with_capacity(packed_stripes.len());
        let mut remap_stripes: Vec<PackedStripe> = Vec::new();
        {
            let retired = self.retired_slabs.read();
            for packed in packed_stripes {
                let slab_id = packed.header.slab_id;
                debug_assert!(
                    slab_pins.holds(slab_id),
                    "compaction slab must be write-pinned"
                );
                let plan = self.ensure_plan_for_slab(slab_id)?;
                if retired.contains(&slab_id)
                    || plan.profile != packed.header.profile
                    || self.cas.slab_is_closed(slab_id)
                {
                    remap_stripes.push(packed);
                } else {
                    direct_batch.push((packed, plan));
                }
            }
        }
        self.reserve_slab_layouts(direct_batch.iter().map(|(_, plan)| plan))?;
        let outcome = write_packed_stripes_batch(direct_batch, epoch, &self.transport);
        let mut new_stripes = Vec::with_capacity(
            outcome.committed.len() + outcome.failures.len() + remap_stripes.len(),
        );
        for (record, extents, _) in outcome.committed {
            self.collect_compaction_record(
                record,
                extents,
                old_by_cid,
                relocations,
                &mut new_stripes,
            )?;
        }
        let mut remaining_failures = outcome.failures.into_iter();
        while let Some(failure) = remaining_failures.next() {
            let (record, extents, _) = match self.degrade_write_failure(failure, epoch, slab_pins) {
                Ok(staged) => staged,
                Err(err) => {
                    for rest in remaining_failures {
                        self.record_abandoned_failure(&rest);
                    }
                    self.record_abandoned_records(new_stripes.iter().map(Arc::as_ref));
                    return Err(err);
                }
            };
            self.collect_compaction_record(
                record,
                extents,
                old_by_cid,
                relocations,
                &mut new_stripes,
            )?;
        }
        for packed in remap_stripes {
            let (record, extents, _) = match self.remap_to_fresh_slab(packed, epoch, slab_pins) {
                Ok(staged) => staged,
                Err(err) => {
                    self.record_abandoned_records(new_stripes.iter().map(Arc::as_ref));
                    return Err(err);
                }
            };
            self.collect_compaction_record(
                record,
                extents,
                old_by_cid,
                relocations,
                &mut new_stripes,
            )?;
        }
        Ok(new_stripes)
    }

    fn collect_compaction_record(
        &self,
        record: Arc<StripeRecord>,
        extents: Vec<ExtentPtr>,
        old_by_cid: &HashMap<ContentId, ExtentPtr>,
        relocations: &mut Vec<(ExtentPtr, ExtentPtr)>,
        new_stripes: &mut Vec<Arc<StripeRecord>>,
    ) -> Result<()> {
        for new_ptr in extents {
            let old_ptr = old_by_cid
                .get(&new_ptr.content_id)
                .copied()
                .ok_or_else(|| {
                    Error::backend_message("compaction stripe extent missing source ContentId")
                })?;
            relocations.push((old_ptr, new_ptr));
        }
        new_stripes.push(record);
        Ok(())
    }
}
