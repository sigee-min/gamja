//! Dedicated-packer batch slab compaction reclaiming fragmented `.slab` space without
//! polluting `S3-FIFO` or clobbering the foreground `StripePacker` (`SF-12`).
#![forbid(unsafe_code)]

use super::{
    cas_pins::SlabWritePinGuard,
    codec::{DeltaDict, EncodedChunk, decode_chunk_bytes, encode_chunk},
    packer::{PackedStripe, StagedChunk, StripePacker},
    reader_repair::verify_plaintext,
    store::SlabFabric,
    topology::PlacementPlan,
    writer::{StripeRecord, write_packed_stripes_batch},
};
use contracts::slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId};
use model::{Error, Result, cdc::GearTable};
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

impl SlabFabric {
    pub(super) fn compact_slabs_inner(&self) -> Result<CompactReport> {
        // Replay any physical shard deletes queued before a previous crash even when no new
        // slabs qualify for compaction.
        self.drain_pending_shard_deletes()?;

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

        let (scanned_slabs, eligible_slabs) = self.cas.eligible_compaction_slabs(active_slab);
        let mut report = CompactReport {
            scanned_slabs,
            eligible_slabs,
            compacted_slabs: 0,
            reclaimed_bytes: 0,
            relocated_extents: 0,
        };
        if report.eligible_slabs.is_empty() {
            return Ok(report);
        }

        // Dedicated compaction packer isolated from foreground `self.packer` yet tracked by
        // `self.compaction_packer` so degradation, topology changes, and abandoned-slab
        // reclamation can seal it before relinquishing slab ownership.
        let _clear_comp_packer = ClearCompactionPacker(self);
        for idx in 0..report.eligible_slabs.len() {
            let old_slab_id = report.eligible_slabs[idx];
            self.compact_single_slab(old_slab_id, &mut report)?;
        }
        Ok(report)
    }

    fn compact_single_slab(&self, old_slab_id: SlabId, report: &mut CompactReport) -> Result<()> {
        // Profile-bound slabs must never be repacked into the default shared compaction packer
        // (that would bypass disk_class, tier_role, or durability policy). Unreferenced (0 live)
        // profile slabs fall through to durable retirement and shard deletion below.
        if let Some(bound_profile) = self.slab_storage_profile(old_slab_id) {
            let live_bytes = self.cas.slab_usage(old_slab_id).map_or(0, |(_, live)| live);
            if live_bytes > 0 {
                let _ = self.plan_for_storage_profile(old_slab_id, &bound_profile)?;
                return Ok(());
            }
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
                return Ok(());
            }
        }
        self.delta_index.invalidate_slab(old_slab_id);
        let live_extents = self.cas.begin_drain_slab(old_slab_id);
        let old_total = self
            .cas
            .slab_usage(old_slab_id)
            .map_or(0, |(total, _)| total);

        let mut old_by_cid: HashMap<ContentId, ExtentPtr> =
            HashMap::with_capacity(live_extents.len());
        let mut relocations: Vec<(ExtentPtr, ExtentPtr)> = Vec::with_capacity(live_extents.len());
        let mut relocated_bytes = 0u64;

        type StripeLiveChunks = BTreeMap<u32, (Arc<StripeRecord>, Vec<(ContentId, ExtentPtr)>)>;
        let mut by_stripe: StripeLiveChunks = BTreeMap::new();
        for (cid, old_ptr, _rc) in live_extents {
            if old_ptr.codec == Codec::Zero {
                relocations.push((old_ptr, ExtentPtr::zero(old_ptr.raw_len)));
                continue;
            }
            let record = self
                .directory
                .lookup_stripe(old_slab_id, old_ptr.byte_offset)?;
            by_stripe
                .entry(record.header.logical_offset)
                .or_insert_with(|| (record, Vec::new()))
                .1
                .push((cid, old_ptr));
        }

        let mut staged_chunks: Vec<StagedChunk> = Vec::new();
        for (_stripe_off, (record, stripe_extents)) in by_stripe {
            let stripe_bytes = self.read_verified_stripe_payload(&record)?;
            for (cid, old_ptr) in stripe_extents {
                let rel_start = old_ptr
                    .byte_offset
                    .checked_sub(record.header.logical_offset)
                    .ok_or_else(|| {
                        Error::Corruption("compaction extent precedes stripe start".into())
                    })? as usize;
                let rel_end = rel_start
                    .checked_add(old_ptr.stored_len as usize)
                    .filter(|&e| e <= stripe_bytes.len())
                    .ok_or_else(|| {
                        Error::Corruption("compaction extent exceeds verified stripe bounds".into())
                    })?;

                let staged = match old_ptr.codec {
                    Codec::Zero => {
                        relocations.push((old_ptr, ExtentPtr::zero(old_ptr.raw_len)));
                        continue;
                    }
                    Codec::Raw | Codec::Zstd => StagedChunk {
                        content_id: cid,
                        codec: old_ptr.codec,
                        raw_len: old_ptr.raw_len,
                        stored_len: old_ptr.stored_len,
                        delta_base: None,
                        stored_bytes: stripe_bytes[rel_start..rel_end].to_vec(),
                        unique_idx: 0,
                        refs: 1,
                    },
                    Codec::Delta => {
                        let active_base = old_ptr.delta_base.map(|b| {
                            self.cas
                                .lookup_live_ptr(b.content_id)
                                .and_then(|p| p.as_base())
                                .unwrap_or(b)
                        });
                        if let Some(base) = active_base
                            && base.slab_id != old_slab_id
                        {
                            StagedChunk {
                                content_id: cid,
                                codec: Codec::Delta,
                                raw_len: old_ptr.raw_len,
                                stored_len: old_ptr.stored_len,
                                delta_base: Some(base),
                                stored_bytes: stripe_bytes[rel_start..rel_end].to_vec(),
                                unique_idx: 0,
                                refs: 1,
                            }
                        } else {
                            let base_raw = match active_base {
                                Some(base) => Some(self.get_extent_bypass_cache(&base.into_ptr())?),
                                None => None,
                            };
                            let plaintext = decode_chunk_bytes(
                                old_ptr.codec,
                                &stripe_bytes[rel_start..rel_end],
                                old_ptr.raw_len,
                                base_raw.as_deref().map(DeltaDict::Raw),
                            )?;
                            verify_plaintext(cid, &plaintext)?;
                            let sketch = GearTable::DEFAULT.sketch(&plaintext);
                            match encode_chunk(&plaintext, sketch, &self.delta_index, |_| false)? {
                                EncodedChunk::Zero { raw_len } => {
                                    relocations.push((old_ptr, ExtentPtr::zero(raw_len)));
                                    continue;
                                }
                                EncodedChunk::Payload {
                                    codec,
                                    stored_bytes,
                                    raw_len,
                                    delta_base,
                                } => StagedChunk {
                                    content_id: cid,
                                    codec,
                                    raw_len,
                                    stored_len: stored_bytes.len() as u32,
                                    delta_base,
                                    stored_bytes,
                                    unique_idx: 0,
                                    refs: 1,
                                },
                            }
                        }
                    }
                };

                old_by_cid.insert(cid, old_ptr);
                staged_chunks.push(staged);
            }
        }

        // Pin compaction destination slabs while `compaction_packer` is held (before unlocking),
        // keeping those write pins through `MetaWal` commit so reclamation cannot claim them.
        let mut slab_pins = self.cas.slab_write_pins();
        let packed_stripes = self.pack_compaction_chunks(staged_chunks, &mut slab_pins)?;
        let new_stripes = match self.flush_compaction_stripes(
            packed_stripes,
            &old_by_cid,
            (&mut relocations, &mut relocated_bytes),
            &mut slab_pins,
        ) {
            Ok(stripes) => stripes,
            Err(err) => {
                drop(slab_pins);
                self.reclaim_abandoned_slabs();
                return Err(err);
            }
        };

        let commit_res: Result<()> = (|| {
            if let Some(wal) = &self.wal {
                self.checkpoint_wal_if_needed()?;
                wal.apply_compaction_commit(
                    &self.directory,
                    &self.cas,
                    &self.pending_deletes,
                    &new_stripes,
                    &relocations,
                    old_slab_id,
                )?;
                self.checkpoint_wal_if_needed()?;
            } else {
                for rec in &new_stripes {
                    self.directory.insert_arc(Arc::clone(rec));
                    self.cas.register_slab_bytes(
                        rec.header.slab_id,
                        u64::from(rec.header.payload_bytes),
                    );
                }
                for (old_ptr, new_ptr) in &relocations {
                    self.cas.commit_relocated(old_ptr, *new_ptr)?;
                }
                if let Some(loc) = self.directory.remove_slab(old_slab_id) {
                    self.pending_deletes.lock().insert(old_slab_id, loc);
                }
                self.cas.mark_slab_retired(old_slab_id);
            }
            Ok(())
        })();
        if let Err(err) = commit_res {
            self.record_abandoned_records(new_stripes.iter().map(Arc::as_ref));
            drop(slab_pins);
            self.reclaim_abandoned_slabs();
            return Err(err);
        }
        if self.pending_deletes.lock().contains_key(&old_slab_id) {
            self.retired_slabs.write().insert(old_slab_id);
            self.cas.seal_slab_for_delete(old_slab_id);
        } else {
            self.prune_retired_slab(old_slab_id);
        }
        self.slab_plans.lock().remove(&old_slab_id);
        self.slab_profiles.lock().remove(&old_slab_id);
        drop(slab_pins);
        self.reclaim_abandoned_slabs();
        report.relocated_extents += relocations.len();

        // Physical shard unlinks execute strictly AFTER durable MetaWal commit and are replayed
        // idempotently on restart if interrupted.
        self.drain_pending_shard_deletes()?;

        report.compacted_slabs += 1;
        report.reclaimed_bytes = report
            .reclaimed_bytes
            .saturating_add(old_total.saturating_sub(relocated_bytes));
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
            StripePacker::with_shared_seq(self.replica_prefix, Arc::clone(&self.next_local_seq))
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

    /// Idempotently unlink all physical slab shards recorded in the durable pending-delete queue
    /// and any newly exclusively owned abandoned slabs, persisting `CompleteDeleteSlab` to
    /// `MetaWal` after every shard of a queued slab is deleted.
    pub fn drain_pending_shard_deletes(&self) -> Result<usize> {
        if self.wal.is_some()
            && (!self.pending_deletes.lock().is_empty() || !self.abandoned_slabs.lock().is_empty())
        {
            let _ = self.checkpoint_wal_if_needed();
        }
        let pending: Vec<SlabId> = self.pending_deletes.lock().keys().copied().collect();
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
        match self.reclaim_abandoned_slabs_inner(true) {
            Ok(reclaimed) => completed += reclaimed,
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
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
        (relocations, relocated_bytes): (&mut Vec<(ExtentPtr, ExtentPtr)>, &mut u64),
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
                relocated_bytes,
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
                relocated_bytes,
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
                relocated_bytes,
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
        relocated_bytes: &mut u64,
        new_stripes: &mut Vec<Arc<StripeRecord>>,
    ) -> Result<()> {
        for new_ptr in extents {
            let old_ptr = old_by_cid
                .get(&new_ptr.content_id)
                .copied()
                .ok_or_else(|| {
                    Error::backend_message("compaction stripe extent missing source ContentId")
                })?;
            *relocated_bytes = relocated_bytes.saturating_add(u64::from(new_ptr.stored_len));
            relocations.push((old_ptr, new_ptr));
        }
        new_stripes.push(record);
        Ok(())
    }
}
