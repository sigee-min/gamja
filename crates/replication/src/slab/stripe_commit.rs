//! `SlabFabric` stripe publication pipeline: physical shard append of packed stripes (remapping
//! retired/closed or failed targets to freshly minted, write-pinned slabs) followed by a single
//! `MetaWal::apply_committed_stripes` publication into `StripeDir` and `CasIndex`.
#![forbid(unsafe_code)]

use super::{
    cas_pins::SlabWritePinGuard,
    degrade::query_volume_capacity,
    format::SlabBinding,
    packer::{PackedStripe, StagedChunk, StripePacker},
    store::SlabFabric,
    topology::PlacementPlan,
    writer::{StagedStripe, StripeRecord, write_packed_stripes_batch},
};
use contracts::slab::{Codec, ExtentPtr, SlabLoc, SlabRef};
use model::{Error, Result};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::Ordering},
};

/// A stripe with the place, item and references each of its chunks is published at.
type PublishedStripe = (Arc<StripeRecord>, Vec<(ExtentPtr, u32, u64)>);

impl SlabFabric {
    pub(super) fn commit_packed_stripe(
        &self,
        packed: PackedStripe,
        epoch: u64,
        max_slab_bytes: Option<u64>,
        mut slab_pins: SlabWritePinGuard<'_>,
    ) -> Result<Vec<ExtentPtr>> {
        let mut resolved = Vec::new();
        let mut committed_ptrs = Vec::new();
        let res = self.commit_packed_stripes_batch(
            vec![packed],
            epoch,
            max_slab_bytes,
            (&mut resolved, &mut committed_ptrs),
            &mut slab_pins,
        );
        drop(slab_pins);
        res?;
        Ok(committed_ptrs.into_iter().map(|(ptr, _)| ptr).collect())
    }

    /// Pack `chunks` behind the caller's lock on `packer`, write-pinning each slab as it
    /// is packed, and leave nothing pending.
    pub(super) fn pack_chunks(
        &self,
        packer: &mut StripePacker,
        chunks: Vec<StagedChunk>,
        slab_pins: &mut SlabWritePinGuard<'_>,
    ) -> Result<Vec<PackedStripe>> {
        self.ensure_open_packer_slab(packer);
        let mut stripes = Vec::new();
        let result = chunks.into_iter().try_for_each(|chunk| {
            let plan = self.ensure_plan_for_slab(packer.active_slab_id(), packer.binding())?;
            if let Some(packed) = packer.push_chunk(chunk, plan.profile)? {
                slab_pins.pin(packed.header.slab_id)?;
                stripes.push(packed);
            }
            Ok(())
        });
        let result = result.and_then(|()| self.take_packer_flush(packer, slab_pins));
        if result.is_err() {
            packer.discard_pending();
        }
        stripes.extend(result?);
        Ok(stripes)
    }

    /// Every stripe's slab must already be write-pinned in `slab_pins` (taken under `packer`);
    /// remapped stripes pin their fresh slab, and all pins outlive `MetaWal` publication.
    pub(super) fn commit_packed_stripes_batch(
        &self,
        packed_stripes: Vec<PackedStripe>,
        epoch: u64,
        max_slab_bytes: Option<u64>,
        (resolved, committed_ptrs): (&mut [Option<ExtentPtr>], &mut Vec<(ExtentPtr, u64)>),
        slab_pins: &mut SlabWritePinGuard<'_>,
    ) -> Result<()> {
        // A refusal for room comes before the write: after publication the put has happened.
        self.checkpoint_wal_if_needed()?;
        let ready = self.append_staged_stripes(packed_stripes, epoch, max_slab_bytes, slab_pins)?;
        self.publish_ready(ready, epoch, resolved, committed_ptrs)
    }

    pub(super) fn append_staged_stripes(
        &self,
        packed_stripes: Vec<PackedStripe>,
        epoch: u64,
        max_slab_bytes: Option<u64>,
        slab_pins: &mut SlabWritePinGuard<'_>,
    ) -> Result<Vec<StagedStripe>> {
        let total_payload: u64 = packed_stripes
            .iter()
            .map(|p| u64::from(p.header.payload_bytes))
            .sum();
        self.enforce_slab_capacity(max_slab_bytes, total_payload)?;

        let mut direct_batch: Vec<(PackedStripe, Arc<PlacementPlan>)> =
            Vec::with_capacity(packed_stripes.len());
        let mut remap_stripes: Vec<PackedStripe> = Vec::new();
        {
            let retired = self.retired_slabs.read();
            for packed in packed_stripes {
                let slab_id = packed.header.slab_id;
                debug_assert!(slab_pins.holds(slab_id), "stripe slab must be write-pinned");
                let plan = self.ensure_plan_for_slab(slab_id, &packed.binding)?;
                // Pinned slabs cannot start draining, so this closed check cannot go stale.
                let elsewhere = self.directory.locate_arc(slab_id).is_some_and(|held| {
                    let held = held.shards.iter().map(|shard| shard.replica);
                    !held.eq(plan.location.shards.iter().map(|shard| shard.replica))
                });
                if retired.contains(&slab_id)
                    || self.cas.forwards.read().sealed(slab_id)
                    || elsewhere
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
        let mut ready: Vec<StagedStripe> = Vec::with_capacity(
            outcome.committed.len() + outcome.failures.len() + remap_stripes.len(),
        );
        ready.extend(outcome.committed);
        let mut remaining_failures = outcome.failures.into_iter();
        while let Some(failure) = remaining_failures.next() {
            match self.degrade_write_failure(failure, epoch, slab_pins) {
                Ok(staged) => ready.push(staged),
                Err(err) => {
                    for rest in remaining_failures {
                        self.record_abandoned_failure(&rest);
                    }
                    self.record_abandoned_records(ready.iter().map(|s| s.record.as_ref()));
                    return Err(err);
                }
            }
        }
        for packed in remap_stripes {
            match self.remap_to_fresh_slab(packed, epoch, slab_pins) {
                Ok(staged) => ready.push(staged),
                Err(err) => {
                    self.record_abandoned_records(ready.iter().map(|s| s.record.as_ref()));
                    return Err(err);
                }
            }
        }

        Ok(ready)
    }

    pub(super) fn publish_ready(
        &self,
        ready: Vec<StagedStripe>,
        epoch: u64,
        resolved: &mut [Option<ExtentPtr>],
        committed_ptrs: &mut Vec<(ExtentPtr, u64)>,
    ) -> Result<()> {
        let ready_slabs: Vec<(SlabRef, Arc<SlabLoc>)> = {
            let mut seen = HashSet::with_capacity(ready.len());
            ready
                .iter()
                .map(|staged| &staged.record)
                .filter(|r| seen.insert(r.header.slab_id))
                .map(|r| (r.header.slab_id, Arc::clone(&r.location)))
                .collect()
        };
        let _published = self
            .publication(ready.iter().map(|staged| &*staged.record.location))
            .inspect_err(|_| {
                for (slab_id, loc) in &ready_slabs {
                    self.record_abandoned_slab(*slab_id, Arc::clone(loc));
                }
            })?;
        let mut acc = StripeCommitAcc {
            epoch,
            resolved,
            committed_ptrs,
        };
        let stage = || {
            let mut batch_seen = HashMap::new();
            let mut published = Vec::with_capacity(ready.len());
            for staged in ready {
                let StagedStripe {
                    record,
                    extents,
                    meta,
                    ..
                } = staged;
                // Only a general chunk is shared with another write of its content.
                let general = *record.binding == SlabBinding::General;
                let mut saved = Vec::with_capacity(extents.len());
                for (ext, (unique_idx, refs)) in extents.into_iter().zip(meta) {
                    let ptr = match general {
                        true => self.cas.preview_insert_live(ext, &mut batch_seen)?,
                        false => ext,
                    };
                    saved.push((ptr, unique_idx, u64::from(refs.max(1))));
                }
                published.push((record, saved));
            }
            Ok(published)
        };
        let mut publish = |published: Vec<PublishedStripe>| {
            let mut stripes = published.into_iter();
            stripes.try_for_each(|(record, saved)| {
                self.record_committed_stripe(record, saved, &mut acc)
            })
        };
        let outcome = match &self.wal {
            Some(wal) => wal.apply_committed_stripes(
                || {
                    let published: Vec<PublishedStripe> = stage()?;
                    let records = published.iter().map(|(r, _)| Arc::clone(r)).collect();
                    let extents = published.iter().flat_map(|(_, saved)| saved);
                    let committed = extents.map(|&(ptr, _, refs)| (ptr, refs)).collect();
                    Ok((published, records, committed))
                },
                publish,
            ),
            None => stage().and_then(&mut publish),
        };
        if let Err(err) = outcome {
            for (slab_id, loc) in ready_slabs {
                self.record_abandoned_slab(slab_id, loc);
            }
            return Err(err);
        }
        Ok(())
    }

    fn record_committed_stripe(
        &self,
        record: Arc<StripeRecord>,
        saved: Vec<(ExtentPtr, u32, u64)>,
        acc: &mut StripeCommitAcc<'_>,
    ) -> Result<()> {
        self.directory.enter(record, &self.cas);
        for (ptr, unique_idx, refs) in saved {
            let saved = self.cas.insert_live(ptr, Some(acc.epoch), refs)?;
            match saved.codec {
                Codec::Zero => {
                    self.metrics.zero_extents.fetch_add(1, Ordering::Relaxed);
                }
                Codec::Raw => {
                    self.metrics.raw_extents.fetch_add(1, Ordering::Relaxed);
                }
                Codec::Zstd => {
                    self.metrics.zstd_extents.fetch_add(1, Ordering::Relaxed);
                }
                Codec::Delta => {
                    self.metrics.delta_extents.fetch_add(1, Ordering::Relaxed);
                }
            }
            if let Some(slot) = acc.resolved.get_mut(unique_idx as usize) {
                *slot = Some(saved);
            }
            acc.committed_ptrs.push((saved, refs));
        }
        Ok(())
    }

    /// Refresh cached backing-store capacity (must run outside active `volume::Transaction` locks).
    pub fn refresh_volume_capacity(&self) {
        let store = self.config.read().volume_store.clone();
        let cap = query_volume_capacity(store.as_ref());
        self.cached_volume_capacity.store(cap, Ordering::Release);
    }

    pub(super) fn effective_max_slab_bytes(&self) -> Option<u64> {
        let explicit = self.config.read().max_slab_bytes;
        match explicit {
            Some(0) => None,
            Some(limit) => Some(limit),
            None => match self.cached_volume_capacity.load(Ordering::Acquire) {
                0 => None,
                cap => Some(cap),
            },
        }
    }

    pub(super) fn enforce_slab_capacity(
        &self,
        max_slab_bytes: Option<u64>,
        pending_bytes: u64,
    ) -> Result<()> {
        let Some(mut limit) = max_slab_bytes else {
            return Ok(());
        };
        // A set limit is a hard one: it takes a write only against an upper
        // bound, and there is none while a peer's list is unread. With remote
        // disks and no move lane here no list is ever read, so it refuses every
        // write. The store's own size (no limit set) is kept against what is
        // known; `Some(0)` is no limit at all.
        let held = match self.config.read().max_slab_bytes {
            Some(_) => self.cas.occupied_bound().ok_or_else(|| {
                Error::ResourceExhausted("slab fabric usage is not yet known".into())
            })?,
            None => self.cas.occupied_bytes(),
        };
        let needed = held.saturating_add(pending_bytes);
        if needed <= limit {
            return Ok(());
        }
        if self.config.read().max_slab_bytes.is_none() {
            self.refresh_volume_capacity();
            if let Some(refreshed) = self.effective_max_slab_bytes() {
                limit = refreshed;
                if needed <= limit {
                    return Ok(());
                }
            } else {
                return Ok(());
            }
        }
        Err(Error::ResourceExhausted(
            "slab fabric capacity limit exceeded".into(),
        ))
    }
}

struct StripeCommitAcc<'a> {
    epoch: u64,
    resolved: &'a mut [Option<ExtentPtr>],
    committed_ptrs: &'a mut Vec<(ExtentPtr, u64)>,
}
