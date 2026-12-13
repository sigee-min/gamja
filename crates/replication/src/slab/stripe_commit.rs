//! `SlabFabric` stripe publication pipeline: physical shard append of packed stripes (remapping
//! retired/closed or failed targets to freshly minted, write-pinned slabs) followed by a single
//! `MetaWal::apply_committed_stripes` publication into `StripeDir` and `CasIndex`.
#![forbid(unsafe_code)]

use super::{
    cas_pins::SlabWritePinGuard,
    degrade::query_volume_capacity,
    packer::PackedStripe,
    store::SlabFabric,
    topology::PlacementPlan,
    writer::{StripeRecord, write_packed_stripes_batch},
};
use contracts::slab::{Codec, ContentId, ExtentPtr, SlabId, SlabLoc};
use model::{Error, Result};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::Ordering},
};

pub(super) type ReadyStripe = (Arc<StripeRecord>, Vec<ExtentPtr>, Vec<(u32, u32)>);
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
            &[],
            epoch,
            max_slab_bytes,
            (&mut resolved, &mut committed_ptrs),
            &mut slab_pins,
        );
        drop(slab_pins);
        self.reclaim_abandoned_slabs();
        res?;
        Ok(committed_ptrs.into_iter().map(|(ptr, _)| ptr).collect())
    }

    /// Every stripe's slab must already be write-pinned in `slab_pins` (taken under `packer`);
    /// remapped stripes pin their fresh slab, and all pins outlive `MetaWal` publication.
    pub(super) fn commit_packed_stripes_batch(
        &self,
        packed_stripes: Vec<PackedStripe>,
        pinned_hits: &[(ContentId, u64)],
        epoch: u64,
        max_slab_bytes: Option<u64>,
        (resolved, committed_ptrs): (&mut [Option<ExtentPtr>], &mut Vec<(ExtentPtr, u64)>),
        slab_pins: &mut SlabWritePinGuard<'_>,
    ) -> Result<()> {
        let ready = self.append_staged_stripes(packed_stripes, epoch, max_slab_bytes, slab_pins)?;
        self.publish_ready(ready, pinned_hits, epoch, resolved, committed_ptrs)
    }

    pub(super) fn append_staged_stripes(
        &self,
        packed_stripes: Vec<PackedStripe>,
        epoch: u64,
        max_slab_bytes: Option<u64>,
        slab_pins: &mut SlabWritePinGuard<'_>,
    ) -> Result<Vec<ReadyStripe>> {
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
                let plan = self.ensure_plan_for_slab(slab_id)?;
                // Pinned slabs cannot start draining, so this closed check cannot go stale.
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
        let mut ready: Vec<ReadyStripe> = Vec::with_capacity(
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
                    self.record_abandoned_records(ready.iter().map(|(r, _, _)| r.as_ref()));
                    return Err(err);
                }
            }
        }
        for packed in remap_stripes {
            match self.remap_to_fresh_slab(packed, epoch, slab_pins) {
                Ok(staged) => ready.push(staged),
                Err(err) => {
                    self.record_abandoned_records(ready.iter().map(|(r, _, _)| r.as_ref()));
                    return Err(err);
                }
            }
        }

        Ok(ready)
    }

    fn publish_ready(
        &self,
        ready: Vec<ReadyStripe>,
        pinned_hits: &[(ContentId, u64)],
        epoch: u64,
        resolved: &mut [Option<ExtentPtr>],
        committed_ptrs: &mut Vec<(ExtentPtr, u64)>,
    ) -> Result<()> {
        let ready_slabs: Vec<(SlabId, Arc<SlabLoc>)> = {
            let mut seen = HashSet::with_capacity(ready.len());
            ready
                .iter()
                .filter(|(r, _, _)| seen.insert(r.header.slab_id))
                .map(|(r, _, _)| (r.header.slab_id, Arc::clone(&r.location)))
                .collect()
        };
        let mut acc = StripeCommitAcc {
            epoch,
            resolved,
            committed_ptrs,
        };
        #[cfg(test)]
        fire_before_wal_commit_hook();
        if let Some(wal) = &self.wal {
            if let Err(err) = wal.apply_committed_stripes(
                || {
                    let mut batch_seen = HashMap::new();
                    let mut records = Vec::with_capacity(ready.len());
                    let mut committed = Vec::new();
                    for (record, extents, meta) in &ready {
                        records.push(Arc::clone(record));
                        for (ext, &(_, refs)) in extents.iter().zip(meta.iter()) {
                            let saved = self.cas.preview_insert_live(*ext, &mut batch_seen)?;
                            committed.push((saved, u64::from(refs.max(1))));
                        }
                    }
                    Ok((ready, records, committed, pinned_hits.to_vec()))
                },
                |ready| {
                    for (record, extents, meta) in ready {
                        self.record_committed_stripe(record, extents, meta, &mut acc)?;
                    }
                    Ok(())
                },
            ) {
                for (slab_id, loc) in ready_slabs {
                    self.record_abandoned_slab(slab_id, loc);
                }
                return Err(err);
            }
            self.checkpoint_wal_if_needed()?;
        } else {
            for (record, extents, meta) in ready {
                if let Err(err) = self.record_committed_stripe(record, extents, meta, &mut acc) {
                    for (slab_id, loc) in ready_slabs {
                        self.record_abandoned_slab(slab_id, loc);
                    }
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    fn record_committed_stripe(
        &self,
        record: Arc<StripeRecord>,
        extents: Vec<ExtentPtr>,
        meta: Vec<(u32, u32)>,
        acc: &mut StripeCommitAcc<'_>,
    ) -> Result<()> {
        let record = self.directory.insert_arc(record);
        self.cas.register_slab_bytes(
            record.header.slab_id,
            u64::from(record.header.payload_bytes),
        );
        for (ext, (unique_idx, refs)) in extents.into_iter().zip(meta) {
            let refs_u64 = u64::from(refs.max(1));
            let saved = self.cas.insert_live(ext, Some(acc.epoch), refs_u64)?;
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
            acc.committed_ptrs.push((saved, refs_u64));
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
        let needed = self.cas.total_bytes().saturating_add(pending_bytes);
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

#[cfg(test)]
type BeforeWalCommitHook = Box<dyn FnMut() + 'static>;

#[cfg(test)]
std::thread_local! {
    static BEFORE_WAL_COMMIT_HOOK: std::cell::RefCell<Option<BeforeWalCommitHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn fire_before_wal_commit_hook() {
    BEFORE_WAL_COMMIT_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().as_mut() {
            hook();
        }
    });
}

#[cfg(test)]
pub(super) fn with_before_wal_commit_hook<R>(
    hook: impl FnMut() + 'static,
    f: impl FnOnce() -> R,
) -> R {
    struct ResetGuard;
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            BEFORE_WAL_COMMIT_HOOK.with(|slot| {
                *slot.borrow_mut() = None;
            });
        }
    }
    BEFORE_WAL_COMMIT_HOOK.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(hook));
    });
    let _guard = ResetGuard;
    f()
}
