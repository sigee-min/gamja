//! Two-phase deterministic CAS checkpoint snapshot and restore with base-edge validation.
#![forbid(unsafe_code)]

use super::cas::{CasEntry, CasIndex, CasState, entry_shard, slab_shard};
use contracts::slab::{Codec, ContentId, ExtentPtr, SlabId};
use model::{Error, Result};
use std::{
    collections::{HashMap, HashSet},
    sync::atomic::Ordering,
};

pub(super) type CasCheckpointSnapshot = (Vec<(SlabId, u64)>, Vec<(ExtentPtr, u64)>);

impl CasIndex {
    /// Snapshot live slab totals and CAS entries for atomic WAL checkpointing (`SF-11`).
    ///
    /// Emits base extents (`delta_base.is_none()`) before delta extents (`delta_base.is_some()`)
    /// so persisted snapshots are deterministically ordered while replay still enforces 2-phase
    /// restoration regardless of input order.
    pub(super) fn snapshot_for_checkpoint(&self) -> CasCheckpointSnapshot {
        let mut base_entries = Vec::new();
        let mut delta_entries = Vec::new();
        for shard in &self.entries {
            let guard = shard.read();
            for entry in guard.values() {
                if entry.state == CasState::Live && entry.refcount > 0 {
                    if entry.ptr.delta_base.is_none() {
                        base_entries.push((entry.ptr, entry.refcount));
                    } else {
                        delta_entries.push((entry.ptr, entry.refcount));
                    }
                }
            }
        }
        base_entries.extend(delta_entries);

        let mut slab_totals = Vec::new();
        for shard in &self.slabs {
            let guard = shard.read();
            for (&id, u) in guard.iter() {
                if !u.retired.load(Ordering::Acquire) && u.total_stored_bytes > 0 {
                    slab_totals.push((id, u.total_stored_bytes));
                }
                if !u.retired.load(Ordering::Acquire) && u.is_profile_bound.load(Ordering::Acquire)
                {
                    for &(ptr, rc) in u.profile_entries.values() {
                        if rc > 0 {
                            base_entries.push((ptr, rc));
                        }
                    }
                }
            }
        }
        (slab_totals, base_entries)
    }

    /// Restore checkpoint `RestoreLive` extents in 2 deterministic phases:
    ///
    /// - **Phase 1**: Restore every base extent (`delta_base.is_none()`) with its exact absolute
    ///   refcount (no synthetic increments).
    /// - **Phase 2**: Restore every delta extent (`delta_base.is_some()`) with explicit base-edge
    ///   validation (verifying base existence, `Live` state, `raw_len`, open slab, and sufficient
    ///   base refcount for all referencing deltas) without double-counting the base refcount.
    ///
    /// Fails closed with [`Error::Corruption`] on any malformed, duplicate, zero-refcount,
    /// or orphan-delta checkpoint entry.
    pub(super) fn restore_checkpoint_entries(
        &self,
        entries: &[(ExtentPtr, u64)],
        profile_slabs: &HashSet<SlabId>,
    ) -> Result<()> {
        let epoch = self.epoch.load(Ordering::Acquire);
        let mut bases: Vec<(ExtentPtr, u64)> = Vec::with_capacity(entries.len());
        let mut deltas: Vec<(ExtentPtr, u64)> = Vec::new();
        let mut seen_cids: HashSet<ContentId> = HashSet::with_capacity(entries.len());
        let mut seen_profile: HashSet<(SlabId, u32, ContentId)> = HashSet::new();

        for &(ptr, rc) in entries {
            ptr.validate()?;
            if ptr.codec == Codec::Zero {
                return Err(Error::Corruption(
                    "checkpoint RestoreLive cannot contain Codec::Zero extent".into(),
                ));
            }
            if rc == 0 {
                return Err(Error::Corruption(
                    "checkpoint RestoreLive entry has zero refcount".into(),
                ));
            }
            if profile_slabs.contains(&ptr.slab_id) {
                if !seen_profile.insert((ptr.slab_id, ptr.byte_offset, ptr.content_id)) {
                    return Err(Error::Corruption(
                        "duplicate profile extent in MetaWal checkpoint RestoreLive entries".into(),
                    ));
                }
                self.insert_profile_live(ptr, rc)?;
                continue;
            }
            if !seen_cids.insert(ptr.content_id) {
                return Err(Error::Corruption(
                    "duplicate ContentId in MetaWal checkpoint RestoreLive entries".into(),
                ));
            }
            if ptr.delta_base.is_none() {
                bases.push((ptr, rc));
            } else {
                deltas.push((ptr, rc));
            }
        }

        // Phase 1: restore all base extents with exact absolute refcounts.
        for (ptr, rc) in bases {
            self.insert_restored_entry(ptr, rc, epoch)?;
        }

        // Phase 2: validate base edges and restore delta extents without re-incrementing base rc.
        let mut delta_refs_by_base: HashMap<ContentId, u64> = HashMap::with_capacity(deltas.len());
        for (ptr, rc) in deltas {
            let base = ptr.delta_base.ok_or_else(|| {
                Error::Corruption("delta checkpoint entry missing delta_base".into())
            })?;
            let required_base_refs = {
                let count = delta_refs_by_base.entry(base.content_id).or_insert(0);
                *count = count.saturating_add(1);
                *count
            };
            let base_valid = {
                let base_shard = self.entries[entry_shard(base.content_id)].read();
                let slabs = self.slabs[slab_shard(base.slab_id)].read();
                base_shard.get(&base.content_id).is_some_and(|e| {
                    e.state == CasState::Live
                        && e.ptr.raw_len == base.raw_len
                        && e.ptr.slab_id == base.slab_id
                        && e.refcount >= required_base_refs
                        && !slabs.get(&e.ptr.slab_id).is_some_and(|s| s.is_closed())
                })
            };
            if !base_valid {
                return Err(Error::Corruption(
                    "checkpoint delta extent references missing, closed, or under-referenced base"
                        .into(),
                ));
            }
            self.insert_restored_entry(ptr, rc, epoch)?;
        }
        Ok(())
    }

    fn insert_restored_entry(&self, ptr: ExtentPtr, rc: u64, epoch: u64) -> Result<()> {
        if !ptr.slab_id.is_zero()
            && self.slabs[slab_shard(ptr.slab_id)]
                .read()
                .get(&ptr.slab_id)
                .is_some_and(|s| s.is_closed())
        {
            return Err(Error::Corruption(
                "checkpoint RestoreLive targets a closed or retired slab".into(),
            ));
        }

        let idx = entry_shard(ptr.content_id);
        let mut shard = self.entries[idx].write();
        if shard.contains_key(&ptr.content_id) {
            return Err(Error::Corruption(
                "checkpoint RestoreLive collided with an existing CAS entry".into(),
            ));
        }
        shard.insert(
            ptr.content_id,
            CasEntry {
                ptr,
                state: CasState::Live,
                epoch,
                refcount: rc,
            },
        );
        drop(shard);

        if !ptr.slab_id.is_zero() {
            let mut slabs = self.slabs[slab_shard(ptr.slab_id)].write();
            let usage = slabs.entry(ptr.slab_id).or_default();
            let bytes = u64::from(ptr.stored_len);
            usage.live_stored_bytes.fetch_add(bytes, Ordering::AcqRel);
            usage.live_extents.fetch_add(rc, Ordering::AcqRel);
            usage.extents.insert(ptr.content_id, ptr);
            self.live_stored_bytes.fetch_add(bytes, Ordering::AcqRel);
        }
        Ok(())
    }

    /// Return current live refcount for `content_id` (primarily for diagnostics and tests).
    pub fn refcount_of(&self, content_id: ContentId) -> Option<u64> {
        self.entries[entry_shard(content_id)]
            .read()
            .get(&content_id)
            .map(|e| e.refcount)
    }
}
