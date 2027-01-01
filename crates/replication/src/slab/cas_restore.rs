//! Deterministic CAS checkpoint snapshot and restore with base-edge validation.
#![forbid(unsafe_code)]

use super::cas::{CasEntry, CasIndex, CasState, entry_shard, place};
use contracts::slab::{Codec, ContentId, ExtentPtr, SlabRef};
use model::{Error, Result};
use std::{collections::HashMap, sync::atomic::Ordering};

pub(super) type CasCheckpointSnapshot = (Vec<(SlabRef, u64)>, Vec<(ExtentPtr, u64)>);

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
                // A draining entry is still referenced until its relocation commits.
                if entry.refcount > 0 {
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
                let recorded = !u.listed && u.total_stored_bytes > 0;
                if !u.retired.load(Ordering::Acquire) && recorded {
                    slab_totals.push((id, u.total_stored_bytes));
                }
            }
        }
        (slab_totals, base_entries)
    }

    /// Restore one checkpoint `RestoreLive` extent with its exact absolute refcount.
    ///
    /// Checkpoints list every base before the deltas that use it, so a delta validates its
    /// base edge on arrival without re-incrementing the base count. `delta_refs` accumulates
    /// the edges seen per base. Fails closed with [`Error::Corruption`] on any malformed,
    /// duplicate, zero-refcount, or orphan-delta entry.
    pub(super) fn restore_checkpoint_entry(
        &self,
        ptr: ExtentPtr,
        rc: u64,
        delta_refs: &mut HashMap<ContentId, u64>,
    ) -> Result<()> {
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
        // The base is identified by content: relocation moves it without rewriting its deltas.
        if let Some(base) = ptr.delta_base {
            let required = delta_refs.entry(base.content_id).or_insert(0);
            *required = required.saturating_add(1);
            if !self.covers_edges(&base, *required) {
                return Err(Error::Corruption(
                    "checkpoint delta extent references missing or under-referenced base".into(),
                ));
            }
        }
        self.insert_restored_entry(ptr, rc, self.epoch.load(Ordering::Acquire))
    }

    fn insert_restored_entry(&self, ptr: ExtentPtr, rc: u64, epoch: u64) -> Result<()> {
        if self.slab_is_closed(ptr.slab_id) {
            return Err(Error::Corruption(
                "checkpoint RestoreLive targets a closed or retired slab".into(),
            ));
        }

        let idx = entry_shard(ptr.content_id);
        let mut shard = self.entries[idx].write();
        if shard.contains_key(&place(&ptr)) {
            return Err(Error::Corruption(
                "checkpoint RestoreLive collided with an existing CAS entry".into(),
            ));
        }
        shard.insert(
            place(&ptr),
            CasEntry {
                ptr,
                state: CasState::Live,
                epoch,
                refcount: rc,
            },
        );
        drop(shard);

        self.count_extent(ptr, rc);
        Ok(())
    }
}
