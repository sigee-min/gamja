//! Durable `OP_RESERVE_SLAB` records: the authority for each unpublished slab's complete
//! attempted layout, from before the first shard append until publication or durable deletion.
//! The allocation fence outlives these reservations, including after retirement and checkpoint.
#![forbid(unsafe_code)]

use super::{MetaWal, MetaWalState};
use crate::slab::{
    wal_codec::{OP_RESERVE_SLAB, WAL_HEADER_BYTES, encode_frame_with, encode_slab_loc_op},
    writer::StripeDir,
};
use contracts::slab::{SlabLoc, SlabRef};
use model::{Result, binary::BinaryWriter};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

impl MetaWalState {
    pub(super) fn resolve_reservations(&mut self, slabs: impl IntoIterator<Item = SlabRef>) {
        for slab_id in slabs {
            self.allocation_fence.observe(slab_id.slot);
            self.reserved.remove(&slab_id);
        }
    }
}

/// Union of `prev` with every `(index, replica)` shard of `next`; `None` when `prev` covers `next`.
fn union_layout(prev: &SlabLoc, next: &SlabLoc) -> Option<SlabLoc> {
    let missing: Vec<_> = next
        .shards
        .iter()
        .filter(|s| {
            !prev
                .shards
                .iter()
                .any(|p| p.index == s.index && p.replica == s.replica)
        })
        .cloned()
        .collect();
    if missing.is_empty() {
        return None;
    }
    let mut merged = prev.clone();
    merged.shards.extend(missing);
    Some(merged)
}

impl MetaWal {
    /// Durably reserve `loc` (merged with any earlier reservation of the same slab) BEFORE the
    /// first shard append targeting it, so restart recovers the minted `SlabRef` and its complete
    /// attempted layout across every participating replica without scanning peers. No-op once the
    /// slab is published or the reservation already covers every shard of `loc`.
    pub(in crate::slab) fn reserve_slab_layout(
        &self,
        directory: &StripeDir,
        loc: &SlabLoc,
    ) -> Result<()> {
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        let slab_id = loc.slab_id;
        if st.logged_slabs.contains(&slab_id) || directory.locate_arc(slab_id).is_some() {
            return Ok(());
        }
        let merged = match st.reserved.get(&slab_id) {
            Some(prev) => match union_layout(prev, loc) {
                Some(merged) => merged,
                None => return Ok(()),
            },
            None => loc.clone(),
        };
        let mut w = BinaryWriter::with_capacity(WAL_HEADER_BYTES + 128 + merged.shards.len() * 32);
        encode_frame_with(&mut w, &mut HashSet::new(), |w, _| {
            w.write_u32_be(1);
            encode_slab_loc_op(w, OP_RESERVE_SLAB, &merged)
        })?;
        self.write_and_sync(&mut st, w.as_bytes())?;
        st.allocation_fence.observe(slab_id.slot);
        st.reserved.insert(slab_id, Arc::new(merged));
        Ok(())
    }

    /// Unresolved durable slab reservations (allocated, possibly written, never published).
    pub(in crate::slab) fn unresolved_reservations(&self) -> HashMap<SlabRef, Arc<SlabLoc>> {
        self.state.lock().reserved.clone()
    }
}
