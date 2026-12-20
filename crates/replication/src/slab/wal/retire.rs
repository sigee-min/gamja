//! Durable intents for slab retirement and exclusive pending shard deletion.
#![forbid(unsafe_code)]

use super::MetaWal;
use crate::slab::{
    cas::CasIndex,
    wal_codec::{
        OP_RETIRE_SLAB, WAL_HEADER_BYTES, encode_complete_delete_slab, encode_frame_with,
        encode_pending_delete_slab,
    },
    writer::StripeDir,
};
use contracts::slab::{SlabId, SlabLoc};
use model::{Result, binary::BinaryWriter};
use parking_lot::Mutex;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

impl MetaWal {
    /// Durably record an exclusively owned, zero-live abandoned slab in `pending_deletes`
    /// under `wal.state` so physical shard deletion survives crashes and transient delete faults.
    /// Returns `Ok(false)` without queueing if `MetaWal` or `StripeDir` already published the slab.
    /// After enqueue, only the durable pending entry is authoritative for physical deletion;
    /// the original abandonment candidate may omit other attempted shard layouts.
    pub(in crate::slab) fn apply_pending_delete_slab(
        &self,
        directory: &StripeDir,
        pending_deletes: &Mutex<HashMap<SlabId, Arc<SlabLoc>>>,
        loc: Arc<SlabLoc>,
    ) -> Result<bool> {
        let slab_id = loc.slab_id;
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        if directory.locate_arc(slab_id).is_some() || st.logged_slabs.contains(&slab_id) {
            return Ok(false);
        }
        let loc = st.complete_layout(loc);
        let mut w = BinaryWriter::with_capacity(WAL_HEADER_BYTES + 128 + loc.shards.len() * 32);
        encode_frame_with(&mut w, &mut HashSet::new(), |w, _| {
            w.write_u32_be(1);
            encode_pending_delete_slab(w, &loc)
        })?;
        self.write_and_sync(&mut st, w.as_bytes())?;
        st.resolve_reservations([slab_id]);
        pending_deletes.lock().insert(slab_id, loc);
        Ok(true)
    }

    /// Durably mark a pending physical slab shard deletion complete after all shards are unlinked.
    pub(in crate::slab) fn apply_complete_delete_slab(
        &self,
        pending_deletes: &Mutex<HashMap<SlabId, Arc<SlabLoc>>>,
        slab_id: SlabId,
    ) -> Result<()> {
        let mut w = BinaryWriter::with_capacity(WAL_HEADER_BYTES + 16 + 32);
        let mut dummy_seen = HashSet::new();
        encode_frame_with(&mut w, &mut dummy_seen, |w, _| {
            w.write_u32_be(1);
            encode_complete_delete_slab(w, slab_id);
            Ok(())
        })?;
        let mut st = self.state.lock();
        self.write_and_sync(&mut st, w.as_bytes())?;
        st.resolve_reservations([slab_id]);
        st.slab_profiles.remove(&slab_id);
        pending_deletes.lock().remove(&slab_id);
        Ok(())
    }

    /// Atomically persist explicit slab retirement triggered by GC or self-healing under `wal.state`.
    /// The caller (`SlabFabric::retire_slab_for_gc`) has already closed `retired_slab` through the
    /// shared slab write-pin gate, so no in-flight stripe can still publish into it.
    pub(in crate::slab) fn apply_retire_slab(
        &self,
        directory: &StripeDir,
        cas: &CasIndex,
        retired_slab: SlabId,
    ) -> Result<Option<Arc<SlabLoc>>> {
        let mut w = BinaryWriter::with_capacity(WAL_HEADER_BYTES + 16 + 32);
        let mut dummy_seen = HashSet::new();
        encode_frame_with(&mut w, &mut dummy_seen, |w, _| {
            w.write_u32_be(1);
            w.write_u8(OP_RETIRE_SLAB);
            w.write_u64_be(retired_slab.0);
            Ok(())
        })?;
        let mut st = self.state.lock();
        if directory.locate(retired_slab).is_none() {
            return Ok(None);
        }
        self.write_and_sync(&mut st, w.as_bytes())?;
        st.resolve_reservations([retired_slab]);
        st.logged_slabs.remove(&retired_slab);
        st.slab_profiles.remove(&retired_slab);
        let loc = directory.remove_slab(retired_slab);
        cas.mark_slab_retired(retired_slab);
        Ok(loc)
    }
}
