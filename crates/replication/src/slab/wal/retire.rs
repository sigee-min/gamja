//! Durable completion of exclusive pending shard deletion.
#![forbid(unsafe_code)]

use super::MetaWal;
use crate::slab::wal_codec::{WAL_HEADER_BYTES, encode_complete_delete_slab, encode_frame_with};
use contracts::slab::{SlabLoc, SlabRef};
use model::{Result, binary::BinaryWriter};
use parking_lot::Mutex;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

impl MetaWal {
    /// Durably mark a pending physical slab shard deletion complete after all shards are unlinked.
    pub(in crate::slab) fn apply_complete_delete_slab(
        &self,
        pending_deletes: &Mutex<HashMap<SlabRef, Arc<SlabLoc>>>,
        slab_id: SlabRef,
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
}
