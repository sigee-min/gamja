//! Crash-safe embedded `RingLane::MetaWal` (`Magic::SlabMetaWal`) for [`StripeDir`] and
//! [`CasIndex`] recovery, single-`sync_data()` atomic batch commits, unified WAL/CAS publication
//! boundary, and automatic `> 50%` high-watermark checkpointing into `volume::Store`.
#![forbid(unsafe_code)]

use super::{
    cas::CasIndex,
    wal_codec::{
        OP_CHECKPOINT_STRIPE, OP_RELEASE, OP_RELOCATED, OP_RETIRE_SLAB, OP_STRIPE,
        WAL_HEADER_BYTES, checked_op_count, encode_acquisition, encode_bind_slab_profile,
        encode_commit_live, encode_frame_with, encode_idempotent_releases_frame, encode_len_ptr,
        encode_origin, encode_pending_delete_slab, encode_pin, encode_pin_profile_extent,
        encode_ptr_op, encode_stripe_record,
    },
    wal_replay::{
        AllocationFence, build_ring_snapshot, persist_store_checkpoint, replay_ring_and_checkpoint,
    },
    writer::{StripeDir, StripeRecord},
};
use contracts::{
    ops::StorageProfile,
    slab::{Codec, ContentId, ExtentPtr, Generation, SlabLoc, SlabRef, StoreId},
};
use model::{
    Error, ErrorKind, Result,
    binary::{BLAKE3_TRAILER_LEN, BinaryWriter},
};
use parking_lot::Mutex;
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use volume::{Store, block_container::RingWal};

pub(super) type PinHitsOutcome = (Vec<(usize, ExtentPtr, u64)>, Vec<usize>);

struct MetaWalState {
    ring: Arc<RingWal>,
    last_seq: u64,
    logged_slabs: HashSet<SlabRef>,
    ckpt_chunks: u32,
    /// Durable `OP_RESERVE_SLAB` layouts not yet resolved by publication or a deletion record.
    reserved: HashMap<SlabRef, Arc<SlabLoc>>,
    /// Durable `OP_BIND_SLAB_PROFILE` bindings surviving reopen/restart.
    slab_profiles: HashMap<SlabRef, StorageProfile>,
    /// High-water IDs survive resolution/retirement independently of physical layout state.
    allocation_fence: AllocationFence,
    /// This store and the generation of this open.
    origin: (StoreId, Generation),
}

pub(super) struct MetaWal {
    state: Mutex<MetaWalState>,
    fenced: AtomicBool,
}

impl MetaWal {
    /// Replay the log of `store` and record the generation of this open
    /// before the caller can publish anything.
    pub(super) fn open_and_replay_ring(
        ring: Arc<RingWal>,
        store: StoreId,
        volume_store: Option<&Store>,
        directory: &StripeDir,
        cas: &CasIndex,
        pending_deletes: &Mutex<HashMap<SlabRef, Arc<SlabLoc>>>,
    ) -> Result<Self> {
        let outcome =
            replay_ring_and_checkpoint(&ring, volume_store, directory, cas, pending_deletes)?;
        let generation = match outcome.origin {
            Some((held, _)) if held != store => {
                return Err(Error::corruption("MetaWal written by another store"));
            }
            Some((_, last)) => last.next()?,
            None => Generation::FIRST,
        };
        let wal = Self {
            state: Mutex::new(MetaWalState {
                ring,
                last_seq: outcome.last_seq,
                logged_slabs: outcome.logged_slabs,
                ckpt_chunks: outcome.ckpt_chunks,
                reserved: outcome.reserved_slabs,
                slab_profiles: outcome.slab_profiles,
                allocation_fence: outcome.allocation_fence,
                origin: (store, generation),
            }),
            fenced: AtomicBool::new(false),
        };
        wal.record_origin(directory, cas, pending_deletes, volume_store)?;
        Ok(wal)
    }

    pub(super) fn origin(&self) -> (StoreId, Generation) {
        self.state.lock().origin
    }

    fn record_origin(
        &self,
        directory: &StripeDir,
        cas: &CasIndex,
        pending_deletes: &Mutex<HashMap<SlabRef, Arc<SlabLoc>>>,
        volume_store: Option<&Store>,
    ) -> Result<()> {
        let mut st = self.state.lock();
        let (store, generation) = st.origin;
        let mut w = BinaryWriter::with_capacity(128);
        encode_frame_with(&mut w, &mut HashSet::new(), |w, _| {
            w.write_u32_be(1);
            encode_origin(w, store, generation);
            Ok(())
        })?;
        match self.write_and_sync(&mut st, w.as_bytes()) {
            // A full ring takes the generation with its snapshot instead.
            Err(err) if err.kind() == ErrorKind::ResourceExhausted => {
                self.checkpoint_locked(&mut st, directory, cas, pending_deletes, volume_store)
            }
            result => result,
        }
    }

    pub(super) fn slab_profiles_snapshot(&self) -> HashMap<SlabRef, StorageProfile> {
        self.state.lock().slab_profiles.clone()
    }

    pub(super) fn max_local_seq(&self, replica_prefix: u32) -> u32 {
        self.state.lock().allocation_fence.local_seq(replica_prefix)
    }

    pub(super) fn is_fenced(&self) -> bool {
        self.fenced.load(Ordering::Acquire)
    }

    fn ensure_not_fenced(&self) -> Result<()> {
        if self.is_fenced() {
            return Err(Error::OutcomeUnknown(
                "MetaWal fenced after ambiguous publication failure; reopen required".into(),
            ));
        }
        Ok(())
    }

    fn write_and_sync(&self, st: &mut MetaWalState, buf: &[u8]) -> Result<()> {
        self.ensure_not_fenced()?;
        let payload = &buf[WAL_HEADER_BYTES..buf.len() - BLAKE3_TRAILER_LEN];
        match st.ring.append_frame(payload) {
            Ok(seq) => {
                st.last_seq = seq;
                Ok(())
            }
            Err(err) => {
                if !matches!(
                    err.kind(),
                    ErrorKind::Conflict | ErrorKind::InvalidArgument | ErrorKind::ResourceExhausted
                ) {
                    self.fenced.store(true, Ordering::Release);
                }
                Err(err)
            }
        }
    }

    pub(super) fn used_bytes(&self) -> u64 {
        self.state.lock().ring.used_bytes()
    }

    pub(super) fn capacity_bytes(&self) -> u64 {
        self.state.lock().ring.data_capacity()
    }

    pub(super) fn checkpoint_seq(&self) -> u64 {
        self.state.lock().ring.checkpoint_seq()
    }

    pub(super) fn logged_slab_count(&self) -> usize {
        self.state.lock().logged_slabs.len()
    }

    /// Atomically stage, durably log to MetaWal, and publish committed stripes (into `StripeDir`
    /// and `CasIndex`) + dedup pins under `wal.state`.
    ///
    /// Staging and WAL append run **before** `publish` mutates live `StripeDir` or `CasIndex`
    /// state, so a staging, encoding, or WAL append failure leaves both `StripeDir` and `CasIndex`
    /// untouched and invisible to subsequent checkpoints. An ambiguous WAL append failure fences
    /// this handle until reopen/recovery.
    pub(super) fn apply_committed_stripes<T, S, P>(&self, stage: S, publish: P) -> Result<()>
    where
        S: FnOnce() -> Result<(
            T,
            Vec<Arc<StripeRecord>>,
            Vec<(ExtentPtr, u64)>,
            Vec<(ContentId, u64)>,
        )>,
        P: FnOnce(T) -> Result<()>,
    {
        self.apply_committed_stripes_for_profile(None, stage, publish)
    }

    pub(super) fn apply_committed_stripes_for_profile<T, S, P>(
        &self,
        profile_binding: Option<(SlabRef, &StorageProfile)>,
        stage: S,
        publish: P,
    ) -> Result<()>
    where
        S: FnOnce() -> Result<(
            T,
            Vec<Arc<StripeRecord>>,
            Vec<(ExtentPtr, u64)>,
            Vec<(ContentId, u64)>,
        )>,
        P: FnOnce(T) -> Result<()>,
    {
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        let (staged, records, committed, pins) = stage()?;
        let count = records.len() + committed.len() + pins.len();
        if count == 0 {
            return Ok(());
        }
        let emit_binding = profile_binding.filter(|(id, _)| !st.slab_profiles.contains_key(id));
        self.encode_and_sync_stripes(&mut st, emit_binding, &records, &committed, &pins)?;
        if let Some((slab_id, profile)) = emit_binding {
            st.slab_profiles.insert(slab_id, profile.clone());
        }
        drop(records);
        if let Err(err) = publish(staged) {
            self.fenced.store(true, Ordering::Release);
            return Err(err);
        }
        Ok(())
    }

    /// Atomically apply CAS pins (and optional multi-target live insertions) and sync their WAL
    /// frame under `wal.state`, rolling back CAS mutations under the same lock on any failure.
    pub(super) fn apply_pins(
        &self,
        cas: &CasIndex,
        ptrs: &[ExtentPtr],
        multi_target: bool,
    ) -> Result<Vec<ExtentPtr>> {
        self.pin_frame(cas, ptrs, multi_target, None)
    }

    pub(super) fn pin_frame(
        &self,
        cas: &CasIndex,
        ptrs: &[ExtentPtr],
        multi_target: bool,
        marker: Option<([u8; 32], ExtentPtr)>,
    ) -> Result<Vec<ExtentPtr>> {
        if ptrs.is_empty() {
            return Ok(Vec::new());
        }
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        if let Some((token, ptr)) = marker
            && let Some(previous) = cas.acquisitions.lock().get(&token)
        {
            if *previous != ptr {
                return Err(Error::corruption("conflicting slab acquisition"));
            }
            return Ok(vec![ptr]);
        }
        if let Some((token, _)) = marker
            && cas
                .release_tokens
                .lock()
                .contains(&release::absent_key(token))
        {
            return Err(Error::conflict("abandoned acquisition cannot be pinned"));
        }
        // A follower importing an already-compressed dedup hit may have
        // neither the extent nor its base in the local CAS. Materialize the
        // base first and transfer its temporary reference to the delta edge
        // in this same frame. No peer refcounts are copied.
        let mut imported_base = None;
        let mut out = Vec::with_capacity(ptrs.len());
        let mut wal_commits: Vec<(ExtentPtr, u64)> = Vec::new();
        let mut wal_pins: Vec<(ContentId, u64)> = Vec::new();
        let mut wal_profile_pins: Vec<(ExtentPtr, u64)> = Vec::new();
        let mut rollback: Vec<ExtentPtr> = Vec::new();

        let res: Result<()> = (|| {
            for ptr in ptrs {
                ptr.validate()?;
                if ptr.codec == Codec::Zero {
                    out.push(*ptr);
                    continue;
                }
                if cas.is_profile_slab(ptr.slab_id) {
                    let pinned = cas.pin_profile_extent(ptr, 1).ok_or(Error::NotFound)?;
                    rollback.push(pinned);
                    wal_profile_pins.push((pinned, 1));
                    out.push(pinned);
                    continue;
                }
                let (pinned, was_inserted) = match cas.pin(ptr.content_id) {
                    Some(existing) => (existing, false),
                    None => {
                        if !multi_target {
                            return Err(Error::NotFound);
                        }
                        if let Some(base) = ptr.delta_base
                            && cas.lookup_live_ptr(base.content_id).is_none()
                        {
                            let base = cas.insert_live(base.into_ptr(), None, 1)?;
                            imported_base = Some(base);
                            wal_commits.push((base, 1));
                            rollback.push(base);
                        }
                        (cas.insert_live(*ptr, None, 1)?, true)
                    }
                };
                rollback.push(pinned);
                if marker.is_some()
                    && (pinned.slab_id, pinned.byte_offset) != (ptr.slab_id, ptr.byte_offset)
                {
                    return Err(Error::conflict("acquisition names another placed extent"));
                }
                if pinned.raw_len != ptr.raw_len {
                    return Err(Error::Corruption(
                        "CAS pinned extent raw_len disagrees with request".into(),
                    ));
                }
                if was_inserted {
                    wal_commits.push((pinned, 1));
                } else {
                    wal_pins.push((ptr.content_id, 1));
                }
                out.push(pinned);
            }
            let total = wal_commits.len()
                + wal_pins.len()
                + wal_profile_pins.len()
                + usize::from(marker.is_some())
                + usize::from(imported_base.is_some());
            if total > 0 {
                let mut w = BinaryWriter::with_capacity(
                    WAL_HEADER_BYTES
                        + 4
                        + (wal_commits.len() + wal_profile_pins.len()) * 88
                        + wal_pins.len() * 41
                        + 32,
                );
                let mut dummy_seen = HashSet::new();
                encode_frame_with(&mut w, &mut dummy_seen, |w, _| {
                    w.write_u32_be(checked_op_count(total)?);
                    for &(ptr, refs) in &wal_commits {
                        encode_commit_live(w, &ptr, refs)?;
                    }
                    for &(cid, count) in &wal_pins {
                        encode_pin(w, cid, count);
                    }
                    for &(ptr, count) in &wal_profile_pins {
                        encode_pin_profile_extent(w, &ptr, count)?;
                    }
                    if let Some(base) = imported_base {
                        encode_ptr_op(w, OP_RELEASE, &base)?;
                    }
                    if let Some((token, ptr)) = marker {
                        encode_acquisition(w, &token, &ptr)?;
                    }
                    Ok(())
                })?;
                self.write_and_sync(&mut st, w.as_bytes())?;
                if let Some((token, ptr)) = marker {
                    cas.acquisitions.lock().insert(token, ptr);
                }
                for (ptr, _) in &wal_commits {
                    st.allocation_fence.observe(ptr.slab_id.slot);
                }
            }
            Ok(())
        })();

        if let Err(err) = res {
            if !rollback.is_empty() {
                let _ = cas.release_batch(&rollback);
            }
            return Err(err);
        }
        if let Some(base) = imported_base {
            cas.release(&base)?;
        }
        Ok(out)
    }

    /// Atomically pin a batch of dedup-hit `(ContentId, count)` pairs and sync `OP_PIN` under
    /// `wal.state`. Any entry that vanished concurrently is returned in the second tuple element
    /// while all remaining hits stay pinned and durably logged.
    pub(super) fn apply_pin_hits(
        &self,
        cas: &CasIndex,
        reqs: &[(usize, ContentId, u64)],
    ) -> Result<PinHitsOutcome> {
        if reqs.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        let mut pinned: Vec<(usize, ExtentPtr, u64)> = Vec::with_capacity(reqs.len());
        let mut vanished: Vec<usize> = Vec::new();
        let mut wal_pins: Vec<(ContentId, u64)> = Vec::with_capacity(reqs.len());
        for &(u_idx, cid, count) in reqs {
            if let Some(ptr) = cas.pin_n(cid, count) {
                pinned.push((u_idx, ptr, count));
                wal_pins.push((cid, count));
            } else {
                vanished.push(u_idx);
            }
        }
        if !wal_pins.is_empty() {
            let mut w =
                BinaryWriter::with_capacity(WAL_HEADER_BYTES + 4 + wal_pins.len() * 41 + 32);
            let mut dummy_seen = HashSet::new();
            let res = encode_frame_with(&mut w, &mut dummy_seen, |w, _| {
                w.write_u32_be(checked_op_count(wal_pins.len())?);
                for &(cid, count) in &wal_pins {
                    encode_pin(w, cid, count);
                }
                Ok(())
            })
            .and_then(|()| self.write_and_sync(&mut st, w.as_bytes()));
            if let Err(err) = res {
                let rollback: Vec<ExtentPtr> = pinned
                    .iter()
                    .flat_map(|&(_, ptr, count)| std::iter::repeat_n(ptr, count as usize))
                    .collect();
                let _ = cas.release_batch(&rollback);
                return Err(err);
            }
        }
        Ok((pinned, vanished))
    }

    /// Atomically sync CAS releases to MetaWal and apply them to `CasIndex` under `wal.state`.
    pub(super) fn apply_releases(&self, cas: &CasIndex, ptrs: &[ExtentPtr]) -> Result<()> {
        for ptr in ptrs {
            ptr.validate()?;
        }
        // Replay runs before the move ledger loads. Log the resolved place.
        let mut st = self.state.lock();
        let live_ptrs: Vec<ExtentPtr> = ptrs
            .iter()
            .filter(|p| p.codec != Codec::Zero && p.raw_len != 0 && p.content_id != ContentId::ZERO)
            .map(|p| cas.forwards.read().resolve(*p))
            .collect();
        if live_ptrs.is_empty() {
            return Ok(());
        }
        release::check_unbound(
            cas,
            &cas.acquisitions.lock(),
            &cas.release_tokens.lock(),
            live_ptrs.iter().copied(),
        )?;
        let mut w = BinaryWriter::with_capacity(WAL_HEADER_BYTES + 4 + live_ptrs.len() * 68 + 32);
        let mut dummy_seen = HashSet::new();
        encode_frame_with(&mut w, &mut dummy_seen, |w, _| {
            w.write_u32_be(checked_op_count(live_ptrs.len())?);
            for ptr in &live_ptrs {
                encode_ptr_op(w, OP_RELEASE, ptr)?;
            }
            Ok(())
        })?;
        self.write_and_sync(&mut st, w.as_bytes())?;
        cas.release_batch(&live_ptrs)
    }

    /// Log and install stripes no frame of this log names yet: those a move has
    /// written, before it is decided (a refused one leaves stripes no pointer
    /// names, which compaction retires), and those read from fragments of a slab
    /// another store wrote.
    pub(super) fn apply_stripes(
        &self,
        directory: &StripeDir,
        cas: &CasIndex,
        new_stripes: &[Arc<StripeRecord>],
    ) -> Result<()> {
        if new_stripes.is_empty() {
            return Ok(());
        }
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        let mut w = BinaryWriter::with_capacity(256 + new_stripes.len() * 320);
        let mut newly_seen = HashSet::new();
        encode_frame_with(&mut w, &mut newly_seen, |w, newly_seen| {
            w.write_u32_be(checked_op_count(new_stripes.len())?);
            for rec in new_stripes {
                let slab_id = rec.header.slab_id;
                let include_loc = !st.logged_slabs.contains(&slab_id) && newly_seen.insert(slab_id);
                w.write_u8(OP_STRIPE);
                encode_stripe_record(w, rec, include_loc)?;
            }
            Ok(())
        })?;
        self.write_and_sync(&mut st, w.as_bytes())?;
        st.resolve_reservations(newly_seen.iter().copied());
        st.logged_slabs.extend(newly_seen);
        for rec in new_stripes {
            directory.enter(Arc::clone(rec), cas);
        }
        Ok(())
    }

    /// Log a decided move on this member: the entries that follow it and the
    /// local fragments of the slabs it retires, in one frame.
    pub(super) fn apply_moves(
        &self,
        directory: &StripeDir,
        cas: &CasIndex,
        pending_deletes: &Mutex<HashMap<SlabRef, Arc<SlabLoc>>>,
        relocations: &[(ExtentPtr, ExtentPtr)],
        retired: &[(SlabRef, Option<Arc<SlabLoc>>)],
    ) -> Result<()> {
        let count = relocations.len()
            + retired.len()
            + retired.iter().filter(|(_, loc)| loc.is_some()).count();
        if count == 0 {
            return Ok(());
        }
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        let mut w = BinaryWriter::with_capacity(256 + relocations.len() * 140);
        let mut unused = HashSet::new();
        encode_frame_with(&mut w, &mut unused, |w, _| {
            w.write_u32_be(checked_op_count(count)?);
            for (old_ptr, new_ptr) in relocations {
                w.write_u8(OP_RELOCATED);
                encode_len_ptr(w, old_ptr)?;
                encode_len_ptr(w, new_ptr)?;
            }
            for (slab, loc) in retired {
                w.write_u8(OP_RETIRE_SLAB);
                w.write_bytes(&slab.to_bytes());
                if let Some(loc) = loc {
                    encode_pending_delete_slab(w, loc)?;
                }
            }
            Ok(())
        })?;
        // Durable MetaWal commit happens BEFORE any in-memory publication, retirement, or shard delete.
        self.write_and_sync(&mut st, w.as_bytes())?;
        for (_, ptr) in relocations {
            st.allocation_fence.observe(ptr.slab_id.slot);
        }
        for (old_ptr, new_ptr) in relocations {
            cas.commit_relocated(old_ptr, *new_ptr)?;
        }
        for (slab, loc) in retired {
            st.resolve_reservations([*slab]);
            st.logged_slabs.remove(slab);
            st.slab_profiles.remove(slab);
            directory.remove_slab(*slab);
            cas.mark_slab_retired(*slab);
            if let Some(loc) = loc {
                pending_deletes.lock().insert(*slab, Arc::clone(loc));
            }
        }
        Ok(())
    }

    /// Atomically persist healed slab locations/digests/offsets to MetaWal **before** replacing
    /// the live `StripeDir` records under `wal.state`, without inflating CAS bytes.
    pub(super) fn apply_healed_slab(
        &self,
        directory: &StripeDir,
        slab_id: SlabRef,
        new_location: Arc<SlabLoc>,
        records: Vec<Arc<StripeRecord>>,
    ) -> Result<bool> {
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        if directory.locate(slab_id).is_none() {
            return Ok(false);
        }
        if !records.is_empty() {
            let mut w = BinaryWriter::with_capacity(256 + records.len() * 320);
            let mut seen = HashSet::with_capacity(1);
            encode_frame_with(&mut w, &mut seen, |w, seen| {
                w.write_u32_be(checked_op_count(records.len())?);
                for rec in &records {
                    let include_loc = seen.insert(rec.header.slab_id);
                    w.write_u8(OP_CHECKPOINT_STRIPE);
                    encode_stripe_record(w, rec, include_loc)?;
                }
                Ok(())
            })?;
            self.write_and_sync(&mut st, w.as_bytes())?;
            st.resolve_reservations(seen.iter().copied());
            st.logged_slabs.extend(seen);
        }
        Ok(directory.replace_slab_records(slab_id, new_location, records))
    }

    /// Proactively checkpoint `StripeDir` + `CasIndex` + `pending_deletes` whenever
    /// `RingLane::MetaWal` occupancy exceeds `50%`, advancing the ring tail and compacting
    /// `logged_slabs` to live slabs only.
    pub(super) fn checkpoint_if_needed(
        &self,
        directory: &StripeDir,
        cas: &CasIndex,
        pending_deletes: &Mutex<HashMap<SlabRef, Arc<SlabLoc>>>,
        volume_store: Option<&Store>,
    ) -> Result<()> {
        let mut st = self.state.lock();
        if st.ring.used_bytes().saturating_mul(2) <= st.ring.data_capacity() {
            return Ok(());
        }
        self.checkpoint_locked(&mut st, directory, cas, pending_deletes, volume_store)
    }

    /// Unconditionally force a checkpoint (used in regression tests to deterministically exercise
    /// store and ring-fallback checkpoint boundaries).
    #[cfg(feature = "test-diagnostics")]
    pub(super) fn force_checkpoint(
        &self,
        directory: &StripeDir,
        cas: &CasIndex,
        pending_deletes: &Mutex<HashMap<SlabRef, Arc<SlabLoc>>>,
        volume_store: Option<&Store>,
    ) -> Result<()> {
        let mut st = self.state.lock();
        self.checkpoint_locked(&mut st, directory, cas, pending_deletes, volume_store)
    }

    fn checkpoint_locked(
        &self,
        st: &mut MetaWalState,
        directory: &StripeDir,
        cas: &CasIndex,
        pending_deletes: &Mutex<HashMap<SlabRef, Arc<SlabLoc>>>,
        volume_store: Option<&Store>,
    ) -> Result<()> {
        self.ensure_not_fenced()?;
        let (new_logged_slabs, snap) = build_ring_snapshot(
            directory,
            cas,
            pending_deletes,
            &st.reserved,
            &st.allocation_fence,
            &st.slab_profiles,
            st.origin,
        )?;
        if let Some(store) = volume_store {
            match persist_store_checkpoint(store, st.last_seq, Some(&snap), st.ckpt_chunks) {
                Ok(new_chunks) => {
                    st.ring.checkpoint(st.last_seq, None)?;
                    st.last_seq = st.ring.last_seq();
                    st.logged_slabs = new_logged_slabs;
                    st.ckpt_chunks = new_chunks;
                    return Ok(());
                }
                Err(err) if err.kind() == ErrorKind::ResourceExhausted => {
                    // Caller may hold a re-entrant CoW transaction on `volume_store`; fall back
                    // cleanly to embedded ring snapshot compaction without blocking or deadlocking.
                }
                Err(err) => return Err(err),
            }
        }
        st.ring.checkpoint(st.last_seq, Some(&snap))?;
        st.last_seq = st.ring.last_seq();
        st.logged_slabs = new_logged_slabs;
        Ok(())
    }
    fn encode_and_sync_stripes(
        &self,
        st: &mut MetaWalState,
        profile_binding: Option<(SlabRef, &StorageProfile)>,
        records: &[Arc<StripeRecord>],
        committed: &[(ExtentPtr, u64)],
        pins: &[(ContentId, u64)],
    ) -> Result<()> {
        let count =
            usize::from(profile_binding.is_some()) + records.len() + committed.len() + pins.len();
        let mut w = BinaryWriter::with_capacity(
            256 + usize::from(profile_binding.is_some()) * 512
                + records.len() * 320
                + committed.len() * 88,
        );
        let mut newly_seen = HashSet::new();
        encode_frame_with(&mut w, &mut newly_seen, |w, newly_seen| {
            w.write_u32_be(checked_op_count(count)?);
            // Emit profile binding BEFORE stripes and CommitLive so replay classifies
            // every extent on this slab in the profile-isolated table.
            if let Some((slab_id, profile)) = profile_binding {
                encode_bind_slab_profile(w, slab_id, profile)?;
            }
            for rec in records {
                let slab_id = rec.header.slab_id;
                let include_loc = !st.logged_slabs.contains(&slab_id) && newly_seen.insert(slab_id);
                w.write_u8(OP_STRIPE);
                encode_stripe_record(w, rec, include_loc)?;
            }
            for &(ptr, refs) in committed {
                encode_commit_live(w, &ptr, refs)?;
            }
            for &(cid, pin_count) in pins {
                encode_pin(w, cid, pin_count);
            }
            Ok(())
        })?;
        self.write_and_sync(st, w.as_bytes())?;
        st.resolve_reservations(newly_seen.iter().copied());
        for (ptr, _) in committed {
            st.allocation_fence.observe(ptr.slab_id.slot);
        }
        st.logged_slabs.extend(newly_seen);
        Ok(())
    }
}

mod reserve;
mod retire;

mod release;
