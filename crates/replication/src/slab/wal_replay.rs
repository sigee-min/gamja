//! MetaWal checkpoint serialization, streaming replay, and ring-fallback isolation.
#![forbid(unsafe_code)]

use super::{
    cas::CasIndex,
    wal_codec::{
        OP_CHECKPOINT_BEGIN, OP_CHECKPOINT_STRIPE, OP_REGISTER_SLAB_TOTAL, OP_RESERVE_SLAB,
        OP_RESTORE_LIVE, WalOp, checked_op_count, decode_wal_ops, encode_acquisition,
        encode_allocation_fence, encode_bind_slab_profile, encode_origin,
        encode_pending_delete_slab, encode_ptr_op, encode_release_token, encode_slab_loc_op,
        encode_stripe_record,
    },
    writer::StripeDir,
};
use contracts::{
    ops::StorageProfile,
    slab::{ContentId, Generation, SlabId, SlabLoc, SlabRef, StoreId},
};
use model::{
    ChunkId, Error, Result,
    binary::{BinaryWriter, Endian, Magic, open_sealed_frame, seal_versioned_frame},
    crypto::ct_eq_32,
};
use parking_lot::Mutex;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use volume::{KvOp, Store, block_container::RingWal};

const CKPT_HEAD_KEY: &[u8] = b"\x80slab/meta-ckpt/v1/head";
const CKPT_CHUNK_PREFIX: &[u8] = b"\x80slab/meta-ckpt/v1/chunk/";
const CKPT_CHUNK_BYTES: usize = 48 * 1024;
const CKPT_HEAD_VERSION: u16 = 1;
const CKPT_HEAD_BODY_BYTES: usize = 8 + 4 + 8 + 32;
const CKPT_STORE_WAIT: Duration = Duration::ZERO;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct MetaCheckpointHead {
    pub(super) checkpoint_seq: u64,
    pub(super) chunk_count: u32,
    pub(super) total_bytes: u64,
    pub(super) payload_digest: [u8; 32],
}

impl MetaCheckpointHead {
    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        seal_versioned_frame(
            Magic::SlabMetaWal.as_bytes(),
            CKPT_HEAD_VERSION,
            Endian::Big,
            CKPT_HEAD_BODY_BYTES,
            |w| {
                w.write_u64_be(self.checkpoint_seq);
                w.write_u32_be(self.chunk_count);
                w.write_u64_be(self.total_bytes);
                w.write_bytes(&self.payload_digest);
                Ok(())
            },
        )
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = open_sealed_frame(
            bytes,
            Magic::SlabMetaWal.as_bytes(),
            CKPT_HEAD_VERSION,
            Endian::Big,
            "MetaCheckpointHead",
        )?;
        let checkpoint_seq = r.read_u64_be()?;
        let chunk_count = r.read_u32_be()?;
        let total_bytes = r.read_u64_be()?;
        let payload_digest = r.read_bytes::<32>()?;
        r.finish()?;
        if u64::from(chunk_count) != total_bytes.div_ceil(CKPT_CHUNK_BYTES as u64) {
            return Err(Error::Corruption(
                "inconsistent MetaCheckpointHead chunk_count and total_bytes".into(),
            ));
        }
        Ok(Self {
            checkpoint_seq,
            chunk_count,
            total_bytes,
            payload_digest,
        })
    }
}

fn ckpt_chunk_key(index: u32) -> [u8; CKPT_CHUNK_PREFIX.len() + 4] {
    let mut key = [0u8; CKPT_CHUNK_PREFIX.len() + 4];
    key[..CKPT_CHUNK_PREFIX.len()].copy_from_slice(CKPT_CHUNK_PREFIX);
    key[CKPT_CHUNK_PREFIX.len()..].copy_from_slice(&index.to_be_bytes());
    key
}

pub(super) struct ReplayOutcome {
    pub(super) last_seq: u64,
    pub(super) logged_slabs: HashSet<SlabRef>,
    pub(super) ckpt_chunks: u32,
    pub(super) allocation_fence: AllocationFence,
    /// Durable `OP_RESERVE_SLAB` layouts never resolved by publication or deletion.
    pub(super) reserved_slabs: HashMap<SlabRef, Arc<SlabLoc>>,
    /// Durable `OP_BIND_SLAB_PROFILE` bindings surviving reopen/restart.
    pub(super) slab_profiles: HashMap<SlabRef, StorageProfile>,
    /// The writing store and the generation of its latest open.
    pub(super) origin: Option<(StoreId, Generation)>,
}

/// Monotonic allocation high-water mark, one entry per replica namespace, independent of
/// the lifetime of its slabs. A retirement or completed deletion cannot lower this fence.
#[derive(Default)]
pub(super) struct AllocationFence(HashMap<u32, SlabId>);

impl AllocationFence {
    pub(super) fn observe(&mut self, slot: SlabId) {
        if !slot.is_zero() {
            let high = self.0.entry((slot.0 >> 32) as u32).or_insert(slot);
            *high = (*high).max(slot);
        }
    }

    pub(super) fn local_seq(&self, prefix: u32) -> u32 {
        self.0.get(&prefix).map_or(0, |id| id.0 as u32)
    }
}

/// Replay accumulator: publication set, allocation high-water mark, and unresolved reservations.
#[derive(Default)]
struct ReplayAcc {
    logged_slabs: HashSet<SlabRef>,
    /// Restored delta edges per base, checked against the base's absolute count.
    delta_refs: HashMap<ContentId, u64>,
    allocation_fence: AllocationFence,
    reserved_slabs: HashMap<SlabRef, Arc<SlabLoc>>,
    slab_profiles: HashMap<SlabRef, StorageProfile>,
    origin: Option<(StoreId, Generation)>,
}

impl ReplayAcc {
    fn observe(&mut self, slab_id: SlabRef) {
        self.allocation_fence.observe(slab_id.slot);
    }

    /// Publication or a durable deletion record supersedes an allocation reservation.
    fn resolve(&mut self, slab_id: SlabRef) {
        self.observe(slab_id);
        self.reserved_slabs.remove(&slab_id);
    }

    fn reserve(&mut self, loc: SlabLoc) {
        self.observe(loc.slab_id);
        self.reserved_slabs.insert(loc.slab_id, Arc::new(loc));
    }
}

pub(super) fn replay_ring_and_checkpoint(
    ring: &RingWal,
    volume_store: Option<&Store>,
    directory: &StripeDir,
    cas: &CasIndex,
    pending_deletes: &Mutex<HashMap<SlabRef, Arc<SlabLoc>>>,
) -> Result<ReplayOutcome> {
    let mut acc = ReplayAcc::default();
    let mut replayed_locations: HashMap<SlabRef, Arc<SlabLoc>> = HashMap::new();
    let ring_ckpt_seq = ring.checkpoint_seq();
    let mut ckpt_seq = ring_ckpt_seq;
    let mut ckpt_chunks = 0u32;
    let mut checkpoint_loaded = false;

    if let Some(store) = volume_store
        && let Some((head, payload)) = load_store_checkpoint(store)?
    {
        ckpt_chunks = head.chunk_count;
        // Only load the volume_store checkpoint when it is at least as fresh as the ring's
        // checkpoint sequence. A strictly older store checkpoint was superseded by a ring-fallback
        // checkpoint and MUST NOT be merged with ring frames (prevents doubled refcounts and
        // resurrection of deleted entries).
        if head.checkpoint_seq >= ring_ckpt_seq {
            ckpt_seq = head.checkpoint_seq;
            if let Some(bytes) = payload {
                let mut ops = decode_wal_ops(&bytes, &mut replayed_locations)?.peekable();
                if ops.next_if(is_checkpoint_begin).is_none() {
                    return Err(Error::corruption(
                        "store MetaWal checkpoint lacks its start",
                    ));
                }
                apply_wal_batch(ops, true, directory, cas, pending_deletes, &mut acc)?;
            }
            checkpoint_loaded = true;
        }
    }

    let mut applied_incremental = false;
    ring.replay_each(|seq, payload| {
        if seq <= ckpt_seq {
            return Ok(());
        }
        let mut ops = decode_wal_ops(payload, &mut replayed_locations)?.peekable();
        let checkpoint = ops.next_if(is_checkpoint_begin).is_some();
        if checkpoint {
            if checkpoint_loaded || applied_incremental {
                return Err(Error::Corruption(
                    "ring-fallback MetaWal checkpoint cannot merge onto an active checkpoint or tail"
                        .into(),
                ));
            }
            checkpoint_loaded = true;
        } else {
            applied_incremental = true;
        }
        apply_wal_batch(ops, checkpoint, directory, cas, pending_deletes, &mut acc)
    })?;

    // Complete any tail advance interrupted after persisting a volume_store checkpoint.
    if ckpt_seq > ring.checkpoint_seq() && ckpt_seq <= ring.last_seq() {
        ring.checkpoint(ckpt_seq, None)?;
    }

    Ok(ReplayOutcome {
        last_seq: ring.last_seq(),
        logged_slabs: acc.logged_slabs,
        ckpt_chunks,
        allocation_fence: acc.allocation_fence,
        reserved_slabs: acc.reserved_slabs,
        slab_profiles: acc.slab_profiles,
        origin: acc.origin,
    })
}

fn is_checkpoint_begin(op: &Result<WalOp>) -> bool {
    matches!(op, Ok(WalOp::CheckpointBegin))
}

/// Apply the records following the classification record, stopping at the first invalid one.
fn apply_wal_batch(
    ops: impl Iterator<Item = Result<WalOp>>,
    checkpoint: bool,
    directory: &StripeDir,
    cas: &CasIndex,
    pending_deletes: &Mutex<HashMap<SlabRef, Arc<SlabLoc>>>,
    acc: &mut ReplayAcc,
) -> Result<()> {
    for op in ops {
        match op? {
            WalOp::Forget(token) => cas.forget_settled(&token)?,
            WalOp::Settlement(token, item) => {
                if token == item
                    || !cas.acquisitions.lock().contains_key(&token)
                    || !cas.release_tokens.lock().insert(item)
                    || cas.settlements.lock().insert(token, item).is_some()
                {
                    return Err(Error::corruption("invalid MetaWal settlement"));
                }
                if checkpoint {
                    // A checkpoint already includes the decrement in its absolute counts.
                    cas.release_tokens.lock().insert(token);
                }
            }
            WalOp::Acquisition(token, ptr) => {
                if token[4..8] == *b"ORD1" {
                    cas.unreceipted.lock().insert(token);
                }
                if cas.acquisitions.lock().insert(token, ptr).is_some() {
                    return Err(Error::corruption("duplicate MetaWal acquisition"));
                }
            }
            WalOp::CheckpointStripe(record) => {
                let slab_id = record.header.slab_id;
                acc.resolve(slab_id);
                acc.logged_slabs.insert(slab_id);
                directory.insert(record);
            }
            WalOp::ReleaseToken(token) => {
                cas.release_tokens.lock().insert(token);
            }
            WalOp::PendingDeleteSlab(loc) => {
                acc.resolve(loc.slab_id);
                pending_deletes.lock().insert(loc.slab_id, Arc::new(loc));
            }
            WalOp::ReserveSlab(loc) => acc.reserve(loc),
            WalOp::Origin(store, generation) => {
                if acc.origin.is_some_and(|(held, _)| held != store) {
                    return Err(Error::corruption("MetaWal written by another store"));
                }
                acc.origin = acc.origin.max(Some((store, generation)));
            }
            WalOp::AllocationFence(slot) if checkpoint => acc.allocation_fence.observe(slot),
            WalOp::RegisterSlabTotal(slab_id, total_bytes) if checkpoint => {
                acc.observe(slab_id);
                cas.register_slab_bytes(slab_id, total_bytes);
            }
            WalOp::RestoreLive(ptr, rc) if checkpoint => {
                acc.observe(ptr.slab_id);
                let profile = acc.slab_profiles.contains_key(&ptr.slab_id);
                cas.restore_checkpoint_entry(ptr, rc, profile, &mut acc.delta_refs)?;
            }
            WalOp::Stripe(record) if !checkpoint => {
                let slab_id = record.header.slab_id;
                acc.resolve(slab_id);
                acc.logged_slabs.insert(slab_id);
                let payload_bytes = u64::from(record.header.payload_bytes);
                directory.insert(record);
                cas.register_slab_bytes(slab_id, payload_bytes);
            }
            WalOp::BindSlabProfile(slab_id, profile) => {
                acc.observe(slab_id);
                acc.slab_profiles.insert(slab_id, *profile);
                cas.mark_slab_profile_bound(slab_id);
            }
            WalOp::CommitLive(ptr, refs) if !checkpoint => {
                acc.observe(ptr.slab_id);
                if acc.slab_profiles.contains_key(&ptr.slab_id) {
                    cas.insert_profile_live(ptr, refs)?;
                } else {
                    cas.insert_live(ptr, None, refs)?;
                }
            }
            WalOp::Pin(cid, count) if !checkpoint => {
                if cas.pin_n(cid, count).is_none() {
                    return Err(Error::corruption(
                        "MetaWal pin references missing or closed CAS extent",
                    ));
                }
            }
            WalOp::PinProfileExtent(ptr, count) if !checkpoint => {
                if cas.pin_profile_extent(&ptr, count).is_none() {
                    return Err(Error::corruption(
                        "MetaWal profile pin references missing or closed profile extent",
                    ));
                }
            }
            WalOp::Release(ptr) if !checkpoint => {
                cas.release(&ptr)?;
            }
            WalOp::RetireSlab(slab_id) if !checkpoint => {
                acc.resolve(slab_id);
                acc.logged_slabs.remove(&slab_id);
                acc.slab_profiles.remove(&slab_id);
                let _ = directory.remove_slab(slab_id);
                cas.mark_slab_retired(slab_id);
            }
            WalOp::Relocated(old_ptr, new_ptr) if !checkpoint => {
                acc.observe(new_ptr.slab_id);
                cas.commit_relocated(&old_ptr, new_ptr)?;
            }
            WalOp::ReleaseIdempotent(token, ptr) if !checkpoint => {
                if cas.release_tokens.lock().insert(token) {
                    cas.release(&ptr)?;
                }
            }
            WalOp::CompleteDeleteSlab(slab_id) if !checkpoint => {
                acc.resolve(slab_id);
                acc.slab_profiles.remove(&slab_id);
                pending_deletes.lock().remove(&slab_id);
            }
            other if checkpoint => {
                return Err(Error::Corruption(
                    format!("unexpected non-checkpoint op in MetaWal checkpoint: {other:?}").into(),
                ));
            }
            _ => {
                return Err(Error::Corruption(
                    "checkpoint-only op encountered in incremental MetaWal tail".into(),
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn persist_store_checkpoint(
    store: &Store,
    checkpoint_seq: u64,
    snapshot: Option<&[u8]>,
    prev_chunks: u32,
) -> Result<u32> {
    let bytes = snapshot.unwrap_or(&[]);
    let chunk_count = u32::try_from(bytes.len().div_ceil(CKPT_CHUNK_BYTES))
        .map_err(|_| Error::InvalidArgument("MetaWal checkpoint chunk count exceeds u32".into()))?;
    let payload_digest = if bytes.is_empty() {
        [0u8; 32]
    } else {
        ChunkId::from_bytes(bytes).0
    };
    let head = MetaCheckpointHead {
        checkpoint_seq,
        chunk_count,
        total_bytes: bytes.len() as u64,
        payload_digest,
    };
    let head_bytes = head.encode()?;
    let chunk_keys: Vec<[u8; CKPT_CHUNK_PREFIX.len() + 4]> =
        (0..chunk_count).map(ckpt_chunk_key).collect();
    let delete_keys: Vec<[u8; CKPT_CHUNK_PREFIX.len() + 4]> =
        (chunk_count..prev_chunks).map(ckpt_chunk_key).collect();

    let mut ops: Vec<KvOp<'_>> = Vec::with_capacity(1 + chunk_keys.len() + delete_keys.len());
    ops.push(KvOp::Put(CKPT_HEAD_KEY, &head_bytes));
    for (key, chunk) in chunk_keys.iter().zip(bytes.chunks(CKPT_CHUNK_BYTES)) {
        ops.push(KvOp::Put(key, chunk));
    }
    for key in &delete_keys {
        ops.push(KvOp::Delete(key));
    }
    store.commit_kv_ops(&ops, CKPT_STORE_WAIT)?;
    Ok(chunk_count)
}

pub(super) fn load_store_checkpoint(
    store: &Store,
) -> Result<Option<(MetaCheckpointHead, Option<Vec<u8>>)>> {
    let snap = store.snapshot()?;
    let Some(head_raw) = snap.get(CKPT_HEAD_KEY)? else {
        return Ok(None);
    };
    let head = MetaCheckpointHead::decode(head_raw.as_ref())?;
    if head.chunk_count == 0 {
        return Ok(Some((head, None)));
    }
    // Grow with the chunks actually read; the header's total is only a bound.
    let mut payload = Vec::new();
    for idx in 0..head.chunk_count {
        let key = ckpt_chunk_key(idx);
        let chunk = snap.get(&key)?.ok_or_else(|| {
            Error::Corruption("missing MetaWal checkpoint chunk in volume_store".into())
        })?;
        let remaining = head.total_bytes - payload.len() as u64;
        if chunk.as_ref().len() as u64 != remaining.min(CKPT_CHUNK_BYTES as u64) {
            return Err(Error::Corruption(
                "MetaWal checkpoint payload length disagrees with header".into(),
            ));
        }
        payload.extend_from_slice(chunk.as_ref());
    }
    let actual = ChunkId::from_bytes(&payload).0;
    if !ct_eq_32(&actual, &head.payload_digest) {
        return Err(Error::Corruption(
            "MetaWal checkpoint payload failed BLAKE3 integrity check".into(),
        ));
    }
    Ok(Some((head, Some(payload))))
}

pub(super) fn build_ring_snapshot(
    directory: &StripeDir,
    cas: &CasIndex,
    pending_deletes: &Mutex<HashMap<SlabRef, Arc<SlabLoc>>>,
    reserved: &HashMap<SlabRef, Arc<SlabLoc>>,
    allocation_fence: &AllocationFence,
    slab_profiles: &HashMap<SlabRef, StorageProfile>,
    (store, generation): (StoreId, Generation),
) -> Result<(HashSet<SlabRef>, Vec<u8>)> {
    let stripes = directory.snapshot_all_stripes();
    let (slab_totals, live_entries) = cas.snapshot_for_checkpoint();
    let acquisitions = cas.acquisitions.lock();
    let mut release_tokens = cas.release_tokens.lock().clone();
    let settlements = cas.settlements.lock();
    // Encode a settled pair exactly once. Only independent releases and
    // absence fences use standalone tokens in the checkpoint.
    for (token, item) in settlements.iter() {
        if !release_tokens.remove(token) || !release_tokens.remove(item) {
            return Err(Error::corruption("incomplete MetaWal settlement"));
        }
    }
    let pending: Vec<Arc<SlabLoc>> = pending_deletes.lock().values().cloned().collect();
    let live_slab_ids: HashSet<SlabRef> = stripes.iter().map(|r| r.header.slab_id).collect();
    let active_profiles: Vec<(&SlabRef, &StorageProfile)> = slab_profiles
        .iter()
        .filter(|(id, _)| live_slab_ids.contains(id))
        .collect();
    let content_ops = 1
        + active_profiles.len()
        + stripes.len()
        + settlements.len()
        + slab_totals.len()
        + live_entries.len()
        + acquisitions.len()
        + release_tokens.len()
        + pending.len()
        + reserved.len()
        + allocation_fence.0.len();
    let mut new_logged_slabs = HashSet::new();
    let total_ops = 1 + content_ops;
    let mut w = BinaryWriter::with_capacity(
        256 + active_profiles.len() * 512
            + stripes.len() * 320
            + live_entries.len() * 88
            + settlements.len() * 65
            + release_tokens.len() * 33
            + (pending.len() + reserved.len()) * 128
            + allocation_fence.0.len() * 9,
    );
    w.write_u32_be(checked_op_count(total_ops)?);
    w.write_u8(OP_CHECKPOINT_BEGIN);
    encode_origin(&mut w, store, generation);
    for id in allocation_fence.0.values() {
        encode_allocation_fence(&mut w, *id);
    }
    // Bind profile-isolated slabs BEFORE stripes and RestoreLive entries so replay
    // classifies their extents in the profile-isolated table rather than shared CAS.
    for &(slab_id, profile) in &active_profiles {
        encode_bind_slab_profile(&mut w, *slab_id, profile)?;
    }
    for rec in &stripes {
        let include_loc = new_logged_slabs.insert(rec.header.slab_id);
        w.write_u8(OP_CHECKPOINT_STRIPE);
        encode_stripe_record(&mut w, rec, include_loc)?;
    }
    for &(slab_id, total_bytes) in &slab_totals {
        w.write_u8(OP_REGISTER_SLAB_TOTAL);
        w.write_bytes(&slab_id.to_bytes());
        w.write_u64_be(total_bytes);
    }
    for &(ptr, rc) in &live_entries {
        encode_ptr_op(&mut w, OP_RESTORE_LIVE, &ptr)?;
        w.write_u64_be(rc);
    }
    for (token, ptr) in acquisitions.iter() {
        encode_acquisition(&mut w, token, ptr)?;
    }
    for (token, item) in settlements.iter() {
        super::wal_codec::encode_settlement(&mut w, token, item);
    }
    for tok in &release_tokens {
        encode_release_token(&mut w, tok);
    }
    for loc in &pending {
        encode_pending_delete_slab(&mut w, loc)?;
    }
    for loc in reserved.values() {
        encode_slab_loc_op(&mut w, OP_RESERVE_SLAB, loc)?;
    }
    Ok((new_logged_slabs, w.into_bytes()))
}
