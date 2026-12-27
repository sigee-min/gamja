//! Embedded Region-2 `RingLane::OverlayWal` write-ahead log for RPO=0 recovery of buffered delta overlays.

use std::sync::Arc;

use model::binary::ByteCursor;

use super::{
    delta_overlay::{KvCommitFailure, KvOp},
    overlay_wal_ring,
};
use crate::{
    Error, PAGE_BYTES, Result,
    block_container::{BlockContainer, RingFrameBuf, RingLane, RingWal},
    tree,
};

/// Ring frame payload prefix carrying the little-endian `u32` op count.
pub(super) const OP_COUNT_BYTES: usize = 4;

/// Frame buffer capacity retained across checkpoints; larger epochs release it.
const RETAINED_FRAME_BYTES: usize = 256 * 1024;

/// Largest encoded op body one overlay WAL epoch may carry, derived solely from the formatted
/// `RingLane::OverlayWal` geometry. Batch routing and group-commit coalescing use this bound so
/// every batch routed to the WAL fits an empty ring; larger batches take the atomic CoW path.
pub(super) fn max_batch_body_len(container: &BlockContainer) -> usize {
    container
        .ring_wal(RingLane::OverlayWal)
        .max_payload_len()
        .saturating_sub(OP_COUNT_BYTES)
}

pub(super) fn wal_op_bytes(op: KvOp<'_>) -> Option<usize> {
    wal_entry_bytes(op.key().len(), op.value().map(<[u8]>::len))
}

pub(crate) fn wal_entry_bytes(key: usize, value: Option<usize>) -> Option<usize> {
    let header = 1 + size_of::<u32>();
    let bytes = header.checked_add(key)?;
    match value {
        Some(len) => bytes.checked_add(size_of::<u32>())?.checked_add(len),
        None => Some(bytes),
    }
}

/// Reserve a full copy of every live run and all pending additions per
/// projection. Snapshots may retain every preceding generation.
pub(super) struct Pending {
    bytes: u64,
    edits: usize,
    count: usize,
    lease: crate::budget::MemoryLease,
}

impl Pending {
    fn resize(&mut self, live: usize, edits: usize, count: usize) -> Result<()> {
        let bytes = live
            .checked_add(edits)
            .and_then(|n| n.checked_mul(count))
            .ok_or_else(crate::budget::exhausted)?;
        self.lease.resize(bytes)
    }

    pub(super) fn preserve(&mut self, live: usize) -> Result<()> {
        self.resize(live, self.edits, self.count)
    }
}

pub(super) struct Projection {
    pending: Arc<parking_lot::Mutex<Pending>>,
    pub(super) bytes: u64,
    pub(super) journal_backed: bool,
    edits: usize,
}

impl Projection {
    pub(super) fn transfer(&mut self, needed: usize) -> Result<crate::budget::MemoryLease> {
        let mut pending = self.pending.lock();
        if pending.lease.bytes() < needed {
            return Err(crate::budget::exhausted());
        }
        Ok(pending.lease.split(needed))
    }
    pub(super) fn restore(&self, lease: crate::budget::MemoryLease) {
        self.pending.lock().lease.merge(lease);
    }
}

impl Drop for Projection {
    fn drop(&mut self) {
        let mut pending = self.pending.lock();
        pending.count -= 1;
        pending.edits -= self.edits;
        pending.bytes -= self.bytes;
        if pending.count == 0 {
            let _ = pending.lease.resize(0);
        }
    }
}

pub(super) struct OverlayWal {
    ring: Arc<RingWal>,
    pub(super) pending: Arc<parking_lot::Mutex<Pending>>,
    ring_last_seq: u64,
    pending_sync: bool,
    frame: RingFrameBuf,
    #[cfg(any(test, feature = "test-fast-sync"))]
    fail_next_checkpoint: bool,
}

impl OverlayWal {
    #[cfg(any(test, feature = "test-fast-sync"))]
    pub(super) fn ring_capacity(&self) -> u64 {
        self.ring.data_capacity()
    }

    #[cfg(any(test, feature = "test-fast-sync"))]
    pub(super) fn ring_used_bytes(&self) -> u64 {
        self.ring.used_bytes()
    }

    pub(super) fn needs_ring_flush(&self, body_len: usize, credit: u64) -> bool {
        let Ok(padded) = RingWal::padded_frame_len(OP_COUNT_BYTES.saturating_add(body_len)) else {
            return true;
        };
        let pending = self.pending.lock();
        !self
            .ring
            .accommodates(padded, pending.bytes.saturating_sub(credit))
    }

    pub(super) fn try_reserve(
        &self,
        body_len: usize,
        edits: usize,
        live: usize,
    ) -> Result<Option<Projection>> {
        let frame = RingWal::padded_frame_len(
            OP_COUNT_BYTES
                .checked_add(body_len)
                .ok_or_else(crate::budget::exhausted)?,
        )?;
        let bytes = frame.saturating_mul(2) - PAGE_BYTES as u64;
        let mut pending = self.pending.lock();
        let next = pending.bytes.saturating_add(bytes);
        if !self.ring.accommodates(0, next) {
            return Ok(None);
        }
        let total = pending
            .edits
            .checked_add(edits)
            .ok_or_else(crate::budget::exhausted)?;
        let count = pending.count + 1;
        pending.resize(live, total, count)?;
        pending.count = count;
        pending.bytes = next;
        pending.edits = total;
        Ok(Some(Projection {
            journal_backed: false,
            pending: self.pending.clone(),
            bytes,
            edits,
        }))
    }

    pub(super) fn open_and_replay_each<F>(
        container: &Arc<BlockContainer>,
        budget: &crate::budget::Budget,
        on_op: F,
    ) -> Result<Self>
    where
        F: FnMut(&[u8], Option<&[u8]>) -> Result<()>,
    {
        let ring = Arc::clone(container.ring_wal(RingLane::OverlayWal));
        let ring_last_seq = overlay_wal_ring::replay_ring_each(&ring, on_op)?;
        Ok(Self {
            pending_sync: ring_last_seq > ring.checkpoint_seq(),
            ring,
            pending: Arc::new(parking_lot::Mutex::new(Pending {
                bytes: 0,
                edits: 0,
                count: 0,
                lease: budget.reserve(0, crate::budget::Class::General)?,
            })),
            ring_last_seq,
            frame: RingFrameBuf::default(),
            #[cfg(any(test, feature = "test-fast-sync"))]
            fail_next_checkpoint: false,
        })
    }

    pub(super) fn append_batch(
        &mut self,
        ops: &[KvOp<'_>],
        deferred: bool,
    ) -> std::result::Result<(), KvCommitFailure> {
        let mut body_len = 0usize;
        for &op in ops {
            let op_bytes = wal_op_bytes(op).ok_or_else(|| {
                KvCommitFailure::RejectedBeforeDurability(Error::InvalidArgument(
                    "delta overlay WAL batch exceeds frame limit".into(),
                ))
            })?;
            body_len = body_len.checked_add(op_bytes).ok_or_else(|| {
                KvCommitFailure::RejectedBeforeDurability(Error::InvalidArgument(
                    "delta overlay WAL batch exceeds frame limit".into(),
                ))
            })?;
        }
        self.append_batch_iter(ops.iter().copied(), ops.len(), body_len, deferred)
    }

    pub(super) fn append_batch_iter<'a, I>(
        &mut self,
        ops: I,
        op_len: usize,
        body_len: usize,
        deferred: bool,
    ) -> std::result::Result<(), KvCommitFailure>
    where
        I: IntoIterator<Item = KvOp<'a>>,
    {
        let reject = |msg: &'static str| {
            KvCommitFailure::RejectedBeforeDurability(Error::InvalidArgument(msg.into()))
        };
        let payload_len = OP_COUNT_BYTES
            .checked_add(body_len)
            .filter(|&len| len <= self.ring.max_payload_len())
            .ok_or_else(|| reject("delta overlay WAL batch exceeds formatted lane capacity"))?;
        let op_count =
            u32::try_from(op_len).map_err(|_| reject("overlay batch op count overflow"))?;
        let payload = self
            .frame
            .prepare(payload_len)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        overlay_wal_ring::encode_ring_ops(payload, ops, op_count)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        let seq = self
            .ring
            .append(&mut self.frame, deferred)
            .map_err(|error| {
                if matches!(error, Error::OutcomeUnknown(_)) {
                    KvCommitFailure::MayBeDurable(error)
                } else {
                    KvCommitFailure::RejectedBeforeDurability(error)
                }
            })?;
        self.pending_sync = deferred;
        self.ring_last_seq = seq;
        Ok(())
    }

    #[cfg(any(test, feature = "test-fast-sync"))]
    pub(super) fn inject_next_checkpoint_failure(&mut self) {
        self.fail_next_checkpoint = true;
    }

    #[cfg(any(test, feature = "test-fast-sync"))]
    pub(super) fn inject_next_sync_failure_after_write(&self) {
        self.ring.inject_next_sync_failure_after_write();
    }

    pub(super) fn pending_target(&self) -> Option<(Arc<RingWal>, u64)> {
        self.pending_sync
            .then(|| (self.ring.clone(), self.ring_last_seq))
    }
    pub(super) fn synced_through(&mut self, seq: u64) {
        if self.ring_last_seq == seq {
            self.pending_sync = false;
        }
    }
    pub(super) fn sync_pending(&mut self) -> Result<()> {
        if self.pending_sync {
            self.ring.sync_frames()?;
            self.pending_sync = false;
        }
        Ok(())
    }

    pub(super) fn checkpoint(&mut self) -> Result<()> {
        self.sync_pending()?;
        let through = self.ring_last_seq;
        #[cfg(any(test, feature = "test-fast-sync"))]
        if std::mem::take(&mut self.fail_next_checkpoint) {
            return Err(Error::Io(std::io::Error::other(
                "injected overlay WAL checkpoint failure",
            )));
        }
        self.frame.release_above(RETAINED_FRAME_BYTES);
        if through > self.ring.checkpoint_seq() {
            self.ring.checkpoint(through, None)?;
        }
        Ok(())
    }
}

fn validate_wal_ops(body: &[u8], op_count: usize) -> Result<()> {
    let mut cursor = ByteCursor::new(body);
    for _ in 0..op_count {
        let kind = cursor.read_u8()?;
        let key_len = cursor.read_u32_le()? as usize;
        if key_len > tree::MAX_KEY_BYTES {
            return Err(Error::Corruption("overlay WAL key exceeds limit".into()));
        }
        let _ = cursor.read_slice(key_len)?;
        match kind {
            0 => {}
            1 => {
                let val_len = cursor.read_u32_le()? as usize;
                if val_len > tree::MAX_VALUE_BYTES {
                    return Err(Error::Corruption("overlay WAL value exceeds limit".into()));
                }
                let _ = cursor.read_slice(val_len)?;
            }
            _ => return Err(Error::Corruption("invalid overlay WAL op tag".into())),
        }
    }
    cursor.finish()?;
    Ok(())
}

pub(super) fn decode_wal_ops_each<F>(body: &[u8], op_count: usize, mut on_op: F) -> Result<()>
where
    F: FnMut(&[u8], Option<&[u8]>) -> Result<()>,
{
    validate_wal_ops(body, op_count)?;
    let mut cursor = ByteCursor::new(body);
    for _ in 0..op_count {
        let kind = cursor.read_u8()?;
        let key_len = cursor.read_u32_le()? as usize;
        let key = cursor.read_slice(key_len)?;
        let value = match kind {
            0 => None,
            1 => {
                let val_len = cursor.read_u32_le()? as usize;
                Some(cursor.read_slice(val_len)?)
            }
            _ => return Err(Error::Corruption("invalid overlay WAL op tag".into())),
        };
        on_op(key, value)?;
    }
    cursor.finish()?;
    Ok(())
}
