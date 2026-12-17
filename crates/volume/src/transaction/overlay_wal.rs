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
    match op {
        KvOp::Put(key, value) => 1usize
            .checked_add(4)?
            .checked_add(key.len())?
            .checked_add(4)?
            .checked_add(value.len()),
        KvOp::Delete(key) => 1usize.checked_add(4)?.checked_add(key.len()),
    }
}

pub(super) struct OverlayWal {
    ring: Arc<RingWal>,
    ring_last_seq: u64,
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

    pub(super) fn needs_ring_flush(&self, body_len: usize) -> bool {
        let Some(padded) = OP_COUNT_BYTES
            .checked_add(body_len)
            .and_then(|payload| RingWal::padded_frame_len(payload).ok())
        else {
            return true;
        };
        self.ring
            .used_bytes()
            .saturating_add(padded)
            .saturating_add(PAGE_BYTES as u64)
            >= self.ring.data_capacity()
    }

    pub(super) fn open_and_replay_each<F>(container: &Arc<BlockContainer>, on_op: F) -> Result<Self>
    where
        F: FnMut(&[u8], Option<&[u8]>) -> Result<()>,
    {
        let ring = Arc::clone(container.ring_wal(RingLane::OverlayWal));
        let ring_last_seq = overlay_wal_ring::replay_ring_each(&ring, on_op)?;
        Ok(Self {
            ring,
            ring_last_seq,
            frame: RingFrameBuf::default(),
            #[cfg(any(test, feature = "test-fast-sync"))]
            fail_next_checkpoint: false,
        })
    }

    pub(super) fn append_batch(
        &mut self,
        ops: &[KvOp<'_>],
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
        self.append_batch_iter(ops.iter().copied(), ops.len(), body_len)
    }

    pub(super) fn append_batch_iter<'a, I>(
        &mut self,
        ops: I,
        op_len: usize,
        body_len: usize,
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
            .append_prepared(&mut self.frame)
            .map_err(|error| {
                if matches!(error, Error::OutcomeUnknown(_)) {
                    KvCommitFailure::MayBeDurable(error)
                } else {
                    KvCommitFailure::RejectedBeforeDurability(error)
                }
            })?;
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

    pub(super) fn checkpoint(&mut self) -> Result<()> {
        #[cfg(any(test, feature = "test-fast-sync"))]
        if std::mem::take(&mut self.fail_next_checkpoint) {
            return Err(Error::Io(std::io::Error::other(
                "injected overlay WAL checkpoint failure",
            )));
        }
        self.frame.release_above(RETAINED_FRAME_BYTES);
        if self.ring_last_seq > self.ring.checkpoint_seq() {
            self.ring.checkpoint(self.ring_last_seq, None)?;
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

