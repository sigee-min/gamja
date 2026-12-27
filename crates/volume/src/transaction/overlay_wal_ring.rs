//! Embedded `RingWal` backend adapter for [`super::overlay_wal::OverlayWal`].

use super::{delta_overlay::KvOp, overlay_wal::decode_wal_ops_each};
use crate::{Error, Result, block_container::RingWal};
use model::binary::{checked_u32_len, read_u32_le};

pub(super) fn replay_ring_each<F>(ring: &RingWal, mut on_op: F) -> Result<u64>
where
    F: FnMut(&[u8], Option<&[u8]>) -> Result<()>,
{
    let mut last_seq = ring.checkpoint_seq();
    ring.recover_overlay(|seq, payload| {
        if payload.len() < 4 {
            return Err(Error::Corruption(
                "truncated embedded overlay WAL frame".into(),
            ));
        }
        let op_count = read_u32_le(&payload[..4])? as usize;
        decode_wal_ops_each(&payload[4..], op_count, &mut on_op)?;
        last_seq = seq;
        Ok(())
    })?;
    Ok(last_seq)
}

/// Encode `ops` directly into the prepared ring frame payload `out` (exactly sized by the
/// caller from [`super::overlay_wal::wal_op_bytes`]); fails closed on any size or count mismatch.
pub(super) fn encode_ring_ops<'a, I>(out: &mut [u8], ops: I, op_count: u32) -> Result<()>
where
    I: IntoIterator<Item = KvOp<'a>>,
{
    let mut w = PayloadFill { out, pos: 0 };
    w.put(&op_count.to_le_bytes())?;
    let mut encoded = 0u32;
    for op in ops {
        encoded = encoded
            .checked_add(1)
            .ok_or_else(|| mismatch("overlay WAL op count overflow"))?;
        match op {
            KvOp::Put(key, value) => {
                let key_len = checked_u32_len(key.len(), "overlay_wal_key")?;
                let val_len = checked_u32_len(value.len(), "overlay_wal_value")?;
                w.put(&[1])?;
                w.put(&key_len.to_le_bytes())?;
                w.put(key)?;
                w.put(&val_len.to_le_bytes())?;
                w.put(value)?;
            }
            KvOp::Delete(key) => {
                let key_len = checked_u32_len(key.len(), "overlay_wal_key")?;
                w.put(&[0])?;
                w.put(&key_len.to_le_bytes())?;
                w.put(key)?;
            }
        }
    }
    if encoded != op_count || w.pos != w.out.len() {
        return Err(mismatch(
            "overlay WAL payload does not match its measured size",
        ));
    }
    Ok(())
}

fn mismatch(msg: &'static str) -> Error {
    Error::InvalidArgument(msg.into())
}

/// Bounds-checked sequential writer over the prepared frame payload slice.
struct PayloadFill<'b> {
    out: &'b mut [u8],
    pos: usize,
}

impl PayloadFill<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<()> {
        let end = self
            .pos
            .checked_add(bytes.len())
            .filter(|&end| end <= self.out.len())
            .ok_or_else(|| mismatch("overlay WAL payload exceeds its measured size"))?;
        self.out[self.pos..end].copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }
}
