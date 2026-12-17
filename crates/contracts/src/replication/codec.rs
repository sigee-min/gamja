//! Canonical deterministic binary codec for [`ReplicatedBatch`] frames.

use super::{
    AuthorityTerm, MAX_BATCH_BYTES, MAX_BATCH_ENTRIES, MAX_ENTRY_BYTES, ReplicaGroupId, ReplicaId,
    ReplicatedBatch, ReplicatedEntry,
};
use bytes::Bytes;
use model::{ChunkId, Error, Result, binary::ByteCursor};

/// End offsets for the canonical entry boundaries in a validated encoded batch.
pub fn entry_ends(batch: &ReplicatedBatch) -> impl Iterator<Item = usize> + '_ {
    batch.entries.iter().scan(76usize, |offset, entry| {
        *offset =
            offset.saturating_add(44 + 4 + entry.mutation.len() + 4 + 32 + entry.payload.len());
        Some(*offset)
    })
}

/// A validated batch and its exact encoded size, ready to encode after memory admission.
pub struct BatchEncoding<'a> {
    batch: &'a ReplicatedBatch,
    encoded_len: usize,
}

impl<'a> BatchEncoding<'a> {
    /// Validate and size the encoding without building an output buffer.
    pub fn new(batch: &'a ReplicatedBatch) -> Result<Self> {
        batch.validate()?;
        let encoded_len = entry_ends(batch)
            .last()
            .ok_or(Error::InvalidArgument("empty replicated batch".into()))?;
        Ok(Self { batch, encoded_len })
    }

    pub fn encoded_len(&self) -> usize {
        self.encoded_len
    }

    /// Allocate and fill the canonical body.
    pub fn encode(self) -> Vec<u8> {
        let batch = self.batch;
        // Batch validation bounds entry counts and field lengths below u32::MAX.
        let entry_count = batch.entries.len() as u32;
        let mut out = Vec::with_capacity(self.encoded_len);
        out.extend_from_slice(&batch.group.0);
        out.extend_from_slice(&batch.term.0.to_be_bytes());
        out.extend_from_slice(&batch.leader.0);
        out.extend_from_slice(&batch.prev_order.to_be_bytes());
        out.extend_from_slice(&batch.prev_term.0.to_be_bytes());
        out.extend_from_slice(&batch.entry_term.0.to_be_bytes());
        out.extend_from_slice(&batch.leader_commit.to_be_bytes());
        out.extend_from_slice(&entry_count.to_be_bytes());
        for entry in &batch.entries {
            let mut_len = entry.mutation.len() as u32;
            let payload_len = entry.payload.len() as u32;
            out.extend_from_slice(&entry.shard_id.to_be_bytes());
            out.extend_from_slice(&entry.order.to_be_bytes());
            out.extend_from_slice(&entry.epoch.to_be_bytes());
            out.extend_from_slice(&entry.origin_incarnation);
            out.extend_from_slice(&entry.origin_sequence.to_be_bytes());
            out.extend_from_slice(&mut_len.to_be_bytes());
            out.extend_from_slice(&entry.mutation);
            out.extend_from_slice(&payload_len.to_be_bytes());
            out.extend_from_slice(&entry.payload_hash.0);
            out.extend_from_slice(&entry.payload);
        }
        debug_assert_eq!(out.len(), self.encoded_len);
        out
    }
}

/// Encode one validated [`ReplicatedBatch`] into its deterministic big-endian binary representation.
pub fn encode_batch(batch: &ReplicatedBatch) -> Result<Vec<u8>> {
    Ok(BatchEncoding::new(batch)?.encode())
}

/// Decode and validate one [`ReplicatedBatch`] from its deterministic big-endian binary encoding.
///
/// Payloads are zero-copy slices of `bytes`: every decoded entry shares the caller's backing
/// allocation, so callers that verify a frame checksum first decode from those same bytes
/// without a second payload copy. The backing lives until the last payload slice is dropped.
pub fn decode_batch(bytes: Bytes) -> Result<ReplicatedBatch> {
    decode_batch_prefix(bytes, u64::MAX)
}

/// Decode a separately verified prefix ending exactly at the requested entry boundary.
/// The original header still declares the complete frame count.
pub fn decode_batch_prefix(bytes: Bytes, through: u64) -> Result<ReplicatedBatch> {
    let mut cursor = ByteCursor::new(bytes.as_ref());
    let group = ReplicaGroupId(cursor.read_bytes::<16>()?);
    let term = AuthorityTerm(cursor.read_u64_be()?);
    let leader = ReplicaId(cursor.read_bytes::<16>()?);
    let prev_order = cursor.read_u64_be()?;
    let prev_term = AuthorityTerm(cursor.read_u64_be()?);
    let entry_term = AuthorityTerm(cursor.read_u64_be()?);
    let leader_commit = cursor.read_u64_be()?;
    let count = cursor.read_u32_be()? as usize;
    if count == 0 || count > MAX_BATCH_ENTRIES || prev_order.checked_add(count as u64).is_none() {
        return Err(Error::Corruption(
            "replicated batch entry count invalid".into(),
        ));
    }
    let count =
        count.min(usize::try_from(through.saturating_sub(prev_order)).unwrap_or(usize::MAX));
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let shard_id = cursor.read_u32_be()?;
        let order = cursor.read_u64_be()?;
        let epoch = cursor.read_u64_be()?;
        let origin_incarnation = cursor.read_bytes::<16>()?;
        let origin_sequence = cursor.read_u64_be()?;
        let mut_len = cursor.read_u32_be()? as usize;
        if mut_len == 0 || mut_len > MAX_ENTRY_BYTES {
            return Err(Error::Corruption(
                "replicated entry mutation length invalid".into(),
            ));
        }
        let mutation = cursor.read_slice(mut_len)?.to_vec();
        let payload_len = cursor.read_u32_be()? as usize;
        if payload_len > MAX_BATCH_BYTES {
            return Err(Error::Corruption(
                "replicated entry payload length invalid".into(),
            ));
        }
        let payload_hash = ChunkId(cursor.read_bytes::<32>()?);
        let payload = bytes.slice_ref(cursor.read_slice(payload_len)?);
        entries.push(ReplicatedEntry {
            shard_id,
            order,
            epoch,
            origin_incarnation,
            origin_sequence,
            mutation,
            payload,
            payload_hash,
        });
    }
    cursor.finish()?;
    let batch = ReplicatedBatch {
        group,
        term,
        leader,
        prev_order,
        prev_term,
        entry_term,
        leader_commit,
        entries,
    };
    batch.validate()?;
    Ok(batch)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_batch() -> ReplicatedBatch {
        let p1 = Bytes::from_static(b"payload-one");
        let p2 = Bytes::from_static(b"payload-two");
        ReplicatedBatch {
            group: ReplicaGroupId([1; 16]),
            term: AuthorityTerm(2),
            leader: ReplicaId([3; 16]),
            prev_order: 10,
            prev_term: AuthorityTerm(2),
            entry_term: AuthorityTerm(2),
            leader_commit: 9,
            entries: vec![
                ReplicatedEntry {
                    shard_id: 0,
                    order: 11,
                    epoch: 2,
                    origin_incarnation: [4; 16],
                    origin_sequence: 11,
                    mutation: b"CTL1cmd1".to_vec(),
                    payload_hash: ChunkId::from_bytes(&p1),
                    payload: p1,
                },
                ReplicatedEntry {
                    shard_id: 3,
                    order: 12,
                    epoch: 2,
                    origin_incarnation: [4; 16],
                    origin_sequence: 12,
                    mutation: b"CTL1cmd2".to_vec(),
                    payload_hash: ChunkId::from_bytes(&p2),
                    payload: p2,
                },
            ],
        }
    }

    #[test]
    fn encode_decode_batch_roundtrip_and_fail_closed_checks() -> Result<()> {
        let batch = sample_batch();
        let encoded = encode_batch(&batch)?;
        let backing = Bytes::from(encoded.clone());
        let decoded = decode_batch(backing.clone())?;
        assert_eq!(decoded, batch);
        // Payloads are zero-copy views into the decoded backing buffer.
        let range = backing.as_ptr_range();
        for entry in &decoded.entries {
            let payload = entry.payload.as_ptr_range();
            assert!(range.start <= payload.start && payload.end <= range.end);
        }

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(matches!(
            decode_batch(Bytes::from(trailing)),
            Err(Error::Corruption(_))
        ));

        assert!(matches!(
            decode_batch(backing.slice(..backing.len() - 1)),
            Err(Error::Corruption(_))
        ));

        let mut bad_hash = encoded.clone();
        let last = bad_hash.len() - 1;
        bad_hash[last] ^= 0xFF;
        assert!(matches!(
            decode_batch(Bytes::from(bad_hash)),
            Err(Error::Corruption(_))
        ));

        assert!(matches!(
            decode_batch(Bytes::from_static(br#"{"group":"legacy"}"#)),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
