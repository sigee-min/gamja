//! Tier 1 `ReplicatedBatch` binary wire codecs and streaming `BatchRequestReader` / `read_batch_body`.

use super::{
    BATCH_BODY_HEADER_BYTES, CMD_REPLICATE_BATCH, ENTRY_META_HEADER_BYTES,
    ENTRY_PAYLOAD_HEADER_BYTES, REPLICATE_PREFIX_BYTES, REQUEST_HEADER_BYTES,
    encode_request_header,
};
use crate::server::MemoryReserve;
use bytes::Bytes;
use contracts::replication::{
    AuthorityTerm, MAX_BATCH_BYTES, MAX_BATCH_ENTRIES, MAX_ENTRY_BYTES, ReplicaGroupId, ReplicaId,
    ReplicatedBatch, ReplicatedEntry,
};
use model::{
    ChunkId, Error, Result,
    binary::{ByteCursor, checked_u16_len, checked_u32_len},
};
use std::{
    io::{self, Read, Write},
    sync::Arc,
};

pub(crate) fn encode_batch_body_header(
    batch: &ReplicatedBatch,
) -> Result<[u8; BATCH_BODY_HEADER_BYTES]> {
    let entry_count = checked_u16_len(batch.entries.len(), "replicated batch entry count")?;
    let mut buf = [0u8; BATCH_BODY_HEADER_BYTES];
    buf[..16].copy_from_slice(&batch.group.0);
    buf[16..24].copy_from_slice(&batch.term.0.to_le_bytes());
    buf[24..40].copy_from_slice(&batch.leader.0);
    buf[40..48].copy_from_slice(&batch.prev_order.to_le_bytes());
    buf[48..56].copy_from_slice(&batch.prev_term.0.to_le_bytes());
    buf[56..64].copy_from_slice(&batch.entry_term.0.to_le_bytes());
    buf[64..72].copy_from_slice(&batch.leader_commit.to_le_bytes());
    buf[72..74].copy_from_slice(&entry_count.to_le_bytes());
    Ok(buf)
}

fn encode_entry_meta_header(entry: &ReplicatedEntry) -> Result<[u8; ENTRY_META_HEADER_BYTES]> {
    let mutation_len = checked_u32_len(entry.mutation.len(), "replicated entry mutation length")?;
    let mut buf = [0u8; ENTRY_META_HEADER_BYTES];
    buf[..4].copy_from_slice(&entry.shard_id.to_le_bytes());
    buf[4..12].copy_from_slice(&entry.order.to_le_bytes());
    buf[12..20].copy_from_slice(&entry.epoch.to_le_bytes());
    buf[20..36].copy_from_slice(&entry.origin_incarnation);
    buf[36..44].copy_from_slice(&entry.origin_sequence.to_le_bytes());
    buf[44..48].copy_from_slice(&mutation_len.to_le_bytes());
    Ok(buf)
}

fn encode_entry_payload_header(entry: &ReplicatedEntry) -> [u8; ENTRY_PAYLOAD_HEADER_BYTES] {
    let mut buf = [0u8; ENTRY_PAYLOAD_HEADER_BYTES];
    buf[..8].copy_from_slice(&(entry.payload.len() as u64).to_le_bytes());
    buf[8..40].copy_from_slice(&entry.payload_hash.0);
    buf
}

pub(crate) fn batch_body_wire_len(batch: &ReplicatedBatch) -> Result<u64> {
    let mut len = BATCH_BODY_HEADER_BYTES as u64;
    for entry in &batch.entries {
        let entry_len = (ENTRY_META_HEADER_BYTES + ENTRY_PAYLOAD_HEADER_BYTES) as u64;
        len = len
            .checked_add(entry_len)
            .and_then(|n| n.checked_add(entry.mutation.len() as u64))
            .and_then(|n| n.checked_add(entry.payload.len() as u64))
            .ok_or(Error::InvalidArgument(
                "replicated batch wire length overflow".into(),
            ))?;
    }
    Ok(len)
}

pub(crate) fn write_batch_body(batch: &ReplicatedBatch, output: &mut dyn Write) -> Result<()> {
    output.write_all(&encode_batch_body_header(batch)?)?;
    for entry in &batch.entries {
        output.write_all(&encode_entry_meta_header(entry)?)?;
        output.write_all(&entry.mutation)?;
        output.write_all(&encode_entry_payload_header(entry))?;
        output.write_all(&entry.payload)?;
    }
    Ok(())
}

/// Zero-copy streaming `Read` adapter for `ReplicateBatch` HTTP uploads.
pub(crate) struct BatchRequestReader<'a> {
    batch: &'a ReplicatedBatch,
    prefix: [u8; REPLICATE_PREFIX_BYTES],
    stage: BatchReadStage,
    offset: usize,
    scratch_meta: [u8; ENTRY_META_HEADER_BYTES],
    scratch_payload: [u8; ENTRY_PAYLOAD_HEADER_BYTES],
}

#[derive(Clone, Copy)]
enum BatchReadStage {
    Prefix,
    EntryMeta(usize),
    EntryMutation(usize),
    EntryPayloadHeader(usize),
    EntryPayload(usize),
    Done,
}

impl<'a> BatchRequestReader<'a> {
    pub(crate) fn new(batch: &'a ReplicatedBatch) -> Result<(Self, usize)> {
        batch.validate()?;
        let body_len = batch_body_wire_len(batch)?;
        let total = usize::try_from(REQUEST_HEADER_BYTES as u64 + body_len)
            .map_err(|_| Error::InvalidArgument("replicated batch exceeds address space".into()))?;
        let mut prefix = [0u8; REPLICATE_PREFIX_BYTES];
        prefix[..REQUEST_HEADER_BYTES].copy_from_slice(&encode_request_header(CMD_REPLICATE_BATCH));
        prefix[REQUEST_HEADER_BYTES..].copy_from_slice(&encode_batch_body_header(batch)?);
        Ok((
            Self {
                batch,
                prefix,
                stage: BatchReadStage::Prefix,
                offset: 0,
                scratch_meta: [0u8; ENTRY_META_HEADER_BYTES],
                scratch_payload: [0u8; ENTRY_PAYLOAD_HEADER_BYTES],
            },
            total,
        ))
    }

    fn current_slice(&self) -> &[u8] {
        match self.stage {
            BatchReadStage::Prefix => &self.prefix[self.offset..],
            BatchReadStage::EntryMeta(_) => &self.scratch_meta[self.offset..],
            BatchReadStage::EntryMutation(i) => &self.batch.entries[i].mutation[self.offset..],
            BatchReadStage::EntryPayloadHeader(_) => &self.scratch_payload[self.offset..],
            BatchReadStage::EntryPayload(i) => &self.batch.entries[i].payload[self.offset..],
            BatchReadStage::Done => &[],
        }
    }

    fn advance_stage(&mut self) -> io::Result<()> {
        self.offset = 0;
        self.stage = match self.stage {
            BatchReadStage::Prefix => {
                if self.batch.entries.is_empty() {
                    BatchReadStage::Done
                } else {
                    self.scratch_meta = encode_entry_meta_header(&self.batch.entries[0])
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
                    BatchReadStage::EntryMeta(0)
                }
            }
            BatchReadStage::EntryMeta(i) => BatchReadStage::EntryMutation(i),
            BatchReadStage::EntryMutation(i) => {
                self.scratch_payload = encode_entry_payload_header(&self.batch.entries[i]);
                BatchReadStage::EntryPayloadHeader(i)
            }
            BatchReadStage::EntryPayloadHeader(i) => BatchReadStage::EntryPayload(i),
            BatchReadStage::EntryPayload(i) => {
                let next = i + 1;
                if next < self.batch.entries.len() {
                    self.scratch_meta = encode_entry_meta_header(&self.batch.entries[next])
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
                    BatchReadStage::EntryMeta(next)
                } else {
                    BatchReadStage::Done
                }
            }
            BatchReadStage::Done => BatchReadStage::Done,
        };
        Ok(())
    }
}

impl Read for BatchRequestReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut written = 0;
        while written < buf.len() {
            let slice = self.current_slice();
            if slice.is_empty() {
                if matches!(self.stage, BatchReadStage::Done) {
                    break;
                }
                self.advance_stage()?;
                continue;
            }
            let n = slice.len().min(buf.len() - written);
            buf[written..written + n].copy_from_slice(&slice[..n]);
            self.offset += n;
            written += n;
            if self.current_slice().is_empty() {
                self.advance_stage()?;
            }
        }
        Ok(written)
    }
}

/// Stream-decode one `ReplicatedBatch` body while enforcing `max_payload_bytes`,
/// reserving memory via `memory_reserve` BEFORE every allocation, and verifying
/// every entry's BLAKE3 digest and full batch invariants.
pub(crate) fn read_batch_body(
    input: &mut dyn Read,
    max_payload_bytes: u64,
    memory_reserve: Option<&Arc<MemoryReserve>>,
    leases: &mut Vec<Box<dyn Send + Sync>>,
) -> Result<ReplicatedBatch> {
    let mut header = [0u8; BATCH_BODY_HEADER_BYTES];
    input.read_exact(&mut header)?;
    let mut cur = ByteCursor::new(&header);
    let group = ReplicaGroupId(cur.read_bytes()?);
    let term = AuthorityTerm(cur.read_u64_le()?);
    let leader = ReplicaId(cur.read_bytes()?);
    let prev_order = cur.read_u64_le()?;
    let prev_term = AuthorityTerm(cur.read_u64_le()?);
    let entry_term = AuthorityTerm(cur.read_u64_le()?);
    let leader_commit = cur.read_u64_le()?;
    let entry_count = cur.read_u16_le()? as usize;

    group.validate()?;
    term.validate()?;
    leader.validate()?;
    if entry_count == 0 || entry_count > MAX_BATCH_ENTRIES {
        return Err(Error::InvalidArgument(
            "replicated batch entry count outside bound".into(),
        ));
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut total_payload = 0u64;
    for _ in 0..entry_count {
        let mut meta_buf = [0u8; ENTRY_META_HEADER_BYTES];
        input.read_exact(&mut meta_buf)?;
        let mut mcur = ByteCursor::new(&meta_buf);
        let shard_id = mcur.read_u32_le()?;
        let order = mcur.read_u64_le()?;
        let epoch = mcur.read_u64_le()?;
        let origin_incarnation: [u8; 16] = mcur.read_bytes()?;
        let origin_sequence = mcur.read_u64_le()?;
        let mut_len = mcur.read_u32_le()? as usize;
        if mut_len == 0 || mut_len > MAX_ENTRY_BYTES {
            return Err(Error::InvalidArgument(
                "replicated entry mutation length outside bound".into(),
            ));
        }
        if let Some(reserve) = memory_reserve {
            leases.push(reserve(mut_len)?);
        }
        let mut mutation = vec![0u8; mut_len];
        input.read_exact(&mut mutation)?;

        let mut pay_buf = [0u8; ENTRY_PAYLOAD_HEADER_BYTES];
        input.read_exact(&mut pay_buf)?;
        let mut pcur = ByteCursor::new(&pay_buf);
        let payload_len = pcur.read_u64_le()?;
        let payload_hash = ChunkId(pcur.read_bytes()?);

        if payload_len > MAX_BATCH_BYTES as u64 {
            return Err(Error::ResourceExhausted(
                "replicated entry payload exceeds contract limit".into(),
            ));
        }
        let next_total = total_payload
            .checked_add(payload_len)
            .ok_or(Error::InvalidArgument(
                "replicated batch payload overflow".into(),
            ))?;
        if next_total > MAX_BATCH_BYTES as u64 {
            return Err(Error::ResourceExhausted(
                "replicated batch payload exceeds 8 MiB limit".into(),
            ));
        }
        if next_total > max_payload_bytes {
            return Err(Error::ResourceExhausted(
                "replicated batch exceeds RPC server stream limit".into(),
            ));
        }
        total_payload = next_total;

        let payload_len_usize = payload_len as usize;
        if payload_len_usize > 0
            && let Some(reserve) = memory_reserve
        {
            leases.push(reserve(payload_len_usize)?);
        }
        let mut payload = vec![0u8; payload_len_usize];
        if payload_len_usize > 0 {
            input.read_exact(&mut payload)?;
        }

        entries.push(ReplicatedEntry {
            shard_id,
            order,
            epoch,
            origin_incarnation,
            origin_sequence,
            mutation,
            payload: Bytes::from(payload),
            payload_hash,
        });
    }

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

