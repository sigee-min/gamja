//! Single-record append staging and fused/unfused group-commit batch publication for journal shards.

mod publish;

use super::{
    Append, BUFFER_CHARGE, MAX_MUTATION_BYTES, PublishedRecord, SLOTS, Shard, ZERO_PAGE, approval,
    format::{Cursor, HEADER, Identity},
};
use crate::{
    Error, PAGE_BYTES, Result,
    device::{JournalPhase, frame_io as frames},
    transaction::Kind,
};
use publish::{BatchPlan, FusedPublish};
use std::sync::atomic::Ordering;

impl Shard {
    /// Capacity sentinel: the shard journal ring is full until a checkpoint frees slots.
    pub const NEEDS_CHECKPOINT: &'static str = "shard journal needs a checkpoint";

    fn needs_checkpoint() -> Error {
        Error::ResourceExhausted(Self::NEEDS_CHECKPOINT.into())
    }

    pub(in crate::journal) fn free_slots(&self) -> Result<usize> {
        let state = self.state()?;
        let occupied = state
            .committed
            .sequence
            .checked_sub(state.checkpointed.sequence)
            .ok_or_else(|| {
                Error::corruption("shard checkpoint sequence exceeds committed sequence")
            })?;
        Ok(SLOTS.saturating_sub(occupied) as usize)
    }

    pub(in crate::journal) fn has_payload_room(
        &self,
        sizes: impl Iterator<Item = usize>,
    ) -> Result<bool> {
        let tail = self.state()?.committed.tail;
        Ok(self.io.segments.has_room(tail, sizes))
    }

    /// Stage a leased payload. Dropping the handle before publish leaves no visible decision.
    pub fn append(&self, payload: &[u8]) -> Result<Append<'_>> {
        self.append_parts(&[], payload)
    }

    /// Stage a bounded descriptor and caller-owned bytes without joining buffers.
    pub fn append_parts(&self, descriptor: &[u8], payload: &[u8]) -> Result<Append<'_>> {
        self.append_frames(descriptor, std::iter::once(payload))
    }

    /// Stage independently encoded frames, borrowing their existing byte reservations.
    pub fn append_frames<'a>(
        &self,
        descriptor: &'a [u8],
        frames: impl Iterator<Item = &'a [u8]> + Clone,
    ) -> Result<Append<'_>> {
        let bytes = self.checked_frame_bytes(descriptor, frames.clone())?;
        self.append_parts_checked(std::iter::once(descriptor).chain(frames), bytes as u64)
    }

    fn checked_frame_bytes<'a>(
        &self,
        descriptor: &[u8],
        mut frames: impl Iterator<Item = &'a [u8]>,
    ) -> Result<usize> {
        let payload = frames.try_fold(0usize, |sum, frame| sum.checked_add(frame.len()));
        match payload {
            Some(bytes)
                if descriptor.len() <= 32 * 1024
                    && bytes <= self.store.limits().max_transfer_bytes =>
            {
                bytes
                    .checked_add(descriptor.len())
                    .ok_or(Error::InvalidArgument(
                        "journal payload size overflow".into(),
                    ))
            }
            _ => Err(Error::InvalidArgument(
                "payload outside the existing transfer limit".into(),
            )),
        }
    }

    pub(super) fn append_parts_checked<'a>(
        &self,
        parts: impl Iterator<Item = &'a [u8]> + Clone,
        bytes: u64,
    ) -> Result<Append<'_>> {
        let memory = self.store.reserve_memory(BUFFER_CHARGE)?;
        let reply_memory = self
            .store
            .reserve_memory(MAX_MUTATION_BYTES + std::mem::size_of::<PublishedRecord>())?;
        let mut hash = blake3::Hasher::new();
        for frame in parts.clone() {
            hash.update(frame);
        }
        let hash = *hash.finalize().as_bytes();
        // Only ordered append work needs a node slot.
        let permit = self.store.admit(Kind::Journal)?;
        let writer = self.lock_writer()?;
        let cursor = {
            let state = self.state()?;
            if state.committed.sequence - state.checkpointed.sequence >= SLOTS {
                return Err(Self::needs_checkpoint());
            }
            state.committed
        };
        cursor.sequence.checked_add(1).ok_or_else(|| {
            Error::ResourceExhausted("shard publication sequence exhausted".into())
        })?;
        let offset = self.io.segments.next_position(cursor.tail, bytes)?;
        let padded = bytes
            .checked_next_multiple_of(HEADER)
            .ok_or_else(|| Error::ResourceExhausted("shard payload capacity exhausted".into()))?;
        if offset
            .checked_add(padded)
            .is_none_or(|end| !Identity::fits(end))
        {
            return Err(Error::ResourceExhausted(
                "shard payload capacity exhausted".into(),
            ));
        }
        let write = (|| {
            if bytes == 0 {
                return Ok(None);
            }
            let segment = self.io.segments.append_file(offset)?;
            let at = self.io.segments.file_offset(offset);
            let pad = (padded - bytes) as usize;
            frames::write(
                &segment,
                at,
                parts.chain(std::iter::once(&ZERO_PAGE[..pad])),
            )?;
            Ok::<_, Error>(Some(segment))
        })();
        let segment = write.inspect_err(|_| self.sync.fenced.store(true, Ordering::Release))?;
        Ok(Append {
            shard: self,
            cursor,
            _writer: writer,
            offset,
            segment,
            bytes,
            hash,
            reply_memory,
            _permit: permit,
            _memory: memory,
        })
    }

    /// Stage 1..=MAX_BATCH payloads contiguously (4 KiB-aligned), execute one payload barrier
    /// per touched segment (zero if all payloads are empty), stamp decisions, then write all
    /// proofs contiguously with exactly ONE proof durability barrier.
    pub(in crate::journal) fn publish_batch(
        &self,
        items: &mut [approval::BatchRecord<'_>],
        stamp: impl FnOnce(&mut [approval::BatchRecord<'_>]) -> Result<()>,
    ) -> Result<Vec<PublishedRecord>> {
        let count = items.len();
        if count == 0 || count > approval::MAX_BATCH {
            return Err(Error::InvalidArgument(
                "shard publication batch outside bound".into(),
            ));
        }

        // Validate bounds and hash payloads BEFORE acquiring the node journal permit.
        let mut sizes = [0u64; approval::MAX_BATCH];
        let mut hashes = [[0u8; 32]; approval::MAX_BATCH];
        for (idx, item) in items.iter().enumerate() {
            if item.encoded.is_empty() || item.encoded.len() > MAX_MUTATION_BYTES {
                return Err(Error::InvalidArgument(
                    "publication mutation outside page bound".into(),
                ));
            }
            let bytes =
                self.checked_frame_bytes(item.descriptor, std::iter::once(item.payload))? as u64;
            let mut hasher = blake3::Hasher::new();
            if !item.descriptor.is_empty() {
                hasher.update(item.descriptor);
            }
            if !item.payload.is_empty() {
                hasher.update(item.payload);
            }
            sizes[idx] = bytes;
            hashes[idx] = *hasher.finalize().as_bytes();
        }

        let _stage_memory = self
            .store
            .reserve_memory(BUFFER_CHARGE + count * PAGE_BYTES)?;
        let mut reply_memories = [const { None }; approval::MAX_BATCH];
        for (slot, item) in reply_memories[..count].iter_mut().zip(items.iter()) {
            *slot = Some(
                self.store
                    .reserve_memory(item.encoded.len() + std::mem::size_of::<PublishedRecord>())?,
            );
        }

        let _permit = self.store.admit(Kind::Journal)?;
        let _writer = self.lock_writer()?;
        let cursor = {
            let state = self.state()?;
            let occupied = state.committed.sequence - state.checkpointed.sequence;
            if occupied + count as u64 > SLOTS {
                return Err(Self::needs_checkpoint());
            }
            state.committed
        };
        cursor.sequence.checked_add(count as u64).ok_or_else(|| {
            Error::ResourceExhausted("shard publication sequence exhausted".into())
        })?;

        let mut planned = [(0u64, 0u64); approval::MAX_BATCH];
        let mut running_tail = cursor.tail;
        for idx in 0..count {
            let bytes = sizes[idx];
            let offset = self.io.segments.next_position(running_tail, bytes)?;
            let padded = bytes.checked_next_multiple_of(HEADER).ok_or_else(|| {
                Error::ResourceExhausted("shard payload capacity exhausted".into())
            })?;
            let end = offset.checked_add(padded).ok_or_else(|| {
                Error::ResourceExhausted("shard payload capacity exhausted".into())
            })?;
            if !Identity::fits(end) {
                return Err(Error::ResourceExhausted(
                    "shard payload capacity exhausted".into(),
                ));
            }
            planned[idx] = (offset, padded);
            running_tail = end;
        }

        // Collect indices of non-empty payloads; consecutive items on the same segment are
        // contiguous and 4 KiB-aligned on disk.
        let mut non_empty = [0usize; approval::MAX_BATCH];
        let mut non_empty_len = 0usize;
        for (idx, &bytes) in sizes[..count].iter().enumerate() {
            if bytes != 0 {
                non_empty[non_empty_len] = idx;
                non_empty_len += 1;
            }
        }

        let plan = BatchPlan {
            cursor,
            sizes,
            hashes,
            planned,
            non_empty,
            non_empty_len,
        };
        let single_segment = non_empty_len > 0 && {
            let first_off = planned[non_empty[0]].0;
            non_empty[1..non_empty_len].iter().all(|&idx| {
                self.io
                    .segments
                    .same_backing_slice(first_off, planned[idx].0)
            })
        };
        let (published, running_cut) = if single_segment {
            match self.try_publish_fused(items, &plan, stamp, &mut reply_memories)? {
                FusedPublish::Applied(result) => result,
                FusedPublish::Fallback(stamp) => {
                    self.publish_unfused(items, &plan, stamp, &mut reply_memories)?
                }
            }
        } else {
            self.publish_unfused(items, &plan, stamp, &mut reply_memories)?
        };

        let mut state = self.state().map_err(|error| {
            self.sync.fenced.store(true, Ordering::Release);
            Error::OutcomeUnknown(format!("shard publication reached storage: {error}").into())
        })?;
        state.committed = running_cut;
        self.io.segments.publish(state.committed.tail);
        drop(state);

        Ok(published)
    }
}

impl Append<'_> {
    pub fn payload_bytes(&self) -> u64 {
        self.bytes
    }

    /// First stabilize payload, then publish two independently checksummed copies.
    /// A returned record can be acknowledged without COW materialization.
    pub fn publish(mut self, mutation: &[u8]) -> Result<PublishedRecord> {
        self.shard.healthy()?;
        if mutation.is_empty() || mutation.len() > MAX_MUTATION_BYTES {
            return Err(Error::InvalidArgument(
                "publication mutation outside page bound".into(),
            ));
        }
        self.reply_memory
            .resize(mutation.len() + std::mem::size_of::<PublishedRecord>())?;
        if let Some(file) = self.segment.as_ref() {
            if let Err(e) = file.observe_journal_phase(JournalPhase::Payload, || file.sync_data()) {
                self.shard.sync.fenced.store(true, Ordering::Release);
                return Err(e.into());
            }
            self.shard.barriers.payload.fetch_add(1, Ordering::Relaxed);
        }
        self.shard.healthy()?;
        let sequence = self.cursor.sequence + 1;
        let mut record = super::RecordData {
            incarnation: self.shard.identity.incarnation,
            offset: self.offset,
            bytes: self.bytes,
            payload_hash: self.hash,
            mutation: std::borrow::Cow::Borrowed(mutation),
            batch_start: sequence,
            batch_len: 1,
            cut: Cursor::EMPTY,
        };
        record.cut = self.shard.advance(self.cursor, record.extent())?;
        if let Err(e) = self
            .shard
            .write_approval_batch(std::slice::from_ref(&record))
        {
            self.shard.sync.fenced.store(true, Ordering::Release);
            return Err(Error::OutcomeUnknown(
                format!("shard publication may have reached storage: {e}").into(),
            ));
        }
        let mut state = self.shard.state().map_err(|error| {
            self.shard.sync.fenced.store(true, Ordering::Release);
            Error::OutcomeUnknown(format!("shard publication reached storage: {error}").into())
        })?;
        state.committed = record.cut;
        self.shard.io.segments.publish(state.committed.tail);
        drop(state);
        Ok(PublishedRecord {
            record: record.into_owned(),
            _memory: self.reply_memory,
        })
    }
}
