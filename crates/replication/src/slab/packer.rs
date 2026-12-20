//! Stage D (part 1): Byte-exact log-structured `64 KiB` stripe packer (`0` internal padding)
//! with deterministic per-replica `SlabId` namespacing (`SF-26`).
#![forbid(unsafe_code)]

use super::format::{
    ErasureProfile, SLAB_SHARD_ALIGN_BYTES, SLAB_STRIPE_ALIGN_BYTES, StripeHeader,
};
use contracts::{
    replication::ReplicaId,
    slab::{BasePtr, Codec, ContentId, ExtentPtr, SLAB_BYTES, SlabId},
};
use model::{Error, Result};
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};

/// Derive a deterministic non-zero 32-bit namespace prefix from `replica` so cluster nodes
/// generate cluster-wide disjoint `SlabId`s (`(prefix << 32) | local_seq`).
pub(super) fn replica_slab_prefix(replica: ReplicaId) -> u32 {
    let digest = blake3::hash(&replica.0);
    let b = digest.as_bytes();
    let raw = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    if raw == 0 { 1 } else { raw }
}

/// One encoded chunk buffered inside an open staging stripe prior to EC flush.
#[derive(Clone, Debug)]
pub struct StagedChunk {
    pub content_id: ContentId,
    pub codec: Codec,
    pub raw_len: u32,
    pub stored_len: u32,
    pub delta_base: Option<BasePtr>,
    pub stored_bytes: Vec<u8>,
    pub unique_idx: u32,
    pub refs: u32,
}

/// Finalized stripe payload ready for `crates/erasure` encoding and parallel shard append.
#[derive(Clone, Debug)]
pub struct PackedStripe {
    pub header: StripeHeader,
    /// Contiguous `padded_stripe_bytes = shard_bytes * k` payload (`payload_bytes` + tail align).
    pub stripe_bytes: Vec<u8>,
    /// Finalized `ExtentPtr`s at exact byte offsets `(slab_id, byte_offset, stored_len, ...)`.
    pub extents: Vec<ExtentPtr>,
    /// Parallel `(unique_idx, refs)` metadata for `O(1)` batch commit indexing (`C-4`).
    pub meta: Vec<(u32, u32)>,
}

/// Byte-exact log-structured packer packing variable-length chunks back-to-back into dense
/// `64 KiB` (`4 KiB`-shard-aligned) stripes inside append-only `64 MiB` slab segments.
pub struct StripePacker {
    replica_prefix: u32,
    next_local_seq: Arc<AtomicU32>,
    active_slab_id: SlabId,
    active_stripe_index: u32,
    active_logical_offset: u32,
    staging: Vec<u8>,
    staged_chunks: Vec<(u32, u32, ExtentPtr)>,
}

impl StripePacker {
    pub fn new(initial_slab_id: u64) -> Self {
        let prefix = (initial_slab_id >> 32) as u32;
        let first_seq = (initial_slab_id as u32).max(1);
        let next_local_seq = Arc::new(AtomicU32::new(first_seq.saturating_add(1)));
        Self {
            replica_prefix: prefix,
            next_local_seq,
            active_slab_id: SlabId(((prefix as u64) << 32) | u64::from(first_seq)),
            active_stripe_index: 0,
            active_logical_offset: 0,
            staging: Vec::with_capacity(SLAB_STRIPE_ALIGN_BYTES),
            staged_chunks: Vec::new(),
        }
    }

    pub(super) fn with_initial_slab(slab_id: SlabId, next_local_seq: Arc<AtomicU32>) -> Self {
        Self {
            replica_prefix: (slab_id.0 >> 32) as u32,
            next_local_seq,
            active_slab_id: slab_id,
            active_stripe_index: 0,
            active_logical_offset: 0,
            staging: Vec::with_capacity(SLAB_STRIPE_ALIGN_BYTES),
            staged_chunks: Vec::new(),
        }
    }

    pub(super) fn with_shared_seq(replica_prefix: u32, next_local_seq: Arc<AtomicU32>) -> Self {
        let first_seq = next_local_seq.fetch_add(1, Ordering::Relaxed).max(1);
        Self {
            replica_prefix,
            next_local_seq,
            active_slab_id: SlabId(((replica_prefix as u64) << 32) | u64::from(first_seq)),
            active_stripe_index: 0,
            active_logical_offset: 0,
            staging: Vec::with_capacity(SLAB_STRIPE_ALIGN_BYTES),
            staged_chunks: Vec::new(),
        }
    }

    pub const fn active_slab_id(&self) -> SlabId {
        self.active_slab_id
    }

    pub fn has_pending(&self) -> bool {
        !self.staged_chunks.is_empty()
    }

    pub fn staged_bytes(&self) -> usize {
        self.staging.len()
    }

    pub fn discard_pending(&mut self) {
        self.staging.clear();
        self.staged_chunks.clear();
    }

    /// Force rotation to a new `SlabId` (used on compaction/drain or topology change).
    pub fn rotate_slab(&mut self) -> SlabId {
        let seq = self.next_local_seq.fetch_add(1, Ordering::Relaxed).max(1);
        let next = SlabId(((self.replica_prefix as u64) << 32) | u64::from(seq));
        self.active_slab_id = next;
        self.active_stripe_index = 0;
        self.active_logical_offset = 0;
        next
    }

    /// Compute aligned stripe geometry (`shard_bytes`, `padded_stripe_bytes`) for `payload_len` and `k`.
    pub fn stripe_geometry(payload_len: usize, data_shards: usize) -> Result<(u32, u32)> {
        if payload_len == 0 || data_shards == 0 {
            return Err(Error::InvalidArgument(
                "stripe payload_len and data_shards must be nonzero".into(),
            ));
        }
        let shard_bytes = payload_len
            .div_ceil(data_shards)
            .next_multiple_of(SLAB_SHARD_ALIGN_BYTES);
        let padded_stripe_bytes = shard_bytes
            .checked_mul(data_shards)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| Error::InvalidArgument("stripe size overflow".into()))?;
        let shard_u32 = u32::try_from(shard_bytes)
            .map_err(|_| Error::InvalidArgument("shard_bytes overflow".into()))?;
        Ok((shard_u32, padded_stripe_bytes))
    }

    /// Stage one encoded chunk back-to-back (`0` internal padding).
    ///
    /// Returns `Some(PackedStripe)` if staging reached `>= 64 KiB` or adding the chunk would
    /// overflow the current `64 MiB` slab segment (automatically flushing prior staged bytes).
    pub fn push_chunk(
        &mut self,
        chunk: StagedChunk,
        profile: ErasureProfile,
    ) -> Result<Option<PackedStripe>> {
        if chunk.stored_bytes.len() != chunk.stored_len as usize {
            return Err(Error::InvalidArgument(
                "StagedChunk stored_len mismatch".into(),
            ));
        }
        let k = profile.data_shards();
        let projected_payload = self.staging.len().saturating_add(chunk.stored_bytes.len());
        let (_, projected_padded) = Self::stripe_geometry(projected_payload, k)?;

        // Flush existing staged chunks first if adding this chunk exceeds 64 MiB slab capacity.
        let mut flushed = None;
        if !self.staged_chunks.is_empty()
            && self
                .active_logical_offset
                .checked_add(projected_padded)
                .is_none_or(|end| end > SLAB_BYTES)
        {
            flushed = self.flush_with_profile(profile)?;
            self.rotate_slab();
        } else if self
            .active_logical_offset
            .checked_add(projected_padded)
            .is_none_or(|end| end > SLAB_BYTES)
        {
            self.rotate_slab();
        }

        let rel_offset = u32::try_from(self.staging.len())
            .map_err(|_| Error::InvalidArgument("staging offset overflow".into()))?;
        let ptr = ExtentPtr {
            content_id: chunk.content_id,
            slab_id: self.active_slab_id,
            byte_offset: self.active_logical_offset + rel_offset,
            stored_len: chunk.stored_len,
            raw_len: chunk.raw_len,
            codec: chunk.codec,
            delta_base: chunk.delta_base,
        };
        ptr.validate()?;
        self.staging.extend_from_slice(&chunk.stored_bytes);
        self.staged_chunks.push((chunk.unique_idx, chunk.refs, ptr));

        if self.staging.len() >= SLAB_STRIPE_ALIGN_BYTES && flushed.is_none() {
            flushed = self.flush_with_profile(profile)?;
        }
        Ok(flushed)
    }

    /// Flush all currently staged chunks into a `4 KiB`-shard-aligned [`PackedStripe`].
    pub fn flush_with_profile(&mut self, profile: ErasureProfile) -> Result<Option<PackedStripe>> {
        if self.staged_chunks.is_empty() {
            return Ok(None);
        }
        let payload_bytes = u32::try_from(self.staging.len())
            .map_err(|_| Error::InvalidArgument("stripe payload exceeds u32".into()))?;
        let (shard_bytes, padded_stripe_bytes) =
            Self::stripe_geometry(self.staging.len(), profile.data_shards())?;

        if self
            .active_logical_offset
            .checked_add(padded_stripe_bytes)
            .is_none_or(|end| end > SLAB_BYTES)
        {
            return Err(Error::ResourceExhausted(
                "flush exceeds active 64 MiB slab segment capacity".into(),
            ));
        }

        let mut stripe_bytes = std::mem::take(&mut self.staging);
        stripe_bytes.resize(padded_stripe_bytes as usize, 0);

        let header = StripeHeader {
            version: StripeHeader::VERSION,
            slab_id: self.active_slab_id,
            stripe_index: self.active_stripe_index,
            logical_offset: self.active_logical_offset,
            payload_bytes,
            padded_stripe_bytes,
            shard_bytes,
            profile,
        };
        header.validate()?;

        let staged = std::mem::take(&mut self.staged_chunks);
        let mut extents = Vec::with_capacity(staged.len());
        let mut meta = Vec::with_capacity(staged.len());
        for (unique_idx, refs, ptr) in staged {
            meta.push((unique_idx, refs));
            extents.push(ptr);
        }

        self.active_stripe_index = self.active_stripe_index.saturating_add(1);
        self.active_logical_offset = self
            .active_logical_offset
            .saturating_add(padded_stripe_bytes);
        if self.active_logical_offset >= SLAB_BYTES {
            self.rotate_slab();
        }

        Ok(Some(PackedStripe {
            header,
            stripe_bytes,
            extents,
            meta,
        }))
    }
}
