//! SPFresh posting list storage layout, incremental append/remove, and codec wrappers.

#![forbid(unsafe_code)]

mod access;
mod append;
mod remove;
#[cfg(test)]
mod tests;

pub use append::PostingListAppendScratch;

use super::{PostingListId, SpfreshConfig, VectorRecordId};
use crate::{DistanceMetric, QuantizerKind, RawEncoding, fastscan::FastScanBlock32};

/// Configuration and quantization layout shared by every record in a [`PostingList`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostingListSpec {
    pub dim: usize,
    pub metric: DistanceMetric,
    pub quantizer_kind: QuantizerKind,
    pub raw_encoding: RawEncoding,
    pub rotation_seed: u64,
}

/// Per-slot parallel metadata columns aligned 1:1 with [`PostingList::record_ids`].
#[derive(Debug, Clone, Default)]
pub struct PostingSlotMeta {
    pub record_versions: Vec<u64>,
    pub pk_hashes: Vec<u64>,
}

/// In-memory and serializable SPFresh posting list storing FastScan32 / standard
/// quantized codes alongside raw rerank vectors.
#[derive(Debug, Clone)]
pub struct PostingList {
    pub list_id: PostingListId,
    pub version: u64,
    pub spec: PostingListSpec,
    pub centroid: Vec<f32>,
    pub record_ids: Vec<VectorRecordId>,
    pub slot_meta: PostingSlotMeta,
    pub packed_fastscan: Vec<FastScanBlock32>,
    pub rabitq4_metas: Vec<u8>,
    /// Derived in-memory 1-bit sign codes (`binary_code_bytes(padded_dim)` per slot); not serialized.
    pub rabitq1_codes: Vec<u8>,
    pub std_codes: Vec<u8>,
    pub std_metas: Vec<u8>,
    /// Present only after decoding a sealed codes frame.
    pub(crate) raw_chunk_vecs: u32,
    pub(crate) raw_digests: Vec<model::ChunkId>,
    pub raw_vecs: Vec<u8>,
}

impl PostingList {
    /// Creates an empty posting list for `list_id` with the given `version` and `centroid`.
    ///
    /// # Panics
    /// Panics if `centroid.len() != config.dim`.
    pub fn new(
        config: &SpfreshConfig,
        list_id: PostingListId,
        version: u64,
        centroid: Vec<f32>,
    ) -> Self {
        assert_eq!(
            centroid.len(),
            config.dim,
            "PostingList centroid dimension mismatch"
        );
        Self {
            list_id,
            version,
            spec: PostingListSpec {
                dim: config.dim,
                metric: config.metric,
                quantizer_kind: config.quantizer_kind,
                raw_encoding: config.raw_encoding,
                rotation_seed: config.rotation_seed,
            },
            centroid,
            record_ids: Vec::new(),
            slot_meta: PostingSlotMeta::default(),
            packed_fastscan: Vec::new(),
            rabitq4_metas: Vec::new(),
            rabitq1_codes: Vec::new(),
            std_codes: Vec::new(),
            std_metas: Vec::new(),
            raw_chunk_vecs: 0,
            raw_digests: Vec::new(),
            raw_vecs: Vec::new(),
        }
    }

    /// Number of vectors currently stored in this posting list.
    #[inline]
    pub fn len(&self) -> usize {
        self.record_ids.len()
    }

    /// Returns `true` if this posting list contains no vectors.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.record_ids.is_empty()
    }

    /// Conservative heap byte estimate for this [`PostingList`], accounting for its
    /// inline struct footprint, every owned column buffer's capacity, and nested
    /// [`FastScanBlock32`] backing allocations.
    pub fn estimated_heap_bytes(&self) -> usize {
        let fastscan_inner_bytes = self
            .packed_fastscan
            .iter()
            .fold(0usize, |acc, block| acc.saturating_add(block.heap_bytes()));

        std::mem::size_of::<Self>()
            .saturating_add(
                self.centroid
                    .capacity()
                    .saturating_mul(std::mem::size_of::<f32>()),
            )
            .saturating_add(
                self.record_ids
                    .capacity()
                    .saturating_mul(std::mem::size_of::<VectorRecordId>()),
            )
            .saturating_add(
                self.slot_meta
                    .record_versions
                    .capacity()
                    .saturating_mul(std::mem::size_of::<u64>()),
            )
            .saturating_add(
                self.slot_meta
                    .pk_hashes
                    .capacity()
                    .saturating_mul(std::mem::size_of::<u64>()),
            )
            .saturating_add(
                self.packed_fastscan
                    .capacity()
                    .saturating_mul(std::mem::size_of::<FastScanBlock32>()),
            )
            .saturating_add(fastscan_inner_bytes)
            .saturating_add(self.rabitq4_metas.capacity())
            .saturating_add(self.rabitq1_codes.capacity())
            .saturating_add(self.std_codes.capacity())
            .saturating_add(self.std_metas.capacity())
            .saturating_add(self.raw_digests.capacity() * size_of::<model::ChunkId>())
            .saturating_add(self.raw_vecs.capacity())
    }
}
