//! Disk-native SIMD-accelerated SPFresh LIRE quantized vector engine.
//!
//! `unsafe` code is strictly isolated inside [`simd`]; all quantization,
//! K-means training, SPFresh LIRE posting-list/directory codecs, and bounded
//! Top-K search modules forbid `unsafe`.

#![deny(unsafe_code)]

pub mod f16;
pub mod fastscan;
pub mod fwht;
pub mod kmeans;
pub mod multivec;
pub mod payload;
pub mod quantizer;
pub mod rabitq4;
pub mod simd;
pub mod sparse;
pub mod spfresh;

#[cfg(test)]
mod tests;

pub use contracts::table::{DistanceMetric, QuantizationKind as QuantizerKind};
pub use fastscan::{AlignedBlock32, FastScanBlock32, QueryLut4};
pub use fwht::FwhtRotator;
pub use kmeans::{KmeansConfig, KmeansModel, train_kmeans};
pub use model::{Error, Result};
pub use multivec::{
    MultiVectorCompression, MultiVectorDoc, MultiVectorIndex, MultiVectorSearchScratch,
    max_sim_exact, max_sim_metric_exact,
};
pub use payload::{
    DocBitset, DocIdSet, FilterExecutionPlan, OptimizerConfig, PayloadFieldType, PayloadIndex,
    PayloadIndexLimits, PayloadPredicate, PayloadValue, PlannedFilter, plan_filter,
};
pub use quantizer::{
    Float16Quantizer, Float32Quantizer, Int8ScalarQuantizer, PreparedQuery, Quantizer,
    make_quantizer,
};
pub use rabitq4::RaBitQ4Quantizer;
pub use sparse::{
    BLOCK_SIZE, BlockMaxWandIndex, Bm25Params, HybridFuseHit, LinearNorm, SearchStats,
    WandSearchScratch, rrf_fuse, rrf_fuse_detailed, tokenize_for_bm25, tokenize_unicode_cjk,
    weighted_linear_fuse_with_norm,
};
pub use spfresh::cascade::CascadeStats;
pub use spfresh::microbatch::{
    BatchQuery, MicroBatchConfig, MicroBatchFusion, MicroBatchStats, search_spfresh_batch,
    search_spfresh_batch_with_rerank,
};
pub use spfresh::search::{
    SearchHit, SearchParams, SearchScratch, SpfreshSearchCtx, search_spfresh_cascade,
    search_spfresh_with_cascade,
};

/// SIMD distance evaluation extension for canonical [`DistanceMetric`].
pub trait DistanceMetricExt {
    /// Computes exact SIMD distance between `a` and `b` (smaller is closer).
    fn distance(self, a: &[f32], b: &[f32]) -> f32;
}

impl DistanceMetricExt for DistanceMetric {
    #[inline]
    fn distance(self, a: &[f32], b: &[f32]) -> f32 {
        match self {
            Self::L2 => simd::l2_squared_f32(a, b),
            Self::Cosine => simd::cosine_distance_f32(a, b),
            Self::Dot => -simd::dot_f32(a, b),
        }
    }
}

/// Exact raw vector payload encoding used for bounded reranking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RawEncoding {
    Float32 = 0,
    Float16 = 1,
}

impl RawEncoding {
    /// Decodes a raw encoding tag byte, rejecting unknown values fail-closed.
    pub fn from_u8(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(Self::Float32),
            1 => Ok(Self::Float16),
            _ => Err(Error::Corruption(
                format!("unknown raw encoding tag {tag}").into(),
            )),
        }
    }

    /// Decodes one little-endian raw vector into `out`.
    ///
    /// Returns `Error::Corruption` if the byte length does not match the
    /// output dimension, leaving `out` unchanged.
    pub fn decode_slice_to_f32(self, raw: &[u8], out: &mut [f32]) -> Result<()> {
        if raw.len() != self.bytes_per_vec(out.len()) {
            return Err(Error::corruption(
                "raw vector byte length does not match output dimension",
            ));
        }
        match self {
            Self::Float32 => {
                let (chunks, _) = raw.as_chunks::<4>();
                for (src, dst) in chunks.iter().zip(out.iter_mut()) {
                    *dst = f32::from_le_bytes(*src);
                }
            }
            Self::Float16 => f16::decode_f16_le(raw, out),
        }
        Ok(())
    }

    /// Byte length of one raw vector of dimension `dim`.
    pub const fn bytes_per_vec(self, dim: usize) -> usize {
        match self {
            Self::Float32 => dim * 4,
            Self::Float16 => dim * 2,
        }
    }
}

/// Normalize `v` to unit L2 norm in place when its norm is positive and finite.
///
/// Zero or non-finite vectors are left unchanged so callers never introduce `NaN`s.
pub fn normalize_l2_in_place(v: &mut [f32]) {
    let norm = simd::dot_f32(v, v).sqrt();
    if norm > 0.0 && norm.is_finite() {
        let inv = 1.0 / norm;
        for x in v.iter_mut() {
            *x *= inv;
        }
    }
}

#[cfg(test)]
mod normalize_tests {
    use super::normalize_l2_in_place;

    #[test]
    fn normalize_l2_in_place_scales_unit_and_guards_degenerate_vectors() {
        let mut v = vec![3.0_f32, 4.0];
        normalize_l2_in_place(&mut v);
        assert!((v[0] - 0.6).abs() < 1e-6);
        assert!((v[1] - 0.8).abs() < 1e-6);

        let mut zero = vec![0.0_f32, 0.0];
        normalize_l2_in_place(&mut zero);
        assert_eq!(zero, vec![0.0, 0.0]);

        let mut inf = vec![f32::INFINITY, 1.0];
        normalize_l2_in_place(&mut inf);
        assert!(inf[0].is_infinite() && inf[1] == 1.0);

        let mut empty: Vec<f32> = Vec::new();
        normalize_l2_in_place(&mut empty);
        assert!(empty.is_empty());
    }
}
