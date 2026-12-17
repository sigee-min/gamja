//! Transposed 4-bit FastScan32 block layout and quantized query lookup tables.

#![forbid(unsafe_code)]

use crate::{Error, Result, simd};

pub use crate::simd::{fastscan32_lut_blocks, fastscan32_lut_blocks_batch, fastscan64_lut_blocks};

/// Number of vectors packed into a single transposed FastScan block.
pub const FASTSCAN_BLOCK_LANES: usize = 32;

/// 32-byte aligned transposed FastScan32 code slice for zero-split SIMD loads.
#[repr(C, align(32))]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AlignedBlock32(pub [u8; FASTSCAN_BLOCK_LANES]);

/// Transposed 4-bit code block storing up to 32 vectors across `padded_dim` dimensions.
///
/// For each dimension pair `p in 0..(padded_dim / 2)`, stores 32 bytes where byte `v`
/// (`0..32`) packs vector `v`'s even dimension `2p` in the low nibble (`0..15`) and
/// odd dimension `2p + 1` in the high nibble (`0..15`).
#[derive(Debug, Clone)]
pub struct FastScanBlock32 {
    padded_dim: usize,
    blocks: Vec<AlignedBlock32>,
}

impl FastScanBlock32 {
    /// Returns the byte length of one [`FastScanBlock32`] for `padded_dim` dimensions.
    #[inline]
    pub const fn block_bytes(padded_dim: usize) -> usize {
        (padded_dim / 2) * FASTSCAN_BLOCK_LANES
    }

    /// Creates a zero-initialized [`FastScanBlock32`] for `padded_dim` (even, `>= 2`).
    pub fn new(padded_dim: usize) -> Result<Self> {
        if padded_dim < 2 || !padded_dim.is_multiple_of(2) {
            return Err(Error::InvalidArgument(
                "FastScanBlock32 requires even padded_dim >= 2".into(),
            ));
        }
        Ok(Self {
            padded_dim,
            blocks: vec![AlignedBlock32::default(); padded_dim / 2],
        })
    }

    /// Returns the padded dimension count for this block.
    #[inline]
    pub fn padded_dim(&self) -> usize {
        self.padded_dim
    }

    /// Returns the heap allocation size in bytes owned by this block's backing buffer.
    #[inline]
    pub fn heap_bytes(&self) -> usize {
        self.blocks
            .capacity()
            .saturating_mul(std::mem::size_of::<AlignedBlock32>())
    }

    /// Zeros all packed code bytes in this block.
    pub fn clear(&mut self) {
        self.blocks.fill(AlignedBlock32::default());
    }

    /// Returns the 32-byte-aligned packed transposed blocks (one per dimension pair).
    #[inline]
    pub fn as_blocks(&self) -> &[AlignedBlock32] {
        &self.blocks
    }

    /// Returns the mutable 32-byte-aligned packed transposed blocks.
    #[inline]
    pub fn as_blocks_mut(&mut self) -> &mut [AlignedBlock32] {
        &mut self.blocks
    }

    /// Copies serialized transposed block bytes (`len == block_bytes(self.padded_dim)`) into `self`.
    pub fn copy_from_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() != Self::block_bytes(self.padded_dim) {
            return Err(Error::InvalidArgument(
                "FastScanBlock32 source bytes length mismatch".into(),
            ));
        }
        let (chunks, _) = bytes.as_chunks::<FASTSCAN_BLOCK_LANES>();
        for (dst, chunk) in self.blocks.iter_mut().zip(chunks.iter()) {
            dst.0.copy_from_slice(chunk);
        }
        Ok(())
    }

    /// Appends the serialized transposed block bytes into `out`.
    pub fn write_bytes_to(&self, out: &mut Vec<u8>) {
        out.reserve(Self::block_bytes(self.padded_dim));
        for block in &self.blocks {
            out.extend_from_slice(&block.0);
        }
    }

    /// Packs a single vector's nibble-packed 4-bit code (`len == padded_dim / 2`) into `lane`.
    pub fn pack_vector(&mut self, lane: usize, per_vec_code: &[u8]) -> Result<()> {
        pack_vector_into_blocks(&mut self.blocks, self.padded_dim, lane, per_vec_code)
    }

    /// Accumulates quantized 4-bit LUT dot sums across all 32 vector lanes into `out_u32`.
    #[inline]
    pub fn accumulate(&self, query_lut: &QueryLut4, out_u32: &mut [u32; FASTSCAN_BLOCK_LANES]) {
        simd::fastscan32_lut_blocks(&self.blocks, query_lut.luts(), out_u32);
    }

    /// Accumulates two [`FastScanBlock32`] blocks (64 vector lanes) in a single SIMD pass.
    ///
    /// # Panics
    /// Panics if `first.padded_dim() != second.padded_dim()`.
    #[inline]
    pub fn accumulate_pair(
        first: &Self,
        second: &Self,
        query_lut: &QueryLut4,
        out_u32: &mut [u32; FASTSCAN_BLOCK_LANES * 2],
    ) {
        assert_eq!(
            first.padded_dim, second.padded_dim,
            "FastScanBlock32 accumulate_pair padded_dim mismatch"
        );
        simd::fastscan64_lut_blocks(&first.blocks, &second.blocks, query_lut.luts(), out_u32);
    }

    /// Accumulates quantized 4-bit LUT dot sums across a batch of queries simultaneously.
    #[inline]
    pub fn accumulate_batch(
        &self,
        query_luts: &[&QueryLut4],
        out_u32: &mut [[u32; FASTSCAN_BLOCK_LANES]],
    ) {
        assert_eq!(
            query_luts.len(),
            out_u32.len(),
            "FastScanBlock32 accumulate_batch length mismatch"
        );
        let mut offset = 0usize;
        while offset < query_luts.len() {
            let chunk_len = (query_luts.len() - offset).min(32);
            let mut lut_refs: [&[[u8; 16]]; 32] = [&[]; 32];
            for (dst, lut) in lut_refs[..chunk_len]
                .iter_mut()
                .zip(query_luts[offset..offset + chunk_len].iter())
            {
                *dst = lut.luts();
            }
            simd::fastscan32_lut_blocks_batch(
                &self.blocks,
                &lut_refs[..chunk_len],
                &mut out_u32[offset..offset + chunk_len],
            );
            offset += chunk_len;
        }
    }
}

/// Packs one per-vector code (`len == padded_dim / 2`) into `lane` of aligned `FastScanBlock32` blocks.
pub(crate) fn pack_vector_into_blocks(
    dst_blocks: &mut [AlignedBlock32],
    padded_dim: usize,
    lane: usize,
    per_vec_code: &[u8],
) -> Result<()> {
    if lane >= FASTSCAN_BLOCK_LANES {
        return Err(Error::InvalidArgument(
            "FastScanBlock32 lane out of bounds".into(),
        ));
    }
    let code_bytes = padded_dim / 2;
    if per_vec_code.len() != code_bytes || dst_blocks.len() != code_bytes {
        return Err(Error::InvalidArgument(
            "FastScanBlock32 pack buffer length mismatch".into(),
        ));
    }
    for (dst, &byte) in dst_blocks.iter_mut().zip(per_vec_code.iter()) {
        dst.0[lane] = byte;
    }
    Ok(())
}

/// Per-dimension 16-entry `u8` lookup tables for FastScan32 4-bit asymmetric dot estimation.
///
/// For each dimension `d`, shifts `q_rot[d] * k` by `min(0, 15 * q_rot[d])` so every entry
/// is non-negative in `[0, 15 * max_d |q_rot[d]|]`, maximizing 8-bit `0..=255` LUT precision.
#[derive(Debug, Clone, Default)]
pub struct QueryLut4 {
    padded_dim: usize,
    luts: Vec<[u8; 16]>,
    sum_q: f32,
    lut_bias: f32,
    lut_scale: f32,
}

impl QueryLut4 {
    /// Builds a [`QueryLut4`] from a rotated query slice (`len` even).
    pub fn from_rotated_query(rotated_query: &[f32]) -> Result<Self> {
        let mut lut = Self::default();
        Self::build_into(rotated_query, &mut lut)?;
        Ok(lut)
    }

    /// Rebuilds `out` from `rotated_query` in place, reusing existing heap capacity.
    pub fn build_into(rotated_query: &[f32], out: &mut Self) -> Result<()> {
        if rotated_query.len() < 2 || !rotated_query.len().is_multiple_of(2) {
            return Err(Error::InvalidArgument(
                "QueryLut4 requires even rotated_query length >= 2".into(),
            ));
        }
        out.padded_dim = rotated_query.len();
        out.luts.resize(rotated_query.len(), [0u8; 16]);

        let mut sum_q = 0.0f64;
        let mut max_abs = 0.0f32;
        for &q in rotated_query {
            sum_q += q as f64;
            max_abs = max_abs.max(q.abs());
        }
        out.sum_q = sum_q as f32;

        if max_abs == 0.0 || !max_abs.is_finite() {
            for table in &mut out.luts {
                table.fill(0);
            }
            out.lut_bias = 0.0;
            out.lut_scale = 0.0;
            return Ok(());
        }

        let lut_scale = (15.0 * max_abs) / 255.0;
        let inv_scale = 1.0 / lut_scale;
        let mut lut_bias = 0.0f64;

        for (&q, table) in rotated_query.iter().zip(out.luts.iter_mut()) {
            let dim_min = if q < 0.0 { 15.0 * q } else { 0.0 };
            lut_bias += dim_min as f64;
            for (k, slot) in table.iter_mut().enumerate() {
                let shifted = q * (k as f32) - dim_min;
                *slot = (shifted * inv_scale).round().clamp(0.0, 255.0) as u8;
            }
        }
        out.lut_bias = lut_bias as f32;
        out.lut_scale = lut_scale;
        Ok(())
    }

    /// Returns the `[u8; 16]` lookup tables indexed by dimension `0..padded_dim`.
    #[inline]
    pub fn luts(&self) -> &[[u8; 16]] {
        &self.luts
    }

    /// Sum of rotated query coordinates `sum_d q_rot[d]`.
    #[inline]
    pub fn sum_q(&self) -> f32 {
        self.sum_q
    }

    /// Heap capacity held by this lookup table in bytes.
    #[inline]
    pub fn capacity_bytes(&self) -> usize {
        self.luts.capacity() * std::mem::size_of::<[u8; 16]>()
    }

    /// Reconstructs estimated `<q_rot, r_hat>` from an accumulated `u32` LUT sum and vector `(scale, offset)`.
    #[inline]
    pub fn estimate_dot(&self, acc_u32: u32, scale: f32, offset: f32) -> f32 {
        let sum_qk = self.lut_bias + self.lut_scale * (acc_u32 as f32);
        offset * self.sum_q + scale * sum_qk
    }
}

