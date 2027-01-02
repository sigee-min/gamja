//! Extended 4-bit RaBitQ quantizer with deterministic FWHT orthogonal rotation.

#![forbid(unsafe_code)]

use crate::{
    DistanceMetric, Error, Quantizer, QuantizerKind, RawEncoding, Result,
    fastscan::{AlignedBlock32, QueryLut4},
    fwht::FwhtRotator,
    quantizer::{PreparedQuery, read_f32_le, validate_decode_args, validate_encode_args},
    simd,
};

/// 4-bit Extended RaBitQ quantizer using deterministic FWHT rotation and unbiased affine scaling.
///
/// Code layout (`padded_dim / 2` bytes): 2x 4-bit codes (`0..=15`) per byte, low nibble for even
/// rotated dimensions and high nibble for odd rotated dimensions.
///
/// Metadata layout (16 bytes): `[res_norm_sq: f32, vec_norm_sq: f32, scale: f32, offset: f32]`.
#[derive(Debug, Clone)]
pub struct RaBitQ4Quantizer {
    dim: usize,
    rotator: FwhtRotator,
}

impl RaBitQ4Quantizer {
    /// Constructs an Extended 4-bit RaBitQ quantizer for vectors of dimension `dim`.
    pub fn new(dim: usize) -> Self {
        Self::with_seed(dim, FwhtRotator::default_seed())
    }

    /// Constructs an Extended 4-bit RaBitQ quantizer with an explicit FWHT rotation seed.
    pub fn with_seed(dim: usize, rotation_seed: u64) -> Self {
        Self {
            dim,
            rotator: FwhtRotator::new(dim, rotation_seed),
        }
    }

    /// Returns the rotated/padded dimensionality (`>= 4`, power of two).
    #[inline]
    pub fn padded_dim(&self) -> usize {
        self.rotator.padded_dim()
    }

    /// Encodes `target` (or residual) into `code_out` and `meta_out` while preserving `vec_norm_sq`,
    /// reusing caller-supplied `rotated_scratch` to avoid heap allocations in tight loops.
    pub(crate) fn encode_with_scratch(
        &self,
        target: &[f32],
        vec_norm_sq: f32,
        code_out: &mut [u8],
        meta_out: &mut [u8],
        rotated_scratch: &mut Vec<f32>,
    ) -> Result<()> {
        validate_encode_args(
            self.dim,
            self.code_bytes(),
            self.meta_bytes(),
            target,
            code_out,
            meta_out,
        )?;
        let padded_dim = self.rotator.padded_dim();
        rotated_scratch.resize(padded_dim, 0.0);
        self.rotator.rotate_into(target, rotated_scratch)?;

        let res_norm_sq = simd::dot_f32(target, target);
        if res_norm_sq <= 0.0 || !res_norm_sq.is_finite() {
            code_out.fill(0);
            write_meta(meta_out, 0.0, vec_norm_sq, 0.0, 0.0);
            return Ok(());
        }

        let res_norm = res_norm_sq.sqrt();
        let inv_norm = 1.0 / res_norm;

        let mut u_min = f32::INFINITY;
        let mut u_max = f32::NEG_INFINITY;
        for &r in rotated_scratch.iter() {
            let u = r * inv_norm;
            u_min = u_min.min(u);
            u_max = u_max.max(u);
        }

        let span = u_max - u_min;
        let delta = if span > 0.0 && span.is_finite() {
            span / 15.0
        } else {
            0.0
        };
        let inv_delta = if delta > 0.0 { 1.0 / delta } else { 0.0 };

        // Quantize rotated unit vector coordinates onto `0..=15` and solve exact OLS affine fit
        // `(a, b)` in unit space (`u_hat = a + b * k`, giving optimal unbiased projection).
        let mut sum_k = 0.0f64;
        let mut sum_kk = 0.0f64;
        let mut sum_u = 0.0f64;
        let mut sum_uk = 0.0f64;

        for (pair_idx, dst) in code_out.iter_mut().enumerate() {
            let u0 = rotated_scratch[2 * pair_idx] * inv_norm;
            let u1 = rotated_scratch[2 * pair_idx + 1] * inv_norm;

            let k0 = if inv_delta > 0.0 {
                ((u0 - u_min) * inv_delta).round().clamp(0.0, 15.0) as u8
            } else {
                0
            };
            let k1 = if inv_delta > 0.0 {
                ((u1 - u_min) * inv_delta).round().clamp(0.0, 15.0) as u8
            } else {
                0
            };
            *dst = k0 | (k1 << 4);

            let fk0 = k0 as f64;
            let fk1 = k1 as f64;
            let fu0 = u0 as f64;
            let fu1 = u1 as f64;
            sum_k += fk0 + fk1;
            sum_kk += fk0 * fk0 + fk1 * fk1;
            sum_u += fu0 + fu1;
            sum_uk += fu0 * fk0 + fu1 * fk1;
        }

        let n = padded_dim as f64;
        let denom = n * sum_kk - sum_k * sum_k;
        let (unit_scale, unit_offset) = if denom > 1e-12 {
            let b = (n * sum_uk - sum_u * sum_k) / denom;
            let a = (sum_u - b * sum_k) / n;
            (b, a)
        } else {
            (0.0, sum_u / n)
        };

        let scale = (res_norm as f64 * unit_scale) as f32;
        let offset = (res_norm as f64 * unit_offset) as f32;
        write_meta(meta_out, res_norm_sq, vec_norm_sq, scale, offset);
        Ok(())
    }

    /// Estimates `dot(query, x)` directly from a prepared rotated query and nibble-packed code.
    pub(crate) fn estimate_dot_prepared(
        &self,
        prepared: &PreparedQuery,
        code: &[u8],
        meta: &[u8],
    ) -> (f32, f32, f32) {
        let res_norm_sq = read_f32_le(meta, 0);
        let vec_norm_sq = read_f32_le(meta, 4);
        let scale = read_f32_le(meta, 8);
        let offset = read_f32_le(meta, 12);

        let mut acc_lo = [0.0f32; 8];
        let mut acc_hi = [0.0f32; 8];
        let (code_chunks, code_rem) = code.as_chunks::<8>();
        let (q_chunks, q_rem) = prepared.floats.as_chunks::<16>();
        for (cc, qc) in code_chunks.iter().zip(q_chunks.iter()) {
            let mut k_lo = [0u8; 8];
            let mut k_hi = [0u8; 8];
            let mut q_lo = [0.0f32; 8];
            let mut q_hi = [0.0f32; 8];
            for i in 0..8 {
                k_lo[i] = cc[i] & 0x0F;
                k_hi[i] = cc[i] >> 4;
                q_lo[i] = qc[2 * i];
                q_hi[i] = qc[2 * i + 1];
            }
            for i in 0..8 {
                acc_lo[i] += q_lo[i] * f32::from(k_lo[i]);
            }
            for i in 0..8 {
                acc_hi[i] += q_hi[i] * f32::from(k_hi[i]);
            }
        }
        let mut sum_qk = ((acc_lo[0] + acc_lo[1]) + (acc_lo[2] + acc_lo[3]))
            + ((acc_lo[4] + acc_lo[5]) + (acc_lo[6] + acc_lo[7]))
            + ((acc_hi[0] + acc_hi[1]) + (acc_hi[2] + acc_hi[3]))
            + ((acc_hi[4] + acc_hi[5]) + (acc_hi[6] + acc_hi[7]));
        let (q_pairs, _) = q_rem.as_chunks::<2>();
        for (&byte, &[q0, q1]) in code_rem.iter().zip(q_pairs.iter()) {
            sum_qk += q0 * f32::from(byte & 0x0F) + q1 * f32::from(byte >> 4);
        }
        let est_dot = offset * prepared.rabitq4_lut.sum_q() + scale * sum_qk;
        (est_dot, res_norm_sq, vec_norm_sq)
    }
}

#[inline]
fn write_meta(meta_out: &mut [u8], res_norm_sq: f32, vec_norm_sq: f32, scale: f32, offset: f32) {
    meta_out[0..4].copy_from_slice(&res_norm_sq.to_le_bytes());
    meta_out[4..8].copy_from_slice(&vec_norm_sq.to_le_bytes());
    meta_out[8..12].copy_from_slice(&scale.to_le_bytes());
    meta_out[12..16].copy_from_slice(&offset.to_le_bytes());
}

impl Quantizer for RaBitQ4Quantizer {
    fn kind(&self) -> QuantizerKind {
        QuantizerKind::RaBitQ4
    }

    fn dim(&self) -> usize {
        self.dim
    }

    fn code_bytes(&self) -> usize {
        self.rotator.padded_dim() / 2
    }

    fn meta_bytes(&self) -> usize {
        16
    }

    fn encode(&self, vec: &[f32], code_out: &mut [u8], meta_out: &mut [u8]) -> Result<()> {
        let norm_sq = simd::dot_f32(vec, vec);
        let mut scratch = Vec::with_capacity(self.rotator.padded_dim());
        self.encode_with_scratch(vec, norm_sq, code_out, meta_out, &mut scratch)
    }

    fn encode_with_vec_norm(
        &self,
        target: &[f32],
        vec_norm_sq: f32,
        code_out: &mut [u8],
        meta_out: &mut [u8],
    ) -> Result<()> {
        let mut scratch = Vec::with_capacity(self.rotator.padded_dim());
        self.encode_with_scratch(target, vec_norm_sq, code_out, meta_out, &mut scratch)
    }

    fn decode(&self, code: &[u8], meta: &[u8], out: &mut [f32]) -> Result<()> {
        validate_decode_args(
            self.dim,
            self.code_bytes(),
            self.meta_bytes(),
            code,
            meta,
            out,
        )?;
        let scale = read_f32_le(meta, 8);
        let offset = read_f32_le(meta, 12);
        let mut rotated = vec![0.0f32; self.rotator.padded_dim()];
        for (pair_idx, &byte) in code.iter().enumerate() {
            rotated[2 * pair_idx] = offset + scale * ((byte & 0x0F) as f32);
            rotated[2 * pair_idx + 1] = offset + scale * ((byte >> 4) as f32);
        }
        self.rotator.inverse_rotate_in_place(&mut rotated, out)
    }

    fn prepare_query_into(&self, query: &[f32], out: &mut PreparedQuery) -> Result<()> {
        if query.len() != self.dim {
            return Err(Error::InvalidArgument("query dimension mismatch".into()));
        }
        let padded_dim = self.rotator.padded_dim();
        out.kind = Some(QuantizerKind::RaBitQ4);
        out.dim = self.dim;
        out.norm_sq = simd::dot_f32(query, query);
        out.floats.resize(padded_dim, 0.0);
        self.rotator.rotate_into(query, &mut out.floats)?;
        QueryLut4::build_into(&out.floats, &mut out.rabitq4_lut)?;
        pack_query_sign_bits(&out.floats, &mut out.rabitq1_bits);
        Ok(())
    }

    fn score_prepared(
        &self,
        prepared: &PreparedQuery,
        metric: DistanceMetric,
        code: &[u8],
        meta: &[u8],
        _scratch_f32: &mut Vec<f32>,
    ) -> f32 {
        let (est_dot, res_norm_sq, vec_norm_sq) = self.estimate_dot_prepared(prepared, code, meta);
        match metric {
            DistanceMetric::Dot => -est_dot,
            DistanceMetric::L2 => (prepared.norm_sq + res_norm_sq - 2.0 * est_dot).max(0.0),
            DistanceMetric::Cosine => {
                simd::finish_cosine_distance(est_dot, prepared.norm_sq, vec_norm_sq)
            }
        }
    }
}

/// Byte length of a 1-bit binary sign code packed 64 dimensions per `u64` word.
#[inline]
pub(crate) const fn binary_code_bytes(padded_dim: usize) -> usize {
    padded_dim.div_ceil(64) * 8
}

#[inline]
fn set_sign_pair_bits(
    out_bytes: &mut [u8],
    pair_idx: usize,
    packed_byte: u8,
    scale: f32,
    offset: f32,
) {
    let d0 = 2 * pair_idx;
    let d1 = d0 + 1;
    let k0 = (packed_byte & 0x0F) as f32;
    let k1 = (packed_byte >> 4) as f32;
    if offset + scale * k0 >= 0.0 {
        out_bytes[d0 >> 3] |= 1u8 << (d0 & 7);
    }
    if offset + scale * k1 >= 0.0 {
        out_bytes[d1 >> 3] |= 1u8 << (d1 & 7);
    }
}

/// Packs 1-bit sign bits (`q_rot >= 0.0`) of a rotated query into `64`-dim `u64` words (LE bytes).
pub(crate) fn pack_query_sign_bits(rotated_query: &[f32], out_bytes: &mut Vec<u8>) {
    let byte_len = binary_code_bytes(rotated_query.len());
    out_bytes.resize(byte_len, 0);
    out_bytes.fill(0);
    for (word_idx, chunk) in rotated_query.chunks(64).enumerate() {
        let mut word = 0u64;
        for (bit, &q) in chunk.iter().enumerate() {
            if q >= 0.0 {
                word |= 1u64 << bit;
            }
        }
        out_bytes[word_idx * 8..(word_idx + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
}

/// Derives packed 1-bit sign code (`offset + scale * k >= 0.0`) from a per-vector 4-bit RaBitQ code.
pub(crate) fn pack_binary_sign_code(
    per_vec_code: &[u8],
    scale: f32,
    offset: f32,
    padded_dim: usize,
    out_bytes: &mut [u8],
) {
    debug_assert_eq!(out_bytes.len(), binary_code_bytes(padded_dim));
    out_bytes.fill(0);
    for (pair_idx, &byte) in per_vec_code.iter().enumerate() {
        set_sign_pair_bits(out_bytes, pair_idx, byte, scale, offset);
    }
}

/// Derives packed 1-bit sign code directly from a transposed `FastScanBlock32` lane.
pub(crate) fn pack_binary_sign_code_from_blocks(
    blocks: &[AlignedBlock32],
    lane: usize,
    scale: f32,
    offset: f32,
    out_bytes: &mut [u8],
) {
    debug_assert_eq!(out_bytes.len(), binary_code_bytes(blocks.len() * 2));
    out_bytes.fill(0);
    for (pair_idx, block) in blocks.iter().enumerate() {
        set_sign_pair_bits(out_bytes, pair_idx, block.0[lane], scale, offset);
    }
}

/// Computes exact 4-bit dot `<q_rot, r_hat>` and `||r_hat||_2^2` for one transposed `FastScanBlock32` lane.
pub(crate) fn exact_4bit_dot_and_norm_sq(
    rotated_query: &[f32],
    blocks: &[AlignedBlock32],
    lane: usize,
    scale: f32,
    offset: f32,
) -> (f32, f32) {
    assert!(lane < 32, "FastScanBlock32 lane out of bounds");
    let mut qk_acc = [0.0f32; 8];
    let mut q_acc = [0.0f32; 4];
    let mut k_acc = [0u32; 4];
    let mut kk_acc = [0u32; 4];
    let (b_chunks, b_rem) = blocks.as_chunks::<4>();
    let (q_chunks, q_rem) = rotated_query.as_chunks::<8>();
    for (bc, qc) in b_chunks.iter().zip(q_chunks.iter()) {
        for j in 0..4 {
            let byte = bc[j].0[lane];
            let k0_u = u32::from(byte & 0x0F);
            let k1_u = u32::from(byte >> 4);
            let k0 = k0_u as f32;
            let k1 = k1_u as f32;
            let q0 = qc[2 * j];
            let q1 = qc[2 * j + 1];
            qk_acc[2 * j] += q0 * k0;
            qk_acc[2 * j + 1] += q1 * k1;
            q_acc[j] += q0 + q1;
            k_acc[j] += k0_u + k1_u;
            kk_acc[j] += k0_u * k0_u + k1_u * k1_u;
        }
    }
    let mut sum_qk = ((qk_acc[0] + qk_acc[1]) + (qk_acc[2] + qk_acc[3]))
        + ((qk_acc[4] + qk_acc[5]) + (qk_acc[6] + qk_acc[7]));
    let mut sum_q = (q_acc[0] + q_acc[1]) + (q_acc[2] + q_acc[3]);
    let mut sum_k_u = (k_acc[0] + k_acc[1]) + (k_acc[2] + k_acc[3]);
    let mut sum_kk_u = (kk_acc[0] + kk_acc[1]) + (kk_acc[2] + kk_acc[3]);
    let (q_pairs, _) = q_rem.as_chunks::<2>();
    for (block, &[q0, q1]) in b_rem.iter().zip(q_pairs.iter()) {
        let byte = block.0[lane];
        let k0_u = u32::from(byte & 0x0F);
        let k1_u = u32::from(byte >> 4);
        sum_qk += q0 * (k0_u as f32) + q1 * (k1_u as f32);
        sum_q += q0 + q1;
        sum_k_u += k0_u + k1_u;
        sum_kk_u += k0_u * k0_u + k1_u * k1_u;
    }
    let sum_k = sum_k_u as f32;
    let sum_kk = sum_kk_u as f32;
    let padded_dim = (blocks.len() * 2) as f32;
    let dot_4bit = offset * sum_q + scale * sum_qk;
    let norm_r_hat_sq =
        padded_dim * offset * offset + 2.0 * offset * scale * sum_k + scale * scale * sum_kk;
    (dot_4bit, norm_r_hat_sq)
}

/// Inputs for [`rabitq4_distance_and_lower`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct RaBitQ4DistanceInput {
    pub(crate) metric: DistanceMetric,
    pub(crate) raw_encoding: RawEncoding,
    pub(crate) dot_4bit: f32,
    pub(crate) norm_r_hat_sq: f32,
    pub(crate) res_norm_sq: f32,
    pub(crate) vec_norm_sq: f32,
    pub(crate) query_norm_sq: f32,
    pub(crate) q_eff_norm_sq: f32,
    pub(crate) centroid_dot_q: f32,
}

/// Computes `(d_approx_4bit, d_lower)` where `d_exact >= d_lower` mathematically up to raw encoding.
pub(crate) fn rabitq4_distance_and_lower(input: RaBitQ4DistanceInput) -> (f32, f32) {
    let RaBitQ4DistanceInput {
        metric,
        raw_encoding,
        dot_4bit,
        norm_r_hat_sq,
        res_norm_sq,
        vec_norm_sq,
        query_norm_sq,
        q_eff_norm_sq,
        centroid_dot_q,
    } = input;
    let res_err = (res_norm_sq - norm_r_hat_sq).max(0.0).sqrt();
    let res_norm = res_norm_sq.max(0.0).sqrt();
    let vec_norm = vec_norm_sq.max(0.0).sqrt();
    let q_norm = query_norm_sq.max(0.0).sqrt();
    let q_eff_norm = q_eff_norm_sq.max(0.0).sqrt();
    let is_f16 = raw_encoding == RawEncoding::Float16;

    match metric {
        DistanceMetric::L2 => {
            let d_approx = (q_eff_norm_sq + res_norm_sq - 2.0 * dot_4bit).max(0.0);
            let dot_err = q_eff_norm * res_err + 1e-4 * q_eff_norm * res_norm + 1e-5;
            let f16_err = if is_f16 {
                1.1e-3 * (q_eff_norm + res_norm) * vec_norm + 1e-4 * vec_norm_sq + 1e-4
            } else {
                0.0
            };
            let d_lower = (d_approx - (2.0 * dot_err + f16_err)).max(0.0);
            (d_approx, d_lower)
        }
        DistanceMetric::Dot => {
            let d_approx = -(centroid_dot_q + dot_4bit);
            let dot_err = q_eff_norm * res_err + 1e-4 * q_eff_norm * res_norm + 1e-5;
            let f16_err = if is_f16 {
                6e-4 * q_norm * vec_norm + 1e-4
            } else {
                0.0
            };
            let d_lower = d_approx - (dot_err + f16_err);
            (d_approx, d_lower)
        }
        DistanceMetric::Cosine => {
            let d_approx =
                simd::finish_cosine_distance(centroid_dot_q + dot_4bit, query_norm_sq, vec_norm_sq);
            if q_norm == 0.0 || vec_norm == 0.0 || !q_norm.is_finite() || !vec_norm.is_finite() {
                return (d_approx, d_approx);
            }
            let cos_err = res_err / vec_norm + 1e-4 * (res_norm / vec_norm) + 1e-4;
            let f16_err = if is_f16 { 1.2e-3 } else { 0.0 };
            let d_lower = (d_approx - (cos_err + f16_err)).max(0.0);
            (d_approx, d_lower)
        }
    }
}
