//! Vector quantization strategies (`Float32`, `Float16`, `Int8Scalar`, `RaBitQ4`).

#![forbid(unsafe_code)]

use crate::{
    DistanceMetric, DistanceMetricExt, Error, QuantizerKind, RaBitQ4Quantizer, Result,
    f16::{decode_f16_le, encode_f16_le},
    fastscan::QueryLut4,
    simd,
};

/// Reusable prepared query buffer avoiding per-query heap allocations.
#[derive(Debug, Clone, Default)]
pub struct PreparedQuery {
    pub(crate) kind: Option<QuantizerKind>,
    pub(crate) dim: usize,
    pub(crate) norm_sq: f32,
    pub(crate) floats: Vec<f32>,
    pub(crate) i8_bytes: Vec<u8>,
    pub(crate) i8_offset: f32,
    pub(crate) i8_scale: f32,
    pub(crate) i8_sum_q: f32,
    pub(crate) rabitq4_lut: QueryLut4,
    pub(crate) rabitq1_bits: Vec<u8>,
}

impl PreparedQuery {
    /// Approximate heap capacity currently held by this prepared query in bytes.
    pub fn capacity_bytes(&self) -> usize {
        self.floats.capacity() * 4
            + self.i8_bytes.capacity()
            + self.rabitq4_lut.capacity_bytes()
            + self.rabitq1_bits.capacity()
    }
}

/// Strategy interface for encoding vectors and scoring compressed posting codes.
pub trait Quantizer: Send + Sync {
    fn kind(&self) -> QuantizerKind;
    fn dim(&self) -> usize;
    fn code_bytes(&self) -> usize;
    fn meta_bytes(&self) -> usize;

    /// Encodes `vec` into `code_out` and `meta_out`.
    fn encode(&self, vec: &[f32], code_out: &mut [u8], meta_out: &mut [u8]) -> Result<()>;

    /// Encodes `target` (which may be a cluster residual) while preserving original `vec_norm_sq`.
    fn encode_with_vec_norm(
        &self,
        target: &[f32],
        _vec_norm_sq: f32,
        code_out: &mut [u8],
        meta_out: &mut [u8],
    ) -> Result<()> {
        self.encode(target, code_out, meta_out)
    }

    /// Reconstructs an approximate `f32` vector from `(code, meta)`.
    fn decode(&self, code: &[u8], meta: &[u8], out: &mut [f32]) -> Result<()>;

    /// Prepares `query` into reusable `out` buffer.
    fn prepare_query_into(&self, query: &[f32], out: &mut PreparedQuery) -> Result<()>;

    /// Convenience wrapper allocating a fresh [`PreparedQuery`].
    fn prepare_query(&self, query: &[f32]) -> Result<PreparedQuery> {
        let mut out = PreparedQuery::default();
        self.prepare_query_into(query, &mut out)?;
        Ok(out)
    }

    /// Computes approximate distance (smaller = closer) using a prepared query.
    fn score_prepared(
        &self,
        prepared: &PreparedQuery,
        metric: DistanceMetric,
        code: &[u8],
        meta: &[u8],
        scratch_f32: &mut Vec<f32>,
    ) -> f32;
}

/// Constructs a boxed [`Quantizer`] for the given kind and dimension.
pub fn make_quantizer(kind: QuantizerKind, dim: usize) -> Box<dyn Quantizer> {
    match kind {
        QuantizerKind::Float32 => Box::new(Float32Quantizer::new(dim)),
        QuantizerKind::Float16 => Box::new(Float16Quantizer::new(dim)),
        QuantizerKind::Int8Scalar => Box::new(Int8ScalarQuantizer::new(dim)),
        QuantizerKind::RaBitQ4 => Box::new(RaBitQ4Quantizer::new(dim)),
    }
}

pub(crate) fn validate_encode_args(
    dim: usize,
    code_bytes: usize,
    meta_bytes: usize,
    vec: &[f32],
    code_out: &[u8],
    meta_out: &[u8],
) -> Result<()> {
    if vec.len() != dim || code_out.len() != code_bytes || meta_out.len() != meta_bytes {
        return Err(Error::InvalidArgument(
            "quantizer encode buffer dimension mismatch".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_decode_args(
    dim: usize,
    code_bytes: usize,
    meta_bytes: usize,
    code: &[u8],
    meta: &[u8],
    out: &[f32],
) -> Result<()> {
    if out.len() != dim || code.len() != code_bytes || meta.len() != meta_bytes {
        return Err(Error::InvalidArgument(
            "quantizer decode buffer dimension mismatch".into(),
        ));
    }
    Ok(())
}

#[inline]
pub(crate) fn read_f32_le(bytes: &[u8], offset: usize) -> f32 {
    f32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// Lossless `f32` little-endian quantizer.
#[derive(Debug, Clone, Copy)]
pub struct Float32Quantizer {
    dim: usize,
}

impl Float32Quantizer {
    pub fn new(dim: usize) -> Self {
        Self { dim }
    }
}

impl Quantizer for Float32Quantizer {
    fn kind(&self) -> QuantizerKind {
        QuantizerKind::Float32
    }
    fn dim(&self) -> usize {
        self.dim
    }
    fn code_bytes(&self) -> usize {
        self.dim * 4
    }
    fn meta_bytes(&self) -> usize {
        0
    }

    fn encode(&self, vec: &[f32], code_out: &mut [u8], meta_out: &mut [u8]) -> Result<()> {
        validate_encode_args(self.dim, self.code_bytes(), 0, vec, code_out, meta_out)?;
        let (chunks, _) = code_out.as_chunks_mut::<4>();
        for (&v, dst) in vec.iter().zip(chunks.iter_mut()) {
            *dst = v.to_le_bytes();
        }
        Ok(())
    }

    fn decode(&self, code: &[u8], meta: &[u8], out: &mut [f32]) -> Result<()> {
        validate_decode_args(self.dim, self.code_bytes(), 0, code, meta, out)?;
        let (chunks, _) = code.as_chunks::<4>();
        for (src, dst) in chunks.iter().zip(out.iter_mut()) {
            *dst = f32::from_le_bytes(*src);
        }
        Ok(())
    }

    fn prepare_query_into(&self, query: &[f32], out: &mut PreparedQuery) -> Result<()> {
        if query.len() != self.dim {
            return Err(Error::InvalidArgument("query dimension mismatch".into()));
        }
        out.kind = Some(QuantizerKind::Float32);
        out.dim = self.dim;
        out.floats.clear();
        out.floats.extend_from_slice(query);
        Ok(())
    }

    fn score_prepared(
        &self,
        prepared: &PreparedQuery,
        metric: DistanceMetric,
        code: &[u8],
        _meta: &[u8],
        scratch_f32: &mut Vec<f32>,
    ) -> f32 {
        scratch_f32.clear();
        let (chunks, _) = code.as_chunks::<4>();
        scratch_f32.extend(chunks.iter().map(|c| f32::from_le_bytes(*c)));
        metric.distance(&prepared.floats, scratch_f32)
    }
}

/// 2x compression pure-Rust IEEE-754 `f16` quantizer.
#[derive(Debug, Clone, Copy)]
pub struct Float16Quantizer {
    dim: usize,
}

impl Float16Quantizer {
    pub fn new(dim: usize) -> Self {
        Self { dim }
    }
}

impl Quantizer for Float16Quantizer {
    fn kind(&self) -> QuantizerKind {
        QuantizerKind::Float16
    }
    fn dim(&self) -> usize {
        self.dim
    }
    fn code_bytes(&self) -> usize {
        self.dim * 2
    }
    fn meta_bytes(&self) -> usize {
        0
    }

    fn encode(&self, vec: &[f32], code_out: &mut [u8], meta_out: &mut [u8]) -> Result<()> {
        validate_encode_args(self.dim, self.code_bytes(), 0, vec, code_out, meta_out)?;
        encode_f16_le(vec, code_out);
        Ok(())
    }

    fn decode(&self, code: &[u8], meta: &[u8], out: &mut [f32]) -> Result<()> {
        validate_decode_args(self.dim, self.code_bytes(), 0, code, meta, out)?;
        decode_f16_le(code, out);
        Ok(())
    }

    fn prepare_query_into(&self, query: &[f32], out: &mut PreparedQuery) -> Result<()> {
        if query.len() != self.dim {
            return Err(Error::InvalidArgument("query dimension mismatch".into()));
        }
        out.kind = Some(QuantizerKind::Float16);
        out.dim = self.dim;
        out.floats.clear();
        out.floats.extend_from_slice(query);
        Ok(())
    }

    fn score_prepared(
        &self,
        prepared: &PreparedQuery,
        metric: DistanceMetric,
        code: &[u8],
        _meta: &[u8],
        scratch_f32: &mut Vec<f32>,
    ) -> f32 {
        scratch_f32.resize(self.dim, 0.0);
        decode_f16_le(code, scratch_f32);
        metric.distance(&prepared.floats, scratch_f32)
    }
}

/// 4x compression per-vector affine `(min, scale)` `i8` scalar quantizer using `simd::dot_i8`.
///
/// Metadata layout (16 bytes): `[min: f32, scale: f32, sum_q: f32, norm_sq: f32]`.
#[derive(Debug, Clone, Copy)]
pub struct Int8ScalarQuantizer {
    dim: usize,
}

impl Int8ScalarQuantizer {
    pub fn new(dim: usize) -> Self {
        Self { dim }
    }

    fn quantize_affine_into(vec: &[f32], out_bytes: &mut [u8]) -> (f32, f32, f32, f32) {
        assert_eq!(
            vec.len(),
            out_bytes.len(),
            "int8 quantize output length mismatch"
        );
        if vec.is_empty() {
            return (0.0, 0.0, 0.0, 0.0);
        }
        let mut min = f32::INFINITY;
        let mut max = f32::NEG_INFINITY;
        let mut norm_sq = 0.0f32;
        for &v in vec {
            min = min.min(v);
            max = max.max(v);
            norm_sq += v * v;
        }
        let span = max - min;
        let scale = if span > 0.0 && span.is_finite() {
            span / 254.0
        } else {
            0.0
        };
        let offset = min + 127.0 * scale;
        let mut sum_q = 0i32;
        if scale == 0.0 {
            out_bytes.fill(0);
        } else {
            let inv_scale = 1.0 / scale;
            for (&v, dst) in vec.iter().zip(out_bytes.iter_mut()) {
                let q = ((v - offset) * inv_scale).round().clamp(-127.0, 127.0) as i8;
                sum_q += q as i32;
                *dst = q as u8;
            }
        }
        (min, scale, sum_q as f32, norm_sq)
    }
}

impl Quantizer for Int8ScalarQuantizer {
    fn kind(&self) -> QuantizerKind {
        QuantizerKind::Int8Scalar
    }
    fn dim(&self) -> usize {
        self.dim
    }
    fn code_bytes(&self) -> usize {
        self.dim
    }
    fn meta_bytes(&self) -> usize {
        16
    }

    fn encode(&self, vec: &[f32], code_out: &mut [u8], meta_out: &mut [u8]) -> Result<()> {
        validate_encode_args(self.dim, self.code_bytes(), 16, vec, code_out, meta_out)?;
        let (min, scale, sum_q, norm_sq) = Self::quantize_affine_into(vec, code_out);
        meta_out[0..4].copy_from_slice(&min.to_le_bytes());
        meta_out[4..8].copy_from_slice(&scale.to_le_bytes());
        meta_out[8..12].copy_from_slice(&sum_q.to_le_bytes());
        meta_out[12..16].copy_from_slice(&norm_sq.to_le_bytes());
        Ok(())
    }

    fn decode(&self, code: &[u8], meta: &[u8], out: &mut [f32]) -> Result<()> {
        validate_decode_args(self.dim, self.code_bytes(), 16, code, meta, out)?;
        let min = read_f32_le(meta, 0);
        let scale = read_f32_le(meta, 4);
        let offset = min + 127.0 * scale;
        for (&b, dst) in code.iter().zip(out.iter_mut()) {
            *dst = offset + (b as i8 as f32) * scale;
        }
        Ok(())
    }

    fn prepare_query_into(&self, query: &[f32], out: &mut PreparedQuery) -> Result<()> {
        if query.len() != self.dim {
            return Err(Error::InvalidArgument("query dimension mismatch".into()));
        }
        out.kind = Some(QuantizerKind::Int8Scalar);
        out.dim = self.dim;
        out.i8_bytes.resize(self.dim, 0);
        let (min, scale, sum_q, norm_sq) = Self::quantize_affine_into(query, &mut out.i8_bytes);
        out.i8_offset = min + 127.0 * scale;
        out.i8_scale = scale;
        out.i8_sum_q = sum_q;
        out.norm_sq = norm_sq;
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
        let v_min = read_f32_le(meta, 0);
        let v_scale = read_f32_le(meta, 4);
        let v_sum_q = read_f32_le(meta, 8);
        let v_norm_sq = read_f32_le(meta, 12);
        let v_offset = v_min + 127.0 * v_scale;

        let q_dot_v = simd::dot_i8_bytes(&prepared.i8_bytes, code) as f32;
        let dot_uv = (self.dim as f32) * prepared.i8_offset * v_offset
            + prepared.i8_offset * v_scale * v_sum_q
            + v_offset * prepared.i8_scale * prepared.i8_sum_q
            + prepared.i8_scale * v_scale * q_dot_v;

        match metric {
            DistanceMetric::Dot => -dot_uv,
            DistanceMetric::L2 => (prepared.norm_sq + v_norm_sq - 2.0 * dot_uv).max(0.0),
            DistanceMetric::Cosine => {
                simd::finish_cosine_distance(dot_uv, prepared.norm_sq, v_norm_sq)
            }
        }
    }
}
