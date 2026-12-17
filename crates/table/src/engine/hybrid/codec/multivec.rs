//! Binary token-matrix codec and compression adapter for multi-vector indexes.

use contracts::table::QuantizationKind;
use model::{
    Error, Result,
    binary::{ByteCursor, Magic},
};
use std::slice::ChunksExact;
use vector::MultiVectorCompression;

const MV_DOC_MAGIC: &[u8; 6] = &Magic::TableMultivecDoc.as_6();

/// Contiguous Structure-of-Arrays token matrix storing `num_tokens * dim` floats in one `Vec<f32>`.
#[derive(Clone, Debug, PartialEq)]
pub struct FlatMultiVec {
    dim: usize,
    data: Vec<f32>,
}

impl FlatMultiVec {
    /// Constructs a [`FlatMultiVec`], enforcing `dim == 0` iff `data.is_empty()` and `data.len() % dim == 0`.
    pub fn new(dim: usize, data: Vec<f32>) -> Result<Self> {
        if dim == 0 {
            if !data.is_empty() {
                return Err(Error::InvalidArgument(
                    "flat multi-vector with dim=0 must have empty data".into(),
                ));
            }
            return Ok(Self { dim, data });
        }
        if data.is_empty() {
            return Err(Error::InvalidArgument(
                "flat multi-vector with non-zero dim must have non-empty data".into(),
            ));
        }
        if !data.len().is_multiple_of(dim) {
            return Err(Error::InvalidArgument(
                "flat multi-vector data length must be a multiple of dim".into(),
            ));
        }
        Ok(Self { dim, data })
    }

    /// Embedding dimensionality of each token vector (`0` when empty).
    #[inline]
    pub fn dim(&self) -> usize {
        self.dim
    }

    /// Number of token vectors stored in this matrix.
    #[inline]
    pub fn num_tokens(&self) -> usize {
        self.data.len().checked_div(self.dim).unwrap_or(0)
    }

    /// Returns `true` when this matrix contains zero tokens.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Returns the underlying contiguous token float buffer.
    #[inline]
    pub fn as_slice(&self) -> &[f32] {
        &self.data
    }

    /// Iterates over each token as a contiguous `&[f32]` slice without panicking when `dim == 0`.
    #[inline]
    pub fn tokens(&self) -> ChunksExact<'_, f32> {
        // `dim == 0` guarantees `data.is_empty()`, so `chunks_exact(1)` safely yields zero items.
        self.data.chunks_exact(self.dim.max(1))
    }

    /// Returns the `idx`-th token vector slice, or `None` if out of bounds or empty.
    #[inline]
    pub fn token(&self, idx: usize) -> Option<&[f32]> {
        if self.dim == 0 {
            return None;
        }
        let start = idx.checked_mul(self.dim)?;
        let end = start.checked_add(self.dim)?;
        self.data.get(start..end)
    }
}

fn init_mv_doc_buf(num_tokens: usize, expected_dim: usize) -> Result<Vec<u8>> {
    if num_tokens == 0 {
        return Err(Error::InvalidArgument(
            "multi-vector attribute must contain at least 1 token".into(),
        ));
    }
    if expected_dim == 0 {
        return Err(Error::InvalidArgument(
            "multi-vector dimension must be >= 1".into(),
        ));
    }
    let num_tokens_u32 = u32::try_from(num_tokens)
        .map_err(|_| Error::InvalidArgument("multi-vector token count exceeds u32".into()))?;
    let dim_u16 = u16::try_from(expected_dim)
        .map_err(|_| Error::InvalidArgument("multi-vector dimension exceeds u16".into()))?;
    let payload_bytes = num_tokens
        .checked_mul(expected_dim)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| Error::InvalidArgument("multi-vector byte size overflow".into()))?;
    let mut out = Vec::with_capacity(12 + payload_bytes);
    out.extend_from_slice(MV_DOC_MAGIC);
    out.extend_from_slice(&num_tokens_u32.to_le_bytes());
    out.extend_from_slice(&dim_u16.to_le_bytes());
    Ok(out)
}

fn push_checked_f32s(out: &mut Vec<u8>, values: &[f32]) -> Result<()> {
    for &v in values {
        if !v.is_finite() {
            return Err(Error::InvalidArgument(
                "multi-vector token contains non-finite value".into(),
            ));
        }
        out.extend_from_slice(&v.to_le_bytes());
    }
    Ok(())
}

/// Encodes a document's multi-vector token matrix for `\x82tbl/<table_id_be>/mv/` storage.
pub fn encode_mv_doc_tokens<T: AsRef<[f32]>>(tokens: &[T], expected_dim: usize) -> Result<Vec<u8>> {
    let mut out = init_mv_doc_buf(tokens.len(), expected_dim)?;
    for tok in tokens {
        let slice = tok.as_ref();
        if slice.len() != expected_dim {
            return Err(Error::InvalidArgument(
                "multi-vector token dimension mismatches index spec".into(),
            ));
        }
        push_checked_f32s(&mut out, slice)?;
    }
    Ok(out)
}

/// Encodes a contiguous [`FlatMultiVec`] token matrix for `\x82tbl/<table_id_be>/mv/` storage.
pub fn encode_mv_doc_flat(tokens: &FlatMultiVec) -> Result<Vec<u8>> {
    let mut out = init_mv_doc_buf(tokens.num_tokens(), tokens.dim())?;
    push_checked_f32s(&mut out, tokens.as_slice())?;
    Ok(out)
}

/// Decodes a document's multi-vector token matrix from `\x82tbl/<table_id_be>/mv/` into a single contiguous [`FlatMultiVec`].
pub fn decode_mv_doc_tokens(bytes: &[u8]) -> Result<FlatMultiVec> {
    if bytes.len() < 12 || &bytes[..6] != MV_DOC_MAGIC {
        return Err(Error::corruption("invalid mv extent header"));
    }
    let mut cur = ByteCursor::new(&bytes[6..]);
    let num_tokens = cur.read_u32_le()? as usize;
    let dim = cur.read_u16_le()? as usize;
    if num_tokens == 0 || dim == 0 {
        return Err(Error::corruption("empty multi-vector token matrix"));
    }
    let total_floats = num_tokens
        .checked_mul(dim)
        .ok_or_else(|| Error::corruption("multi-vector byte size overflow"))?;
    let payload_bytes = total_floats
        .checked_mul(4)
        .ok_or_else(|| Error::corruption("multi-vector byte size overflow"))?;
    let raw = cur.read_slice(payload_bytes)?;
    cur.finish()?;
    let mut data = Vec::with_capacity(total_floats);
    let (chunks, _) = raw.as_chunks::<4>();
    for c in chunks {
        let v = f32::from_le_bytes(*c);
        if !v.is_finite() {
            return Err(Error::corruption("non-finite f32 in mv extent"));
        }
        data.push(v);
    }
    FlatMultiVec::new(dim, data)
}

/// Converts contracts `QuantizationKind` into `vector::MultiVectorCompression`.
pub const fn to_mv_compression(q: QuantizationKind) -> MultiVectorCompression {
    match q {
        QuantizationKind::RaBitQ4 => MultiVectorCompression::RaBitQ4,
        QuantizationKind::Float32 | QuantizationKind::Float16 | QuantizationKind::Int8Scalar => {
            MultiVectorCompression::ExactF32
        }
    }
}

