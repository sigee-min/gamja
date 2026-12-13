//! Raw vector decoding and `GJSPFR01` serialization accessors for [`PostingList`].

#![forbid(unsafe_code)]

use super::super::codec::{decode_posting_list, encode_posting_list};
use super::PostingList;
use crate::{Error, QuantizerKind, Result, rabitq4::binary_code_bytes};

impl PostingList {
    /// Returns the per-vector byte stride of derived 1-bit sign codes (`0` when not `RaBitQ4`).
    #[inline]
    pub fn binary_code_stride(&self) -> usize {
        if self.spec.quantizer_kind != QuantizerKind::RaBitQ4 || self.packed_fastscan.is_empty() {
            return 0;
        }
        binary_code_bytes(self.packed_fastscan[0].padded_dim())
    }

    /// Decodes the raw rerank vector at `slot` into `out` (`len == self.spec.dim`).
    pub fn extract_raw_f32(&self, slot: usize, out: &mut [f32]) -> Result<()> {
        if slot >= self.len() {
            return Err(Error::InvalidArgument(
                "posting list slot out of bounds".into(),
            ));
        }
        if out.len() != self.spec.dim {
            return Err(Error::InvalidArgument(
                "extract_raw_f32 output dimension mismatch".into(),
            ));
        }
        let encoding = self.spec.raw_encoding;
        let stride = encoding.bytes_per_vec(self.spec.dim);
        let raw = (slot + 1)
            .checked_mul(stride)
            .and_then(|end| self.raw_vecs.get(end - stride..end))
            .ok_or_else(|| Error::corruption("posting list raw vector slot out of bounds"))?;
        encoding.decode_slice_to_f32(raw, out)
    }

    /// Seal codes and a binding to one contiguous hot companion.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_chunked(
            u32::try_from(self.len().max(1))
                .map_err(|_| Error::InvalidArgument("posting too large".into()))?,
        )
    }

    /// The sealed frame binds each raw chunk digest to this list ID, generation and slot order.
    pub fn encode_chunked(&self, chunk_vecs: u32) -> Result<Vec<u8>> {
        encode_posting_list(self, chunk_vecs)
    }

    pub fn check_generation(
        &self,
        entry: &crate::spfresh::DirEntry,
        config: &crate::spfresh::SpfreshConfig,
    ) -> Result<()> {
        if self.list_id != entry.list_id
            || self.version != entry.version
            || self.len() != entry.count as usize
            || self.spec.dim != config.dim
            || self.spec.raw_encoding != config.raw_encoding
            || self.spec.metric != config.metric
            || self.spec.quantizer_kind != config.quantizer_kind
            || self.spec.rotation_seed != config.rotation_seed
        {
            return Err(Error::corruption(
                "posting generation disagrees with directory",
            ));
        }
        Ok(())
    }

    pub fn check_binding(&self, list_id: u32, chunk_vecs: u32, chunks: usize) -> Result<()> {
        if self.list_id != list_id
            || self.raw_chunk_vecs != chunk_vecs
            || self.raw_digests.len() != chunks
        {
            return Err(Error::corruption("posting companion layout mismatch"));
        }
        Ok(())
    }

    pub fn verify_raw_chunk(&self, index: usize, raw: &[u8]) -> Result<()> {
        let digest = self
            .raw_digests
            .get(index)
            .ok_or_else(|| Error::corruption("unexpected posting chunk"))?;
        let stride = self.spec.raw_encoding.bytes_per_vec(self.spec.dim);
        let width = self.raw_chunk_vecs as usize;
        let count = width.min(self.len().saturating_sub(index.saturating_mul(width)));
        if raw.len() != count * stride || model::ChunkId::from_bytes(raw) != *digest {
            return Err(Error::corruption(
                "posting companion digest or length mismatch",
            ));
        }
        Ok(())
    }

    pub fn restore_raw(&mut self, raw: Vec<u8>) -> Result<()> {
        let width = self.raw_chunk_vecs as usize;
        let stride = self.spec.raw_encoding.bytes_per_vec(self.spec.dim);
        if width == 0 || raw.len() != self.len() * stride {
            return Err(Error::corruption("posting companion length mismatch"));
        }
        for (i, chunk) in raw
            .chunks(width.min(self.len().max(1)) * stride)
            .enumerate()
        {
            self.verify_raw_chunk(i, chunk)?;
        }
        self.raw_vecs = raw;
        Ok(())
    }

    /// Decode only codes and bindings. Maintenance must restore the verified companion.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_posting_list(bytes)
    }
}
