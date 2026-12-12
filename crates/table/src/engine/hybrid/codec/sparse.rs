//! Binary codecs and BM25 adapter for sparse inverted indexes and `SlabPort` cold manifests.

use crate::engine::codec::cold_manifest::ManifestReader;
use contracts::{
    slab::{ExtentPtr, MAX_CHUNK_BYTES, PTR_DELTA_BYTES, PTR_INLINE_BYTES},
    table::TableId,
};
use model::{
    Error, Result,
    binary::{BinaryWriter, ByteCursor, Endian, Magic, seal_blake3_frame_with},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vector::sparse::{PostingList, decode_posting_list, encode_posting_list};

const SPARSE_META_MAGIC: &[u8; 6] = &Magic::TableSparseMeta.as_6();
const SPARSE_DOC_MAGIC: &[u8; 6] = &Magic::TableSparseDoc.as_6();
const SPARSE_BUCKET_MAGIC: &[u8; 6] = &Magic::TableSparseBucket.as_6();
pub(super) const COLD_SPARSE_MAGIC: &[u8; 6] = &Magic::TableColdSparse.as_6();
const COLD_SPARSE_VERSION: u16 = 3;
const MAX_COLD_BUCKETS: usize = crate::keys::SPARSE_EXTENT_BUCKETS as usize;
pub(crate) fn bucket_chunks(total: u64) -> Result<usize> {
    if !(1..=crate::engine::codec::MAX_SLAB_PAYLOAD_BYTES as u64).contains(&total) {
        return Err(Error::corruption("invalid sparse bucket size"));
    }
    Ok(total.div_ceil(u64::from(MAX_CHUNK_BYTES)) as usize)
}

fn check_chunk(remaining: &mut u64, ptr: &ExtentPtr) -> Result<()> {
    if u64::from(ptr.raw_len) != (*remaining).min(u64::from(MAX_CHUNK_BYTES)) {
        return Err(Error::corruption("invalid sparse bucket chunk length"));
    }
    *remaining -= u64::from(ptr.raw_len);
    Ok(())
}

/// Persisted corpus statistics and monotonic version for one sparse index.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SparseIndexMeta {
    pub total_doc_len: u64,
    pub doc_count: u64,
    pub version: u64,
}

impl SparseIndexMeta {
    pub fn avg_doc_len(&self) -> f32 {
        if self.doc_count == 0 {
            return 1.0;
        }
        (self.total_doc_len as f64 / self.doc_count as f64).max(1.0) as f32
    }

    pub fn encode(&self) -> [u8; 30] {
        let mut out = [0u8; 30];
        out[..6].copy_from_slice(SPARSE_META_MAGIC);
        out[6..14].copy_from_slice(&self.total_doc_len.to_be_bytes());
        out[14..22].copy_from_slice(&self.doc_count.to_be_bytes());
        out[22..30].copy_from_slice(&self.version.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 30 || &bytes[..6] != SPARSE_META_MAGIC {
            return Err(Error::corruption("invalid SparseIndexMeta record"));
        }
        let mut cur = ByteCursor::new(&bytes[6..]);
        Ok(Self {
            total_doc_len: cur.read_u64_be()?,
            doc_count: cur.read_u64_be()?,
            version: cur.read_u64_be()?,
        })
    }
}

/// Per-document sparse length and indexed term IDs stored at `meta/sparse_doc/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SparseDocRecord {
    pub doc_len: u32,
    pub term_ids: Vec<u32>,
}

impl SparseDocRecord {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let count = u32::try_from(self.term_ids.len())
            .map_err(|_| Error::InvalidArgument("sparse_doc term count exceeds u32".into()))?;
        let mut out = Vec::with_capacity(14 + self.term_ids.len() * 4);
        out.extend_from_slice(SPARSE_DOC_MAGIC);
        out.extend_from_slice(&self.doc_len.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for &tid in &self.term_ids {
            out.extend_from_slice(&tid.to_le_bytes());
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 14 || &bytes[..6] != SPARSE_DOC_MAGIC {
            return Err(Error::corruption("invalid SparseDocRecord header"));
        }
        let mut cur = ByteCursor::new(&bytes[6..]);
        let doc_len = cur.read_u32_le()?;
        let count = cur.read_u32_le()? as usize;
        let mut term_ids = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            term_ids.push(cur.read_u32_le()?);
        }
        cur.finish()?;
        Ok(Self { doc_len, term_ids })
    }
}

/// Encodes one bucket of `(term_id, PostingList)` entries (each framed as `GJSLST01`).
pub fn encode_sparse_bucket(lists: &BTreeMap<u32, PostingList>) -> Result<Vec<u8>> {
    let count = u32::try_from(lists.len())
        .map_err(|_| Error::InvalidArgument("sparse bucket term count exceeds u32".into()))?;
    let mut out = Vec::with_capacity(10 + lists.len() * 96);
    out.extend_from_slice(SPARSE_BUCKET_MAGIC);
    out.extend_from_slice(&count.to_le_bytes());
    for (&term_id, list) in lists {
        let encoded = encode_posting_list(term_id, list)?;
        let len = u32::try_from(encoded.len())
            .map_err(|_| Error::InvalidArgument("sparse posting list exceeds u32".into()))?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&encoded);
    }
    Ok(out)
}

/// Decodes and BLAKE3-verifies every `GJSLST01` posting list in a sparse bucket extent.
pub fn decode_sparse_bucket(bytes: &[u8]) -> Result<BTreeMap<u32, PostingList>> {
    if bytes.len() < 10 || &bytes[..6] != SPARSE_BUCKET_MAGIC {
        return Err(Error::corruption("invalid sparse bucket extent header"));
    }
    let mut cur = ByteCursor::new(&bytes[6..]);
    let count = cur.read_u32_le()? as usize;
    let mut out = BTreeMap::new();
    for _ in 0..count {
        let len = cur.read_u32_le()? as usize;
        let slice = cur.read_slice(len)?;
        let (term_id, list) = decode_posting_list(slice)?;
        if out.insert(term_id, list).is_some() {
            return Err(Error::corruption("duplicate term_id inside sparse bucket"));
        }
    }
    cur.finish()?;
    Ok(out)
}

/// Persisted `SlabPort` cold manifest for one sparse index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdSparseManifest {
    pub manifest_epoch: u64,
    pub buckets: BTreeMap<u32, Vec<ExtentPtr>>,
}

impl ColdSparseManifest {
    /// Total logical byte length of the cold buckets retained by this manifest.
    pub(crate) fn total_logical_bytes(&self) -> u64 {
        self.buckets
            .values()
            .flatten()
            .map(|ptr| u64::from(ptr.raw_len))
            .sum()
    }

    pub fn meta_key(table_id: TableId, sidx_id: u32) -> Result<Vec<u8>> {
        crate::keys::sparse_cold_meta_key(table_id, sidx_id)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let entry_hint = 4 + 8 + 4 + 1 + PTR_INLINE_BYTES;
        let body_hint = 2 + 8 + 4 + self.buckets.len().saturating_mul(entry_hint);
        seal_blake3_frame_with(COLD_SPARSE_MAGIC, body_hint, |out| {
            let mut w = BinaryWriter::from_vec(std::mem::take(out));
            let res = (|| -> Result<()> {
                w.write_u16_le(COLD_SPARSE_VERSION);
                w.write_u64_le(self.manifest_epoch);
                w.write_len_u32(
                    self.buckets.len(),
                    MAX_COLD_BUCKETS,
                    "cold_sparse_buckets",
                    Endian::Little,
                )?;
                for (&bucket_id, chunks) in &self.buckets {
                    let mut remaining = crate::engine::codec::declared_bytes(chunks)? as u64;
                    if bucket_id as usize >= MAX_COLD_BUCKETS
                        || chunks.len() != bucket_chunks(remaining)?
                    {
                        return Err(Error::corruption("invalid sparse bucket descriptor"));
                    }
                    w.write_u32_le(bucket_id);
                    w.write_u64_le(remaining);
                    w.write_u32_le(chunks.len() as u32);
                    for ptr in chunks {
                        check_chunk(&mut remaining, ptr)?;
                        w.write_bytes_u8(&ptr.encode()?, PTR_DELTA_BYTES, "bucket_ptr")?;
                    }
                }
                Ok(())
            })();
            *out = w.into_bytes();
            res
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut buckets = BTreeMap::new();
        let manifest_epoch = Self::visit(ManifestReader::inline(bytes), |id, ptr| {
            buckets.entry(id).or_insert_with(Vec::new).push(ptr);
            Ok(())
        })?;
        Ok(Self {
            manifest_epoch,
            buckets,
        })
    }

    pub(crate) fn visit(
        mut r: ManifestReader<'_>,
        mut emit: impl FnMut(u32, ExtentPtr) -> Result<()>,
    ) -> Result<u64> {
        let (version, epoch) = r.header(COLD_SPARSE_MAGIC, 2..=COLD_SPARSE_VERSION)?;
        let mut previous = None;
        for _ in 0..r.count(MAX_COLD_BUCKETS, "buckets")? {
            let id = r.next_id(&mut previous)?;
            if id as usize >= MAX_COLD_BUCKETS {
                return Err(Error::corruption("invalid sparse bucket id"));
            }
            // V2 stored just the length-prefixed pointer after each id.
            // Emit it through the same sequence visitor used by roots and drop.
            if version == 2 {
                let ptr = r.pointer()?;
                if bucket_chunks(u64::from(ptr.raw_len))? != 1 {
                    return Err(Error::corruption("invalid single sparse bucket"));
                }
                emit(id, ptr)?;
                continue;
            }
            let mut remaining = r.u64()?;
            let count = bucket_chunks(remaining)?;
            if r.u32()? as usize != count {
                return Err(Error::corruption("invalid sparse bucket descriptor"));
            }
            for _ in 0..count {
                let ptr = r.pointer()?;
                check_chunk(&mut remaining, &ptr)?;
                emit(id, ptr)?;
            }
        }
        r.finish()?;
        Ok(epoch)
    }
}
