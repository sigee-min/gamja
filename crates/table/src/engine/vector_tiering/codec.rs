//! Compact BLAKE3-sealed binary codec for `SlabPort`-backed `ColdVectorManifest`.

use crate::engine::codec::cold_manifest::ManifestReader;
use crate::keys;
use contracts::{
    slab::{ExtentPtr, PTR_DELTA_BYTES, PTR_INLINE_BYTES},
    table::TableId,
};
use model::{
    Error, Result,
    binary::{BinaryWriter, Endian, Magic, seal_blake3_frame_with},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vector::spfresh::PostingListId;

const COLD_MANIFEST_MAGIC: &[u8; 6] = &Magic::TableColdVectorManifest.as_6();
const COLD_MANIFEST_VERSION: u16 = 2;
const MAX_COLD_LISTS: usize = 1_000_000;
const MAX_RAW_CHUNKS_PER_LIST: usize = 65_536;

/// Compact `ExtentPtr` descriptors for one SPFresh posting list and sliced raw rerank vectors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdListExtent {
    pub posting_ptr: ExtentPtr,
    pub raw_chunk_vecs: u32,
    pub raw_ptrs: Vec<ExtentPtr>,
}

impl ColdListExtent {
    /// Total logical byte length of the cold posting list and raw rerank vector chunks.
    pub fn logical_bytes(&self) -> u64 {
        self.raw_ptrs
            .iter()
            .fold(u64::from(self.posting_ptr.raw_len), |acc, ptr| {
                acc.saturating_add(u64::from(ptr.raw_len))
            })
    }
}

/// Persisted `SlabPort` cold vector manifest for one SPFresh vector index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdVectorManifest {
    pub manifest_epoch: u64,
    pub lists: BTreeMap<PostingListId, ColdListExtent>,
}

impl ColdVectorManifest {
    pub fn meta_key(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
        keys::spfresh_cold_meta_key(table_id, vidx_id)
    }

    /// Total logical byte length of all cold posting and raw extents in this manifest.
    pub fn total_logical_bytes(&self) -> u64 {
        self.lists
            .values()
            .fold(0u64, |acc, ext| acc.saturating_add(ext.logical_bytes()))
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let entry_hint = 4 + 1 + PTR_INLINE_BYTES * 2;
        let body_hint = 2 + 8 + 4 + self.lists.len().saturating_mul(entry_hint);
        seal_blake3_frame_with(COLD_MANIFEST_MAGIC, body_hint, |out| {
            let mut w = BinaryWriter::from_vec(std::mem::take(out));
            let res = (|| -> Result<()> {
                w.write_u16_le(COLD_MANIFEST_VERSION);
                w.write_u64_le(self.manifest_epoch);
                w.write_len_u32(
                    self.lists.len(),
                    MAX_COLD_LISTS,
                    "cold_vector_lists",
                    Endian::Little,
                )?;
                for (&list_id, extent) in &self.lists {
                    w.write_u32_le(list_id);
                    w.write_bytes_u8(
                        &extent.posting_ptr.encode()?,
                        PTR_DELTA_BYTES,
                        "posting_ptr",
                    )?;
                    w.write_u32_le(extent.raw_chunk_vecs);
                    w.write_len_u32(
                        extent.raw_ptrs.len(),
                        MAX_RAW_CHUNKS_PER_LIST,
                        "raw_ptrs",
                        Endian::Little,
                    )?;
                    for raw_ptr in &extent.raw_ptrs {
                        w.write_bytes_u8(&raw_ptr.encode()?, PTR_DELTA_BYTES, "raw_ptr")?;
                    }
                }
                Ok(())
            })();
            *out = w.into_bytes();
            res
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut lists = BTreeMap::<PostingListId, ColdListExtent>::new();
        let manifest_epoch = Self::visit(ManifestReader::inline(bytes), |id, ptr, chunk_vecs| {
            if let Some(raw_chunk_vecs) = chunk_vecs {
                lists.insert(
                    id,
                    ColdListExtent {
                        posting_ptr: ptr,
                        raw_chunk_vecs,
                        raw_ptrs: Vec::new(),
                    },
                );
            } else {
                lists
                    .get_mut(&id)
                    .ok_or_else(|| Error::corruption("missing posting pointer"))?
                    .raw_ptrs
                    .push(ptr);
            }
            Ok(())
        })?;
        Ok(Self {
            manifest_epoch,
            lists,
        })
    }

    /// A posting carries its chunk size. Its raw chunks immediately follow.
    pub(crate) fn visit(
        mut r: ManifestReader<'_>,
        mut emit: impl FnMut(PostingListId, ExtentPtr, Option<u32>) -> Result<()>,
    ) -> Result<u64> {
        let (_, epoch) = r.header(
            COLD_MANIFEST_MAGIC,
            COLD_MANIFEST_VERSION..=COLD_MANIFEST_VERSION,
        )?;
        let mut previous = None;
        for _ in 0..r.count(MAX_COLD_LISTS, "lists")? {
            let id = r.next_id(&mut previous)?;
            let posting = r.pointer()?;
            let chunk_vecs = r.u32()?;
            emit(id, posting, Some(chunk_vecs))?;
            for _ in 0..r.count(MAX_RAW_CHUNKS_PER_LIST, "raw_ptrs")? {
                emit(id, r.pointer()?, None)?;
            }
        }
        r.finish()?;
        Ok(epoch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::slab::{Codec, ContentId, SlabId};

    fn sample_manifest() -> ColdVectorManifest {
        let posting_ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"cold-posting-sample"),
            slab_id: SlabId(7),
            byte_offset: 0,
            stored_len: 128,
            raw_len: 256,
            codec: Codec::Zstd,
            delta_base: None,
        };
        let raw_ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"cold-raw-sample"),
            slab_id: SlabId(7),
            byte_offset: 128,
            stored_len: 512,
            raw_len: 512,
            codec: Codec::Raw,
            delta_base: None,
        };
        let mut lists = BTreeMap::new();
        lists.insert(
            7,
            ColdListExtent {
                posting_ptr,
                raw_chunk_vecs: 8,
                raw_ptrs: vec![raw_ptr],
            },
        );
        ColdVectorManifest {
            manifest_epoch: 1,
            lists,
        }
    }

    #[test]
    fn cold_vector_manifest_binary_roundtrip_and_hardcut_rejections() -> Result<()> {
        let manifest = sample_manifest();
        model::binary::assert_sealed_codec_contract(
            &manifest,
            Magic::TableColdVectorManifest,
            ColdVectorManifest::encode,
            ColdVectorManifest::decode,
        );

        let legacy_json = serde_json::to_vec(&manifest).unwrap();
        assert!(matches!(
            ColdVectorManifest::decode(&legacy_json),
            Err(Error::Corruption(_))
        ));
        let legacy_v1 = model::binary::seal_blake3_frame(b"GJSCV1", &legacy_json);
        assert!(matches!(
            ColdVectorManifest::decode(&legacy_v1),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
