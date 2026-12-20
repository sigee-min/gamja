//! Key layout and binary codecs for persisted `crates/rdb` `pgvector` indexes.
//!
//! Layout inside each shard's `volume::Store` (`\x83rdb/v` prefix):
//! - `\x83rdb/v` + `db_id:u32be` + `index_oid:u32be` + `m` -> manifest (method, metric, dim,
//!   next_id, generation, and authoritative `SlabFabric` `ExtentPtr` for `CentroidDirectory`)
//! - `\x83rdb/v` + `db_id:u32be` + `index_oid:u32be` + `p` + `list_id:u32be` -> encoded `PostingList`
//! - `\x83rdb/v` + `db_id:u32be` + `index_oid:u32be` + `v` + `list_id:u32be` -> raw companion
//! - `\x83rdb/v` + `db_id:u32be` + `index_oid:u32be` + `k` + `rec_id:u64be` -> `(list_id, version, pk)`

use crate::{catalog::IndexMethod, vector_idx::VectorIndexKey};
use contracts::{
    rdb::RdbResult,
    slab::{Codec, ContentId, ExtentPtr, release_intent::RDB_VECTOR_PREFIX as VEC_IDX_PREFIX},
};
use model::{
    Error,
    binary::{ByteCursor, checked_u32_len},
};
use vector::{DistanceMetric, spfresh::PostingListId};

const TAG_MANIFEST: u8 = b'm';
const TAG_POSTING: u8 = b'p';
const TAG_RECORD: u8 = b'k';
const MANIFEST_VERSION: u8 = 1;
const RECORD_VERSION: u8 = 1;
const MAX_EXTENT_PTR_BYTES: usize = 256;
const MAX_PK_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vector_idx) struct VectorIndexMeta {
    pub(in crate::vector_idx) method: IndexMethod,
    pub(in crate::vector_idx) metric: DistanceMetric,
    pub(in crate::vector_idx) dim: usize,
    pub(in crate::vector_idx) next_id: u64,
    pub(in crate::vector_idx) generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::vector_idx) struct VectorIndexManifest {
    pub(in crate::vector_idx) meta: VectorIndexMeta,
    pub(super) acquisition: [u8; 32],
    pub(super) dir_extent_ptr: ExtentPtr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::vector_idx) struct RecordMapping {
    pub(in crate::vector_idx) list_id: Option<PostingListId>,
    pub(in crate::vector_idx) version: u64,
    pub(in crate::vector_idx) pk: Vec<u8>,
}

pub(super) fn index_prefix(key: VectorIndexKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(VEC_IDX_PREFIX.len() + 8);
    out.extend_from_slice(VEC_IDX_PREFIX);
    out.extend_from_slice(&key.0.to_be_bytes());
    out.extend_from_slice(&key.1.to_be_bytes());
    out
}

fn tagged_prefix(key: VectorIndexKey, tag: u8) -> Vec<u8> {
    let mut out = index_prefix(key);
    out.push(tag);
    out
}

fn tagged_id_key(key: VectorIndexKey, tag: u8, id: &[u8]) -> Vec<u8> {
    let mut out = tagged_prefix(key, tag);
    out.extend_from_slice(id);
    out
}

pub(super) fn manifest_key(key: VectorIndexKey) -> Vec<u8> {
    tagged_prefix(key, TAG_MANIFEST)
}

pub(super) fn posting_prefix(key: VectorIndexKey) -> Vec<u8> {
    tagged_prefix(key, TAG_POSTING)
}

pub(super) fn posting_key(key: VectorIndexKey, list_id: PostingListId) -> Vec<u8> {
    tagged_id_key(key, TAG_POSTING, &list_id.to_be_bytes())
}

pub(super) fn raw_key(key: VectorIndexKey, list_id: PostingListId) -> Vec<u8> {
    tagged_id_key(key, b'v', &list_id.to_be_bytes())
}

pub(super) fn record_prefix(key: VectorIndexKey) -> Vec<u8> {
    tagged_prefix(key, TAG_RECORD)
}

pub(super) fn record_key(key: VectorIndexKey, rec_id: u64) -> Vec<u8> {
    tagged_id_key(key, TAG_RECORD, &rec_id.to_be_bytes())
}

pub(super) fn directory_release_prefix(key: VectorIndexKey) -> Vec<u8> {
    tagged_prefix(key, b'r')
}

fn metric_to_u8(metric: DistanceMetric) -> u8 {
    match metric {
        DistanceMetric::L2 => 0,
        DistanceMetric::Cosine => 1,
        DistanceMetric::Dot => 2,
    }
}

fn metric_from_u8(tag: u8) -> model::Result<DistanceMetric> {
    match tag {
        0 => Ok(DistanceMetric::L2),
        1 => Ok(DistanceMetric::Cosine),
        2 => Ok(DistanceMetric::Dot),
        _ => Err(Error::corruption("unknown vector distance metric tag")),
    }
}

fn validate_dir_extent_ptr(ptr: &ExtentPtr) -> RdbResult<()> {
    if ptr.codec == Codec::Zero || ptr.content_id == ContentId::ZERO {
        return Err(Error::corruption("vector dir extent ptr must reference a live extent").into());
    }
    Ok(())
}

pub(super) fn encode_manifest(m: &VectorIndexManifest) -> RdbResult<Vec<u8>> {
    validate_dir_extent_ptr(&m.dir_extent_ptr)?;
    let dim = checked_u32_len(m.meta.dim, "vector index dim")?;
    let encoded = m.dir_extent_ptr.encode()?;
    let len = checked_u32_len(encoded.len(), "vector dir extent ptr")?;
    let mut out = Vec::with_capacity(28 + encoded.len() + 32);
    out.push(MANIFEST_VERSION);
    out.push(m.meta.method as u8);
    out.push(metric_to_u8(m.meta.metric));
    out.extend_from_slice(&dim.to_be_bytes());
    out.extend_from_slice(&m.meta.next_id.to_be_bytes());
    out.extend_from_slice(&m.meta.generation.to_be_bytes());
    out.push(2);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&encoded);
    out.extend_from_slice(&m.acquisition);
    Ok(out)
}

pub(super) fn decode_manifest(bytes: &[u8]) -> RdbResult<VectorIndexManifest> {
    let mut cur = ByteCursor::new(bytes);
    if cur.read_u8()? != MANIFEST_VERSION {
        return Err(Error::corruption("unsupported vector index manifest version").into());
    }
    let method = IndexMethod::from_u8(cur.read_u8()?)
        .ok_or_else(|| Error::corruption("invalid vector index method"))?;
    let metric = metric_from_u8(cur.read_u8()?)?;
    let dim = cur.read_u32_be()? as usize;
    let next_id = cur.read_u64_be()?;
    let generation = cur.read_u64_be()?;
    if cur.read_u8()? != 2 {
        return Err(Error::corruption("invalid vector dir extent ptr flag").into());
    }
    let len = cur.read_u32_be()? as usize;
    if len > MAX_EXTENT_PTR_BYTES {
        return Err(Error::corruption("vector dir extent ptr exceeds bound").into());
    }
    let dir_extent_ptr = ExtentPtr::decode(cur.read_slice(len)?)?;
    validate_dir_extent_ptr(&dir_extent_ptr)?;
    let acquisition = cur.read_bytes::<32>()?;
    if !cur.is_empty() {
        return Err(Error::corruption("trailing bytes in vector index manifest").into());
    }
    Ok(VectorIndexManifest {
        meta: VectorIndexMeta {
            method,
            metric,
            dim,
            next_id,
            generation,
        },
        dir_extent_ptr,
        acquisition,
    })
}

pub(crate) fn directory_pointer(bytes: &[u8]) -> model::Result<ExtentPtr> {
    decode_manifest(bytes)
        .map(|m| m.dir_extent_ptr)
        .map_err(|e| Error::corruption(e.message))
}

pub(super) fn encode_record(rec: &RecordMapping) -> RdbResult<Vec<u8>> {
    let pk_len = checked_u32_len(rec.pk.len(), "vector record pk")?;
    let mut out = Vec::with_capacity(18 + rec.pk.len());
    out.push(RECORD_VERSION);
    match rec.list_id {
        None => out.push(0),
        Some(lid) => {
            out.push(1);
            out.extend_from_slice(&lid.to_be_bytes());
        }
    }
    out.extend_from_slice(&rec.version.to_be_bytes());
    out.extend_from_slice(&pk_len.to_be_bytes());
    out.extend_from_slice(&rec.pk);
    Ok(out)
}

pub(super) fn decode_record(bytes: &[u8]) -> RdbResult<RecordMapping> {
    let mut cur = ByteCursor::new(bytes);
    if cur.read_u8()? != RECORD_VERSION {
        return Err(Error::corruption("unsupported vector index record version").into());
    }
    let list_id = match cur.read_u8()? {
        0 => None,
        1 => Some(cur.read_u32_be()?),
        _ => return Err(Error::corruption("invalid vector record list flag").into()),
    };
    let version = cur.read_u64_be()?;
    let pk_len = cur.read_u32_be()? as usize;
    if pk_len > MAX_PK_BYTES {
        return Err(Error::corruption("vector record pk exceeds bound").into());
    }
    let pk = cur.read_slice(pk_len)?.to_vec();
    if !cur.is_empty() {
        return Err(Error::corruption("trailing bytes in vector index record").into());
    }
    Ok(RecordMapping {
        list_id,
        version,
        pk,
    })
}
