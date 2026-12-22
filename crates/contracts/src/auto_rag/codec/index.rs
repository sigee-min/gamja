#![forbid(unsafe_code)]

use super::{
    AUTO_RAG_WIRE_CONFIG, MAX_BUCKET_BYTES, MAX_ETAG_BYTES, MAX_MODEL_OR_TYPE_BYTES, check_len,
    check_lens, decode_sealed, encode_sealed_with_prefix,
};
use crate::{
    auto_rag::{DerivationFingerprint, DocChunkIndexRecord, MAX_AUTO_RAG_ID_BYTES},
    binary_serde::LenWidth,
    validation::MAX_OBJECT_KEY_BYTES,
};
use model::{Error, Result, binary::Magic};

/// Sealed frame magic for [`DocChunkIndexRecord`] records under `\x82rag_idx/`.
pub const AUTO_RAG_IDX_MAGIC: &[u8; 8] = &Magic::AutoRagIndex.as_8();
const INDEX_VERSION: u16 = 2;
const MAX_CHUNK_ENTRIES: usize = 1_000_000;
const STR_LEN_BYTES: usize = match AUTO_RAG_WIRE_CONFIG.str_len {
    LenWidth::U8 => 1,
    LenWidth::U16 => 2,
    LenWidth::U32 => 4,
};
const SEQ_LEN_BYTES: usize = match AUTO_RAG_WIRE_CONFIG.seq_len {
    LenWidth::U8 => 1,
    LenWidth::U16 => 2,
    LenWidth::U32 => 4,
};
// Fixed body bytes: policy_id/bucket/object_key len prefixes, Option tag,
// 2 seq len prefixes, updated_at_ms (u64), derivation ([u8; 32]), committed (bool).
const INDEX_FIXED_BODY_BYTES: usize = 3 * STR_LEN_BYTES
    + 1
    + 2 * SEQ_LEN_BYTES
    + size_of::<u64>()
    + size_of::<DerivationFingerprint>()
    + 1;

fn check_index(r: &DocChunkIndexRecord, decode: bool) -> Result<usize> {
    let etag_len = r.source_etag.as_deref().map_or(0, str::len);
    check_lens(
        decode,
        &[
            (r.policy_id.len(), MAX_AUTO_RAG_ID_BYTES, "policy_id"),
            (r.bucket.len(), MAX_BUCKET_BYTES, "bucket"),
            (r.object_key.len(), MAX_OBJECT_KEY_BYTES, "object_key"),
            (etag_len, MAX_ETAG_BYTES, "source_etag"),
            (
                r.source_chunk_hashes.len(),
                MAX_CHUNK_ENTRIES,
                "source_chunk_hashes",
            ),
            (
                r.chunk_item_keys.len(),
                MAX_CHUNK_ENTRIES,
                "chunk_item_keys",
            ),
        ],
    )?;
    let add = |total: usize, len: usize| {
        total.checked_add(len).ok_or_else(|| {
            if decode {
                Error::corruption("corrupt auto_rag: chunk index size overflow")
            } else {
                Error::invalid_input("chunk_index", "encoded size overflow")
            }
        })
    };
    let mut body = add(INDEX_FIXED_BODY_BYTES, r.policy_id.len())?;
    body = add(body, r.bucket.len())?;
    body = add(body, r.object_key.len())?;
    if r.source_etag.is_some() {
        body = add(body, STR_LEN_BYTES + etag_len)?;
    }
    for hash in &r.source_chunk_hashes {
        check_len(
            hash.len(),
            MAX_MODEL_OR_TYPE_BYTES,
            "source_chunk_hash",
            decode,
        )?;
        body = add(body, STR_LEN_BYTES + hash.len())?;
    }
    for (pk, sk) in &r.chunk_item_keys {
        check_len(pk.len(), MAX_OBJECT_KEY_BYTES, "chunk_item_pk", decode)?;
        check_len(sk.len(), MAX_OBJECT_KEY_BYTES, "chunk_item_sk", decode)?;
        body = add(body, 2 * STR_LEN_BYTES + pk.len() + sk.len())?;
    }
    Ok(body)
}

/// Encode [`DocChunkIndexRecord`] into a compact BLAKE3-sealed binary frame.
pub fn encode_chunk_index(record: &DocChunkIndexRecord) -> Result<Vec<u8>> {
    encode_chunk_index_with_prefix(record, &[])
}

/// Encode a caller-owned prefix and a chunk index frame in the same buffer.
pub fn encode_chunk_index_with_prefix(
    record: &DocChunkIndexRecord,
    prefix: &[u8],
) -> Result<Vec<u8>> {
    let hint = check_index(record, false)?.min(AUTO_RAG_WIRE_CONFIG.max_bytes);
    encode_sealed_with_prefix(prefix, AUTO_RAG_IDX_MAGIC, INDEX_VERSION, hint, record)
}

/// Decode a BLAKE3-sealed binary [`DocChunkIndexRecord`] frame. Rejects legacy JSON fail-closed.
pub fn decode_chunk_index(bytes: &[u8]) -> Result<DocChunkIndexRecord> {
    let record: DocChunkIndexRecord = decode_sealed(
        bytes,
        AUTO_RAG_IDX_MAGIC,
        INDEX_VERSION,
        "auto_rag chunk index",
    )?;
    check_index(&record, true)?;
    Ok(record)
}
