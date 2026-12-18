#![forbid(unsafe_code)]

use super::{
    MAX_BUCKET_BYTES, MAX_ETAG_BYTES, MAX_MODEL_OR_TYPE_BYTES, check_len, check_lens,
    decode_sealed, encode_sealed_with_prefix,
};
use crate::{
    auto_rag::{DocChunkIndexRecord, MAX_AUTO_RAG_ID_BYTES},
    validation::MAX_OBJECT_KEY_BYTES,
};
use model::{Result, binary::Magic};

/// Sealed frame magic for [`DocChunkIndexRecord`] records under `\x82rag_idx/`.
pub const AUTO_RAG_IDX_MAGIC: &[u8; 8] = &Magic::AutoRagIndex.as_8();
const INDEX_VERSION: u16 = 2;
const MAX_CHUNK_ENTRIES: usize = 1_000_000;

fn check_index(r: &DocChunkIndexRecord, decode: bool) -> Result<()> {
    check_lens(
        decode,
        &[
            (r.policy_id.len(), MAX_AUTO_RAG_ID_BYTES, "policy_id"),
            (r.bucket.len(), MAX_BUCKET_BYTES, "bucket"),
            (r.object_key.len(), MAX_OBJECT_KEY_BYTES, "object_key"),
            (
                r.source_etag.as_deref().map_or(0, str::len),
                MAX_ETAG_BYTES,
                "source_etag",
            ),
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
    for hash in &r.source_chunk_hashes {
        check_len(
            hash.len(),
            MAX_MODEL_OR_TYPE_BYTES,
            "source_chunk_hash",
            decode,
        )?;
    }
    for (pk, sk) in &r.chunk_item_keys {
        check_len(pk.len(), MAX_OBJECT_KEY_BYTES, "chunk_item_pk", decode)?;
        check_len(sk.len(), MAX_OBJECT_KEY_BYTES, "chunk_item_sk", decode)?;
    }
    Ok(())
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
    check_index(record, false)?;
    let hint = 128
        + record.source_chunk_hashes.len().saturating_mul(66)
        + record.chunk_item_keys.len().saturating_mul(64);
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
