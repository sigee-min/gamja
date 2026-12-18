#![forbid(unsafe_code)]
//! Single-authority compact BLAKE3-sealed binary codecs for persisted Auto-RAG
//! records (`\x82rag_policy/`, `\x82rag_stats/`, `\x82rag_idx/`, `\x82rag_dlq/`).
//!
//! Shared across `crates/table` and `apps/cli` without violating MSA crate DAG
//! isolation. No legacy JSON fallback decoders are permitted.

mod dlq;
mod index;
mod job;
mod policy;
mod stats;

pub use dlq::{
    AUTO_RAG_DLQ_ENTRY_MAGIC, AUTO_RAG_DLQ_RECORD_MAGIC, AutoRagDlqRecord, DlqSource,
    decode_dlq_entry, decode_dlq_record, encode_dlq_entry, encode_dlq_record,
    encode_dlq_record_with_prefix, project_dlq_record_entry,
};
pub use index::{
    AUTO_RAG_IDX_MAGIC, decode_chunk_index, encode_chunk_index, encode_chunk_index_with_prefix,
};
pub use job::{
    AUTO_RAG_DOC_MAGIC, AUTO_RAG_JOB_MAGIC, decode_bucket_creation_intent, decode_bucket_job,
    decode_doc_meta, encode_bucket_creation_intent, encode_bucket_job, encode_doc_meta,
};
pub use policy::{AUTO_RAG_POLICY_MAGIC, decode_policy, encode_policy};
pub use stats::{AUTO_RAG_STATS_MAGIC, decode_stats, encode_stats};

use crate::{
    auto_rag::MAX_AUTO_RAG_OBJECT_BYTES,
    binary_serde::{LenWidth, WireConfig, WireInput, decode_exact, encode_into},
};
use model::{
    Error, Result,
    binary::{Endian, open_sealed_frame, seal_versioned_frame, seal_versioned_frame_with_prefix},
};
use serde::{Deserialize, Serialize};

const CODEC_VERSION: u16 = 1;
const ENDIAN: Endian = Endian::Big;

const MAX_BUCKET_BYTES: usize = 256;
const MAX_TABLE_OR_INDEX_BYTES: usize = 256;
const MAX_MODEL_OR_TYPE_BYTES: usize = 512;
const MAX_ETAG_BYTES: usize = 1024;
const MAX_ERROR_BYTES: usize = 64 * 1024;

/// Safe upper bound for persisted Auto-RAG error summaries so both DLQ records
/// and inline `AutoRagStats` records always fit well inside `MAX_VALUE_BYTES` (64 KiB).
pub const MAX_BOUNDED_ERROR_BYTES: usize = 4096;

pub(super) const AUTO_RAG_WIRE_CONFIG: WireConfig = WireConfig {
    endian: ENDIAN,
    str_len: LenWidth::U16,
    seq_len: LenWidth::U32,
    max_str_bytes: MAX_ERROR_BYTES,
    max_bytes: MAX_AUTO_RAG_OBJECT_BYTES as usize,
    max_seq_len: 1_000_000,
    max_depth: 16,
    reject_non_finite_floats: false,
    label: "auto_rag",
};

/// Bound an Auto-RAG failure message to [`MAX_BOUNDED_ERROR_BYTES`] at a UTF-8 char boundary.
pub fn bound_dlq_error(message: &str) -> String {
    const SUFFIX: &str = "...[truncated]";
    if message.len() <= MAX_BOUNDED_ERROR_BYTES {
        return message.to_owned();
    }
    model::text::truncate_utf8_with_suffix(message, MAX_BOUNDED_ERROR_BYTES - SUFFIX.len(), SUFFIX)
        .0
}

pub(super) fn check_len(len: usize, max: usize, field: &'static str, decode: bool) -> Result<()> {
    if len <= max {
        return Ok(());
    }
    if decode {
        Err(Error::Corruption(
            format!("corrupt auto_rag: {field} length {len} exceeds bound {max}").into(),
        ))
    } else {
        Err(Error::invalid_input(
            field,
            format!("length {len} exceeds bound {max}"),
        ))
    }
}

pub(super) fn check_lens(decode: bool, checks: &[(usize, usize, &'static str)]) -> Result<()> {
    for &(len, max, field) in checks {
        check_len(len, max, field, decode)?;
    }
    Ok(())
}

pub(super) fn encode_sealed<T: Serialize>(
    magic: &[u8],
    version: u16,
    hint: usize,
    value: &T,
) -> Result<Vec<u8>> {
    seal_versioned_frame(magic, version, ENDIAN, hint, |w| {
        encode_into(w.as_mut_vec(), value, AUTO_RAG_WIRE_CONFIG)
    })
}

pub(super) fn encode_sealed_with_prefix<T: Serialize>(
    prefix: &[u8],
    magic: &[u8],
    version: u16,
    hint: usize,
    value: &T,
) -> Result<Vec<u8>> {
    seal_versioned_frame_with_prefix(prefix, magic, version, ENDIAN, hint, |w| {
        encode_into(w.as_mut_vec(), value, AUTO_RAG_WIRE_CONFIG)
    })
}

pub(super) fn decode_sealed<'a, T: Deserialize<'a>>(
    bytes: &'a [u8],
    magic: &[u8],
    version: u16,
    label: &'static str,
) -> Result<T> {
    let reader = open_sealed_frame(bytes, magic, version, ENDIAN, label)?;
    decode_exact(
        WireInput::from_slice(reader.remaining()),
        AUTO_RAG_WIRE_CONFIG,
    )
}
