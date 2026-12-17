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

use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian},
};

const CODEC_VERSION: u16 = 1;
const ENDIAN: Endian = Endian::Big;

const MAX_BUCKET_BYTES: usize = 256;
const MAX_TABLE_OR_INDEX_BYTES: usize = 256;
const MAX_MODEL_OR_TYPE_BYTES: usize = 512;
const MAX_ETAG_BYTES: usize = 1024;
const MAX_ERROR_BYTES: usize = 64 * 1024;
const MAX_PREALLOC: usize = 4096;

/// Safe upper bound for persisted Auto-RAG error summaries so both DLQ records
/// and inline `AutoRagStats` records always fit well inside `MAX_VALUE_BYTES` (64 KiB).
pub const MAX_BOUNDED_ERROR_BYTES: usize = 4096;

/// Bound an Auto-RAG failure message to [`MAX_BOUNDED_ERROR_BYTES`] at a UTF-8 char boundary.
pub fn bound_dlq_error(message: &str) -> String {
    const SUFFIX: &str = "...[truncated]";
    if message.len() <= MAX_BOUNDED_ERROR_BYTES {
        return message.to_owned();
    }
    model::text::truncate_utf8_with_suffix(message, MAX_BOUNDED_ERROR_BYTES - SUFFIX.len(), SUFFIX)
        .0
}

fn read_usize_u32(reader: &mut BinaryReader<'_>, field: &'static str) -> Result<usize> {
    let raw = reader.read_u32(ENDIAN)?;
    usize::try_from(raw).map_err(|_| {
        Error::Corruption(format!("corrupt auto_rag {field}: u32 exceeds usize").into())
    })
}

fn write_opt_str_u32(
    writer: &mut BinaryWriter,
    value: Option<&str>,
    max_len: usize,
    field: &'static str,
) -> Result<()> {
    match value {
        None => {
            writer.write_u8(0);
            Ok(())
        }
        Some(text) => {
            writer.write_u8(1);
            writer.write_str_u32(text, max_len, field, ENDIAN)
        }
    }
}

fn read_opt_str_u32(
    reader: &mut BinaryReader<'_>,
    max_len: usize,
    field: &'static str,
) -> Result<Option<String>> {
    match reader.read_u8()? {
        0 => Ok(None),
        1 => reader
            .read_str_u32(max_len, field, ENDIAN)
            .map(|s| Some(s.to_owned())),
        other => Err(Error::Corruption(
            format!("corrupt auto_rag {field}: invalid optional tag {other}").into(),
        )),
    }
}

