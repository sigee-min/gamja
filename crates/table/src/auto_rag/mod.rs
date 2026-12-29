#![forbid(unsafe_code)]
//! Storage-Native Auto-RAG core: format-aware UTF-8 chunker, FastCDC/BLAKE3 incremental
//! chunk diffing, 2-mode Table+Vector indexer, and async P2 outbox worker with `\x82rag_dlq/`.

mod catchup;
mod embedding;
pub use embedding::DeterministicV1;
pub(crate) mod publication;
pub use publication::IndexImage;
pub use publication::{TargetChange, TargetRevision, source::SourceAuthority};
pub(crate) mod chunker;
pub(crate) mod diff;
pub(crate) mod indexer;
mod schema;
mod store;
pub(crate) mod worker;
mod worker_gen;

pub use chunker::{ContentFormat, TextChunk, approx_token_count, chunk_bytes, chunk_text};
pub use diff::{
    SourceChunk, SourceChunkDiff, blake3_hex, diff_source_chunks, from_exact_source_chunks,
    split_fastcdc_source_chunks,
};
pub use indexer::{
    AutoRagIndexer, AutoRagTableTarget, Embedder, IndexObjectRequest, IndexedObjectOutcome,
    PolicyRevisionSuperseded, chunk_sort_key, default_rag_table_schema, ensure_rag_table,
    object_partition_key,
};
pub use schema::validate_rag_target;
pub use worker::{AutoRagProcessOutcome, AutoRagWorker, PolicySnapshot, VisiblePage};
pub use worker_gen::StagedBackfillChunk;

/// Stable BLAKE3 digest of the UTF-8 source identity (bucket, NUL, object key).
/// Shared by metadata index keys and hashed chunk partition keys; preserve the input bytes.
fn object_digest(bucket: &str, object_key: &str) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(bucket.as_bytes());
    hasher.update(b"\0");
    hasher.update(object_key.as_bytes());
    hasher.finalize()
}

fn object_digest_hex(bucket: &str, object_key: &str) -> String {
    model::hex::encode(object_digest(bucket, object_key).as_bytes())
}
