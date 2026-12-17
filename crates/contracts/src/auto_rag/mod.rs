#![forbid(unsafe_code)]
//! Storage-Native Auto-RAG domain contracts, SSRF-validated embed endpoint config,
//! policy bounds, incremental chunk tracking, and DLQ records.

pub mod bucket;
pub mod codec;
mod ownership;
mod policy;
pub use ownership::{PolicyBinding, PolicyOwner};
#[cfg(feature = "control")]
pub mod rpc;
mod status;

pub use crate::ssrf::validate_external_url as validate_embed_url;
pub use bucket::{
    AUTO_INDEX_GENERATION_RETIRED_CODE, AUTO_INDEX_ID_CONFLICT_CODE,
    AUTO_INDEX_TABLE_CONFLICT_CODE, AUTO_INDEX_UNSUPPORTED_TOPOLOGY_CODE, AUTO_RAG_CREATION_PREFIX,
    AUTO_RAG_DIRTY_PREFIX, AUTO_RAG_DOC_PREFIX, AUTO_RAG_JOB_PREFIX, AutoRagDocMeta,
    BucketAutoIndexCreationIntent, BucketAutoIndexJobRecord, BucketAutoIndexPhase,
    BucketAutoIndexStatus, DEFAULT_BACKFILL_CONCURRENCY, DEFAULT_GENERATION_DRAIN_MS,
    DEFAULT_RECONCILE_INTERVAL_MS, DeleteBucketAutoIndexReq, GenerationRetirement,
    GetBucketAutoIndexReq, MAX_BUCKET_GENERATION_HISTORY, PendingGeneration, PutBucketAutoIndexReq,
    ReconcileBucketAutoIndexReq, ReconcileBucketAutoIndexResp, RetiringGeneration,
    auto_index_generation_retired, auto_index_id_conflict, auto_index_table_conflict,
    auto_index_unsupported_topology, is_auto_index_id_conflict, is_auto_index_table_conflict,
    is_auto_index_unsupported_topology,
};
pub use policy::{
    AutoRagPolicy, BUCKET_AUTO_INDEX_POLICY_PREFIX, CreateAutoRagPolicyReq, DerivationFingerprint,
    MAX_AUTO_RAG_FILTER_RULES, MAX_AUTO_RAG_PROVIDER_ID_BYTES, SecretRef, SourceOwner,
    bucket_auto_index_policy_id, default_bucket_auto_index_table, is_bucket_auto_index_policy_id,
    validate_free_form_policy_id, validate_policy_id,
};
pub use status::{
    AutoRagDlqEntry, AutoRagDlqPage, AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicyDlqPage,
    AutoRagPolicySnapshot, AutoRagStats, AutoRagStatusReply, DLQ_PAGE_SIZE, DocChunkIndexRecord,
};

use crate::validation::validate_identifier;
use model::Result;

/// Maximum byte length of an Auto-RAG policy or DLQ entry identifier.
pub const MAX_AUTO_RAG_ID_BYTES: usize = 128;

/// Minimum allowed target chunk size in approximate tokens.
pub const MIN_AUTO_RAG_CHUNK_TOKENS: usize = 16;

/// Maximum allowed target chunk size in approximate tokens.
pub const MAX_AUTO_RAG_CHUNK_TOKENS: usize = 4096;

/// Default target chunk size in approximate tokens.
pub const DEFAULT_CHUNK_TOKENS: usize = 512;

/// Default overlap between adjacent text chunks in approximate tokens.
pub const DEFAULT_OVERLAP: usize = 64;

/// Maximum object payload byte size accepted by an Auto-RAG policy, event, and DLQ record (`256 MiB`).
pub const MAX_AUTO_RAG_OBJECT_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum pre-chunked `source_chunks` count accepted by an Auto-RAG event and DLQ record.
pub const MAX_AUTO_RAG_SOURCE_CHUNKS: usize = 1_000_000;

/// Default object payload cap (`16 MiB`).
pub const DEFAULT_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Default sparse BM25 index name for Auto-RAG target tables.
pub const DEFAULT_SPARSE_IDX: &str = "rag_bm25_idx";

/// Default dense vector index name for Auto-RAG target tables.
pub const DEFAULT_VECTOR_IDX: &str = "rag_dense_idx";

/// Reserved `volume::Store` keyspace prefix for Auto-RAG policy records.
pub const AUTO_RAG_POLICY_PREFIX: &[u8] = b"\x82rag_policy/";

/// Reserved `volume::Store` keyspace prefix for Auto-RAG policy statistics.
pub const AUTO_RAG_STATS_PREFIX: &[u8] = b"\x82rag_stats/";

/// Reserved `volume::Store` keyspace prefix for Auto-RAG document chunk index records.
pub const AUTO_RAG_IDX_PREFIX: &[u8] = b"\x82rag_idx/";

/// Per-object publication decisions, pin receipts and immutable release intents.
pub const AUTO_RAG_PUBLICATION_PREFIX: &[u8] = b"\x82rag_publish/";
/// Pins and immutable retirement records share a table and operation scope.
pub fn publication_pin_prefix(table: u64, operation: &[u8; 32]) -> Vec<u8> {
    [
        AUTO_RAG_PUBLICATION_PREFIX,
        b"pin/",
        &table.to_be_bytes(),
        operation,
    ]
    .concat()
}

/// Only full release keys can authorize replay. Acquisition ordinals have
/// a four-byte suffix and never authorize a decrement on deletion.
pub fn publication_release_suffix(key: &[u8]) -> Option<&[u8]> {
    use crate::slab::release_intent::{RELEASE_INTENT_KEY_LEN, RELEASE_INTENT_PREFIX};
    let suffix = key
        .strip_prefix(AUTO_RAG_PUBLICATION_PREFIX)?
        .strip_prefix(b"pin/")?
        .get(8 + 32..)?;
    (suffix.len() == RELEASE_INTENT_KEY_LEN && suffix.starts_with(RELEASE_INTENT_PREFIX))
        .then_some(suffix)
}

/// Reserved `volume::Store` keyspace prefix for Auto-RAG dead-letter queue entries.
pub const AUTO_RAG_DLQ_PREFIX: &[u8] = b"\x82rag_dlq/";

fn validate_rag_id(id: &str, err: &'static str) -> Result<()> {
    validate_identifier(id, MAX_AUTO_RAG_ID_BYTES, err)
}

