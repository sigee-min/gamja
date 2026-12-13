#![forbid(unsafe_code)]
//! 2-mode Auto-RAG indexing engine (Zero-Egress Local BM25+Payload vs Dense+Sparse Hybrid)
//! with incremental chunk diff reuse and atomic `DeleteObject` cleanup.

mod batch;
mod pipeline;
#[cfg(test)]
mod tests;

use super::{TargetChange, TargetRevision};

use super::object_digest_hex;
use crate::engine::TableEngine;
use contracts::{
    auto_rag::{AutoRagPolicy, DocChunkIndexRecord},
    table::{MAX_PARTITION_KEY_BYTES, TableId, TableName, TablePort, TableSchema},
};
use model::{Error, Result, cdc::FastCdcParams};
use std::rc::Rc;

pub use crate::auto_rag::schema::{default_rag_table_schema, ensure_rag_table};

/// Target table lookup and mutation port used by [`AutoRagIndexer`] and
/// [`crate::auto_rag::AutoRagWorker`].
///
/// Defaults to the local [`TableEngine`] for standalone single-store callers and binds to
/// `MicroStoreTableRouter` in multi-shard `gamja-agent` nodes so indexing routes chunks directly
/// to `policy.target_table`'s owning shard regardless of which shard stores the policy metadata.
pub trait AutoRagTableTarget: TablePort + Send + Sync {
    /// Standalone mutations require a durable metadata owner.
    fn publication_owner(&self) -> Result<&TableEngine> {
        Err(Error::FeatureNotActive)
    }

    fn target_revision(&self, table: TableId, object: &[u8; 32]) -> Result<TargetRevision>;

    fn settle_publication(&self, table: TableId, operation: TargetRevision) -> Result<()>;

    /// Apply all projections and the revision in one guarded transaction.
    fn publish_object(&self, change: TargetChange<'_>) -> Result<()>;

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema>;

    fn get_table_schema_by_id(&self, table_id: TableId) -> Result<TableSchema>;
}

impl AutoRagTableTarget for TableEngine {
    fn publication_owner(&self) -> Result<&TableEngine> {
        Ok(self)
    }
    fn target_revision(&self, table: TableId, object: &[u8; 32]) -> Result<TargetRevision> {
        self.read_object_revision(table, object)
    }
    fn settle_publication(&self, table: TableId, operation: TargetRevision) -> Result<()> {
        self.settle_object_pins(table, operation)
    }
    fn publish_object(&self, change: TargetChange<'_>) -> Result<()> {
        self.apply_object_change(change)
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        TableEngine::get_table_schema_by_name(self, name).map(|s| (*s).clone())
    }

    fn get_table_schema_by_id(&self, table_id: TableId) -> Result<TableSchema> {
        TableEngine::get_table_schema(self, table_id).map(|s| (*s).clone())
    }
}

/// Bounded batch size for P2 dense embedding requests.
pub const DEFAULT_EMBED_BATCH_SIZE: usize = 32;

/// Embedding provider abstraction for Mode 2 dense+sparse hybrid indexing.
///
/// Kept transport-agnostic inside `crates/table` so no HTTP client dependencies enter the
/// storage engine crate; HTTP adapters live in upper gateway/controller crates.
pub trait ChunkEmbedder: Send + Sync {
    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>>;
}

/// Typed sentinel error returned by a policy-fenced [`ChunkEmbedder`] when the
/// policy revision was superseded before outbound embedding dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyRevisionSuperseded;

impl std::fmt::Display for PolicyRevisionSuperseded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("auto-rag policy revision superseded before outbound embedding")
    }
}

impl std::error::Error for PolicyRevisionSuperseded {}

impl PolicyRevisionSuperseded {
    /// Wrap this sentinel in [`model::Error::Backend`] so callers can match it by concrete type.
    pub fn into_error(self) -> Error {
        Error::backend(self)
    }

    /// Returns `true` only when `err` carries a [`PolicyRevisionSuperseded`] sentinel.
    pub fn is_err(err: &Error) -> bool {
        matches!(err, Error::Backend(inner) if inner.is::<Self>())
    }
}

/// Default zero-egress embedder used when no dense embedding backend is wired.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopEmbedder;

impl ChunkEmbedder for NoopEmbedder {
    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        Err(Error::InvalidArgument(
            "dense embedding requested but NoopEmbedder is configured".into(),
        ))
    }
}

/// Deterministic Table partition key (`rag#<bucket>#<object_key>`, hashed if > 2048 bytes).
pub fn object_partition_key(bucket: &str, object_key: &str) -> String {
    let candidate = format!("rag#{bucket}#{object_key}");
    if candidate.len() <= MAX_PARTITION_KEY_BYTES {
        candidate
    } else {
        let digest = object_digest_hex(bucket, object_key);
        format!("rag#{bucket}#h#{digest}")
    }
}

/// Deterministic Table sort key (`chunk#<idx:06>`).
pub fn chunk_sort_key(chunk_index: usize) -> String {
    format!("chunk#{chunk_index:06}")
}

/// Input parameters for [`AutoRagIndexer::index_object`].
#[derive(Clone, Copy, Debug)]
pub struct IndexObjectRequest<'a> {
    pub policy: &'a AutoRagPolicy,
    pub bucket: &'a str,
    pub object_key: &'a str,
    pub etag: Option<&'a str>,
    pub content_type: Option<&'a str>,
    pub payload: &'a [u8],
    pub exact_source_chunks: Option<&'a [Vec<u8>]>,
    pub prev_record: Option<&'a DocChunkIndexRecord>,
    pub now_ms: u64,
}

/// Summary returned by [`AutoRagIndexer::index_object`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedObjectOutcome {
    pub record: DocChunkIndexRecord,
    pub indexed_chunks: u64,
    pub skipped_unchanged_chunks: u64,
}

pub(super) struct PlannedChunk<'a> {
    pub(super) text: Rc<String>,
    pub(super) chunk_hash: Rc<String>,
    pub(super) source_chunk_hash: &'a str,
    pub(super) cached_emb: Option<Rc<Vec<f32>>>,
}

/// Incremental 2-mode Auto-RAG indexer writing chunk items into an [`AutoRagTableTarget`].
pub struct AutoRagIndexer<'a> {
    pub(super) target: &'a dyn AutoRagTableTarget,
    pub(super) embedder: &'a dyn ChunkEmbedder,
    pub(super) fastcdc: FastCdcParams,
    pub(super) embed_batch_size: usize,
}

impl<'a> AutoRagIndexer<'a> {
    pub fn new(
        target: &'a dyn AutoRagTableTarget,
        embedder: &'a dyn ChunkEmbedder,
        fastcdc: FastCdcParams,
    ) -> Self {
        Self {
            target,
            embedder,
            fastcdc,
            embed_batch_size: DEFAULT_EMBED_BATCH_SIZE,
        }
    }

    pub fn with_embed_batch_size(mut self, batch_size: usize) -> Self {
        self.embed_batch_size = batch_size.max(1);
        self
    }
}
