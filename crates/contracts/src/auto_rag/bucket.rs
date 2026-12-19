#![forbid(unsafe_code)]
//! Bucket Auto-Index toggle DTOs, typed conflict helpers, generation lifecycle records,
//! and key-ordered document metadata contracts.

use super::{MAX_AUTO_RAG_FILTER_RULES, MAX_AUTO_RAG_OBJECT_BYTES, MAX_AUTO_RAG_PROVIDER_ID_BYTES};
use crate::{
    table::{TableId, TableName},
    validation::{
        MAX_OBJECT_KEY_BYTES, non_empty_text, validate_bucket_name, validate_identifier,
        validate_no_control_chars,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexImage {
    pub owner: [u8; 32],
    pub observed: Option<super::AutoRagPolicy>,
    pub next: Option<super::AutoRagPolicy>,
    pub prior_job: Option<BucketAutoIndexJobRecord>,
    pub job: Option<BucketAutoIndexJobRecord>,
    pub ddl: Option<crate::table::ddl_publication::Plan>,
}

impl IndexImage {
    pub fn encode(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(Error::backend)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice(bytes).map_err(Error::backend)
    }
    pub fn stamp(&self, prior: bool) -> Vec<u8> {
        let mut stamp = self.owner.to_vec();
        if let Some(plan) = &self.ddl
            && (!prior || self.prior_job.is_some())
        {
            stamp.extend(plan.schema.id.get().to_be_bytes());
            stamp.extend(plan.schema.incarnation.to_be_bytes());
        }
        stamp
    }
}

/// Reserved `volume::Store` keyspace prefix for persisted bucket auto-index job state.
pub const AUTO_RAG_JOB_PREFIX: &[u8] = b"\x82rag_job/";

/// Creation intent retained until the bound table and bucket job have both committed.
pub const AUTO_RAG_CREATION_PREFIX: &[u8] = b"\x82rag_create/";

/// Marks a policy created by disabling auto-index before its target table exists.
pub const AUTO_RAG_DISABLED_RESERVATION_PREFIX: &[u8] = b"\x82rag_disabled_reservation/";

/// Reserved `volume::Store` keyspace prefix for key-ordered document ETag metadata
/// (`\x82rag_doc/<policy_id>/g<gen>/<object_key>`), enabling bounded-memory reconciliation.
pub const AUTO_RAG_DOC_PREFIX: &[u8] = b"\x82rag_doc/";

/// Pending reindex changes, keyed by policy, generation and object key.
pub const AUTO_RAG_DIRTY_PREFIX: &[u8] = b"\x82rag_dirty/";

/// Canonical conflict error code when `bucket.<bucket>` already exists with a different `source_bucket`.
pub const AUTO_INDEX_ID_CONFLICT_CODE: &str = "AutoIndexIdConflict";

/// Canonical conflict error code when the target RAG table already exists and is not bound to this policy.
pub const AUTO_INDEX_TABLE_CONFLICT_CODE: &str = "AutoIndexTableConflict";

/// Wire error code for a point-in-time query whose generation has been retired.
pub const AUTO_INDEX_GENERATION_RETIRED_CODE: &str = "AutoIndexGenerationRetired";

/// A retired generation cannot become queryable by retrying against another replica.
pub fn auto_index_generation_retired(table: &str, generation: u64) -> Error {
    Error::InvalidArgument(
        format!("{AUTO_INDEX_GENERATION_RETIRED_CODE}: table '{table}' generation {generation} is unavailable").into()
    )
}

/// Error code for operations that require single-node bucket auto-index support.
pub const AUTO_INDEX_UNSUPPORTED_TOPOLOGY_CODE: &str = "AutoIndexUnsupportedTopology";

/// Return the wire-compatible refusal for an enrolled agent.
pub fn auto_index_unsupported_topology() -> Error {
    Error::InvalidArgument(
        format!(
            "{AUTO_INDEX_UNSUPPORTED_TOPOLOGY_CODE}: bucket auto-index requires a single-node agent"
        )
        .into(),
    )
}

/// Identify the topology refusal after transport error decoding.
pub fn is_auto_index_unsupported_topology(err: &Error) -> bool {
    matches!(err, Error::InvalidArgument(message)
        if message.split_once(':').is_some_and(|(code, _)| code == AUTO_INDEX_UNSUPPORTED_TOPOLOGY_CODE))
}

/// Default bounded backfill concurrency per bucket.
pub const DEFAULT_BACKFILL_CONCURRENCY: usize = 4;

/// Default periodic reconciliation interval (6 hours).
pub const DEFAULT_RECONCILE_INTERVAL_MS: u64 = 6 * 3600 * 1000;

/// Maximum historical and draining generations in one bounded bucket binding record.
pub const MAX_BUCKET_GENERATION_HISTORY: usize = 1024;

/// Default minimum drain window before dropping a retired generation table
/// (`>= 300s max request timeout + 30s clock skew`).
pub const DEFAULT_GENERATION_DRAIN_MS: u64 = 330_000;

/// Construct a fail-closed `AutoIndexIdConflict` error.
pub fn auto_index_id_conflict(detail: impl std::fmt::Display) -> Error {
    Error::Conflict(format!("{AUTO_INDEX_ID_CONFLICT_CODE}: {detail}").into())
}

/// Construct a fail-closed `AutoIndexTableConflict` error.
pub fn auto_index_table_conflict(detail: impl std::fmt::Display) -> Error {
    Error::Conflict(format!("{AUTO_INDEX_TABLE_CONFLICT_CODE}: {detail}").into())
}

/// Returns `true` when `err` is an [`AUTO_INDEX_ID_CONFLICT_CODE`] conflict.
pub fn is_auto_index_id_conflict(err: &Error) -> bool {
    matches!(err, Error::Conflict(msg) if msg.contains(AUTO_INDEX_ID_CONFLICT_CODE))
}

/// Returns `true` when `err` is an [`AUTO_INDEX_TABLE_CONFLICT_CODE`] conflict.
pub fn is_auto_index_table_conflict(err: &Error) -> bool {
    matches!(err, Error::Conflict(msg) if msg.contains(AUTO_INDEX_TABLE_CONFLICT_CODE))
}

macro_rules! put_bucket_auto_index_types {
    ($req:ident : $req_ty:ty; $($opt:ident : $opt_ty:ty),* $(,)?) => {
        /// Request payload for `PutBucketAutoIndex` (`PUT /{bucket}?gamja-auto-index`).
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct PutBucketAutoIndexReq {
            pub bucket: String,
            pub $req: $req_ty,
            $(#[serde(default, skip_serializing_if = "Option::is_none")] pub $opt: $opt_ty,)*
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct PutBucketAutoIndexHttpBody {
            #[serde(default)]
            bucket: Option<String>,
            $req: $req_ty,
            $(#[serde(default)] $opt: $opt_ty,)*
        }

        impl PutBucketAutoIndexReq {
            /// Parse an HTTP PUT body (`bucket` optional) and bind it to the URL `bucket`.
            pub fn from_http_json(url_bucket: String, body: &[u8]) -> Result<Self> {
                let parsed: PutBucketAutoIndexHttpBody =
                    serde_json::from_slice(body).map_err(|err| {
                        Error::InvalidArgument(format!("invalid JSON body: {err}").into())
                    })?;
                if parsed.bucket.as_deref().is_some_and(|b| b != url_bucket) {
                    return Err(Error::InvalidArgument(
                        "body bucket does not match URL bucket".into(),
                    ));
                }
                Ok(Self {
                    bucket: url_bucket,
                    $req: parsed.$req,
                    $($opt: parsed.$opt,)*
                })
            }
        }
    };
}

put_bucket_auto_index_types! {
    enabled: bool;
    target_table: Option<String>,
    provider_id: Option<String>,
    sparse_bm25: Option<bool>,
    include_prefixes: Option<Vec<String>>,
    include_suffixes: Option<Vec<String>>,
    max_object_bytes: Option<u64>,
}

impl PutBucketAutoIndexReq {
    pub fn validate(&self) -> Result<()> {
        validate_bucket_name(&self.bucket)?;
        if let Some(table) = &self.target_table {
            TableName::validate_str(table)?;
        }
        if let Some(provider_id) = &self.provider_id {
            validate_identifier(
                provider_id,
                MAX_AUTO_RAG_PROVIDER_ID_BYTES,
                "invalid Auto-RAG provider_id",
            )?;
        }
        if let Some(prefixes) = &self.include_prefixes {
            if prefixes.len() > MAX_AUTO_RAG_FILTER_RULES {
                return Err(Error::InvalidArgument(
                    "include_prefixes exceeds maximum of 64 entries".into(),
                ));
            }
            for pfx in prefixes {
                validate_no_control_chars(
                    pfx,
                    MAX_OBJECT_KEY_BYTES,
                    "invalid Auto-RAG include_prefix",
                )?;
            }
        }
        if let Some(suffixes) = &self.include_suffixes {
            if suffixes.len() > MAX_AUTO_RAG_FILTER_RULES {
                return Err(Error::InvalidArgument(
                    "include_suffixes exceeds maximum of 64 entries".into(),
                ));
            }
            for sfx in suffixes {
                non_empty_text(sfx, MAX_OBJECT_KEY_BYTES, "invalid Auto-RAG include_suffix")?;
            }
        }
        if let Some(max_bytes) = self.max_object_bytes
            && (max_bytes == 0 || max_bytes > MAX_AUTO_RAG_OBJECT_BYTES)
        {
            return Err(Error::InvalidArgument(
                "max_object_bytes must be within 1..=268435456 (256 MiB)".into(),
            ));
        }
        Ok(())
    }
}

/// Request payload for `GetBucketAutoIndex`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetBucketAutoIndexReq {
    pub bucket: String,
}

/// Request payload for `ReconcileBucketAutoIndex`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileBucketAutoIndexReq {
    pub bucket: String,
}

/// Request payload for `DeleteBucketAutoIndex`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteBucketAutoIndexReq {
    pub bucket: String,
}

/// High-level lifecycle phase reported by `GetBucketAutoIndex`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BucketAutoIndexPhase {
    #[default]
    Disabled,
    Backfilling,
    Reindexing,
    Ready,
    Reconciling,
    Error,
}

/// Public status reply returned by `GetBucketAutoIndex` and `PutBucketAutoIndex`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketAutoIndexStatus {
    /// Zero only when no configuration exists. Independent of backfill progress.
    #[serde(default)]
    pub revision: u64,
    /// Absent on unbound legacy configurations. Never authorize a stack write by revision alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incarnation: Option<crate::Ulid>,
    pub bucket: String,
    pub policy_id: String,
    pub enabled: bool,
    pub target_table: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_suffixes: Vec<String>,
    pub max_object_bytes: u64,
    pub state: BucketAutoIndexPhase,
    pub indexed: u64,
    pub pending: u64,
    pub failed: u64,
    pub generation: u64,
    pub provider_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reconciled_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_policies: Vec<String>,
}

/// Summary returned by on-demand `ReconcileBucketAutoIndex`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileBucketAutoIndexResp {
    pub bucket: String,
    pub policy_id: String,
    pub generation: u64,
    pub enqueued_missing_or_stale: u64,
    pub deleted_orphans: u64,
    pub reconciled_at_ms: u64,
}

/// Durable retirement fence for an owned generation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum GenerationRetirement {
    #[default]
    Pending,
    Retiring,
    Dropped,
}

/// Historical generation or an abandoned staging table awaiting cleanup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetiringGeneration {
    pub generation: u64,
    pub table_id: TableId,
    /// None for a staging table that never served queries.
    pub activated_at: Option<u64>,
    pub state: GenerationRetirement,
    pub owned: bool,
    pub swapped_at_ms: u64,
    pub drain_until_ms: u64,
}

/// In-progress next generation being backfilled into a hidden table before atomic swap.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingGeneration {
    pub generation: u64,
    pub table_id: TableId,
    pub provider_fingerprint: String,
    pub cursor_after_key: Option<String>,
    pub indexed: u64,
    pub pending: u64,
    pub failed: u64,
}

/// Immutable catalog identity of a bucket table being created.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketAutoIndexCreationIntent {
    pub target_table: String,
    pub incarnation: u64,
    pub provider_fingerprint: String,
}

/// Durable bucket auto-index backfill, generation lifecycle, and reconciliation state
/// persisted under `\x82rag_job/<bucket>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketAutoIndexJobRecord {
    pub bucket: String,
    pub policy_id: String,
    pub target_table: String,
    pub active_generation: u64,
    pub active_table_id: TableId,
    /// Borrowed tables never participate in destructive lifecycle operations.
    pub owned: bool,
    pub activated_at: u64,
    pub active_provider_fingerprint: String,
    pub backfill_cursor_after_key: Option<String>,
    pub backfill_done: bool,
    pub backfill_indexed: u64,
    pub backfill_pending: u64,
    pub backfill_failed: u64,
    pub pending_generation: Option<PendingGeneration>,
    pub retiring_generations: Vec<RetiringGeneration>,
    pub last_reconciled_ms: Option<u64>,
    pub updated_at_ms: u64,
}

/// Lightweight key-ordered document metadata persisted under
/// `\x82rag_doc/<policy_id>/g<gen>/<object_key>` for streaming key-ordered reconciliation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoRagDocMeta {
    pub etag: Option<String>,
    pub indexed_at_ms: u64,
}
