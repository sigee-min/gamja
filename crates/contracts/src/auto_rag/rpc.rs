//! Typed Auto-RAG RPCs for the private `/v1/autorag/*` routes.

use super::{
    AutoRagDlqPage, AutoRagPolicy, AutoRagPolicyDlqPage, AutoRagStatusReply, BucketAutoIndexStatus,
    PutBucketAutoIndexReq, ReconcileBucketAutoIndexResp,
};
use crate::{events::CloudEvent, table::TableId};
use model::binary::Magic;
use serde::{Deserialize, Serialize};

/// Canonical `:7000` RPC paths for Auto-RAG read, event, and admin operations.
pub const PATH_AUTORAG_READ: &str = "/v1/autorag/read";
pub const PATH_AUTORAG_EVENT: &str = "/v1/autorag/event";
pub const PATH_AUTORAG_ADMIN: &str = "/v1/autorag/admin";

pub const PATH_AUTORAG_EMBED_QUERY: &str = "/v1/autorag/embed-query";
pub const EMBED_QUERY_MS: u64 = 2000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexVersion {
    pub table: String,
    pub table_id: TableId,
    pub incarnation: u64,
    pub schema_version: u64,
    pub index: String,
    pub dimension: u16,
    pub binding: crate::table::EmbeddingBinding,
}

impl IndexVersion {
    pub fn resolve(schema: &crate::table::TableSchema, index: &str) -> model::Result<Self> {
        let (dimension, binding) = schema
            .vector_indexes
            .iter()
            .find(|v| v.name == index)
            .map(|v| (v.dimension, &v.embedding))
            .or_else(|| {
                schema
                    .multi_vector_indexes
                    .iter()
                    .find(|v| v.name == index)
                    .map(|v| (v.dimensions, &v.embedding))
            })
            .ok_or(model::Error::NotFound)?;
        let binding = binding.clone().ok_or(model::Error::InvalidArgument(
            "unbound index requires a vector".into(),
        ))?;
        binding.validate()?;
        if schema.incarnation == 0 {
            return Err(model::Error::conflict("missing index incarnation"));
        }
        Ok(Self {
            table: schema.name.clone(),
            table_id: schema.id,
            incarnation: schema.incarnation,
            schema_version: schema.schema_version,
            index: index.into(),
            dimension,
            binding,
        })
    }

    pub fn check_vector(&self, vector: &[f32]) -> Result<(), EmbedError> {
        if vector.len() != usize::from(self.dimension) || vector.iter().any(|x| !x.is_finite()) {
            return Err(EmbedError::InvalidResult);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EmbedError {
    Denied,
    StaleBinding,
    InvalidInput,
    InvalidResult,
    ProviderTimeout,
}

/// A warm lookup must prove that the version is still serving. Revalidation
/// takes no text and cannot invoke an embedder.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub enum QueryInput {
    Text(String),
    Revalidate,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmbedQuery {
    pub account: String,
    pub region: String,
    pub branch: Option<(crate::validation::BranchId, u64, u64)>,
    pub expected: IndexVersion,
    pub input: QueryInput,
    pub deadline_ms: u64,
}

impl std::fmt::Debug for EmbedQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmbedQuery").finish_non_exhaustive()
    }
}

impl EmbedQuery {
    pub fn remaining(&self) -> Result<std::time::Duration, EmbedError> {
        let ms = self.deadline_ms.saturating_sub(model::time::now_ms());
        if !(1..=EMBED_QUERY_MS).contains(&ms) {
            return Err(EmbedError::ProviderTimeout);
        }
        Ok(std::time::Duration::from_millis(ms))
    }
    pub fn validate(&self) -> Result<(), EmbedError> {
        self.remaining()?;
        if let QueryInput::Text(text) = &self.input
            && (text.len() > crate::table::MAX_TEXT_QUERY_BYTES || text.trim().is_empty())
        {
            return Err(EmbedError::InvalidInput);
        }
        if crate::authz::validate_namespace(&self.account).is_err()
            || self.region.is_empty()
            || self.region.len() > 64
            || !self
                .region
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return Err(EmbedError::Denied);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum QueryEmbedding {
    Vector(Vec<f32>),
    Current,
}
pub type EmbedReply = Result<(IndexVersion, QueryEmbedding), EmbedError>;

/// Maximum number of policy IDs in one status batch on the wire.
pub const MAX_AUTORAG_STATUS_BATCH: usize = 32;

/// Snapshot of the agent-local P2 Auto-RAG queue and execution counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRagQueueStats {
    pub enqueued_total: u64,
    pub dropped_full_total: u64,
    pub processed_events_total: u64,
    pub failed_events_total: u64,
    pub queue_len: usize,
}

/// Summary returned after replaying pending Auto-RAG DLQ entries.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRagDlqReplayReport {
    pub attempted: usize,
    pub recovered: usize,
    pub still_failing: usize,
    pub replayed_ids: Vec<String>,
}

/// Trusted Console supplies the authenticated principal on create only.
/// All other mutations compare the complete binding from the authorized read.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum PolicyMutation {
    Upsert {
        policy: Box<AutoRagPolicy>,
        provider_etag: Option<String>,
        principal: String,
        expected: Option<super::PolicyBinding>,
    },
    Delete {
        expected: super::PolicyBinding,
    },
    Replay {
        expected: super::PolicyBinding,
        entry_id: Option<String>,
        limit: usize,
    },
}

/// Typed binary-framed Auto-RAG request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum AutoRagRpcReq {
    EmbedQuery(Box<EmbedQuery>),
    Provider {
        account: String,
        request: crate::embedding::ProviderRequest,
    },
    Mutate {
        policy_id: String,
        change: PolicyMutation,
    },
    ListPolicies,
    GetStatus {
        policy_id: String,
    },
    /// Read one page in DLQ key order across all policies.
    ListAllDlq {
        /// Defaults to the maximum DLQ page size.
        #[serde(default)]
        limit: Option<usize>,
        /// Resume strictly after the supplied continuation cursor.
        #[serde(default)]
        after: Option<String>,
    },
    QueueStats,
    UpsertPolicy(AutoRagPolicy),
    EnsureTableAndUpsertPolicy {
        table_id: TableId,
        policy: AutoRagPolicy,
    },
    DeletePolicy {
        policy_id: String,
    },
    EnqueueEvent {
        event: CloudEvent,
        dataset_hint_id: Option<u64>,
    },
    ReplayDlq {
        policy_id: Option<String>,
        entry_id: Option<String>,
        limit: usize,
    },
    DrainNow,
    /// Read consecutive positions in this batch from one agent.
    GetStatuses {
        policy_ids: Vec<String>,
    },
    /// Read one policy's resources and requested DLQ page from one snapshot.
    ListPolicyDlq {
        policy_id: String,
        limit: Option<usize>,
        after: Option<String>,
    },
    /// Enable, update, or disable bucket auto-index (`bucket.<bucket>`).
    PutBucketAutoIndex(PutBucketAutoIndexReq),
    /// Inspect bucket auto-index status, generation, progress, and `other_policies`.
    GetBucketAutoIndex {
        bucket: String,
    },
    /// Run on-demand reconciliation for a bucket's auto-index policy.
    ReconcileBucketAutoIndex {
        bucket: String,
    },
    /// Delete the bucket's auto-index policy, metadata, and bound RAG generation tables.
    DeleteBucketAutoIndex {
        bucket: String,
    },
}

impl AutoRagRpcReq {
    /// Canonical `:7000` RPC route path for this operation.
    pub const fn rpc_path(&self) -> &'static str {
        match self {
            Self::EmbedQuery(_) => PATH_AUTORAG_EMBED_QUERY,
            Self::ListPolicies
            | Self::GetStatus { .. }
            | Self::GetStatuses { .. }
            | Self::ListAllDlq { .. }
            | Self::ListPolicyDlq { .. }
            | Self::QueueStats
            | Self::GetBucketAutoIndex { .. } => PATH_AUTORAG_READ,
            Self::EnqueueEvent { .. } => PATH_AUTORAG_EVENT,
            Self::Provider { .. }
            | Self::Mutate { .. }
            | Self::UpsertPolicy(_)
            | Self::EnsureTableAndUpsertPolicy { .. }
            | Self::DeletePolicy { .. }
            | Self::ReplayDlq { .. }
            | Self::DrainNow
            | Self::PutBucketAutoIndex(_)
            | Self::ReconcileBucketAutoIndex { .. }
            | Self::DeleteBucketAutoIndex { .. } => PATH_AUTORAG_ADMIN,
        }
    }
}

/// Typed binary-framed Auto-RAG reply.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum AutoRagRpcResp {
    Embedded(Box<EmbedReply>),
    Providers(Vec<crate::embedding::EmbeddingProviderSpec>),
    Replayed(AutoRagDlqReplayReport, Box<AutoRagStatusReply>),
    Policies(Vec<AutoRagPolicy>),
    Status(Option<Box<AutoRagStatusReply>>),
    Dlq(AutoRagDlqPage),
    QueueStats(AutoRagQueueStats),
    ReplayReport(AutoRagDlqReplayReport),
    Drained(usize),
    Unit,
    /// An ordered, nonempty prefix of the requested IDs. Missing policies occupy
    /// a `None` slot. A large first status may use the single-item `Status` reply.
    Statuses(Vec<Option<Box<AutoRagStatusReply>>>),
    PolicyDlq(AutoRagPolicyDlqPage),
    BucketAutoIndexStatus(Box<BucketAutoIndexStatus>),
    ReconcileBucketAutoIndex(ReconcileBucketAutoIndexResp),
}

crate::define_rpc_wire_codec! {
    magic: Magic::AutoRagRpcWire,
    req: AutoRagRpcReq => (encode_autorag_rpc_req, decode_autorag_rpc_req),
    resp: AutoRagRpcResp => (encode_autorag_rpc_resp, decode_autorag_rpc_resp),
}
