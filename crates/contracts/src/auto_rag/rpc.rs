//! Typed Auto-RAG RPCs for `/v1/autorag/read`, `/v1/autorag/event` and `/v1/autorag/admin`.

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

