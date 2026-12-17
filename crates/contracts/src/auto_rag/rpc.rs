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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc_wire::encode_rpc_wire;
    use model::Result;
    use model::binary::contract::assert_codec_contract;

    #[test]
    fn retired_mutations_and_replies_are_invalid_on_the_wire() -> Result<()> {
        use serde_json::json;
        for change in [
            json!("Preflight"),
            json!({"Adopt":{"principal":"alice"}}),
            json!({"Activate":{"expected":{}}}),
            json!({"Rebind":{}}),
        ] {
            let req = json!({"Mutate":{"policy_id":"docs","change":change}});
            let wire = encode_rpc_wire(Magic::AutoRagRpcWire, &req)?;
            assert!(decode_autorag_rpc_req(&wire).is_err());
        }
        let wire = encode_rpc_wire(Magic::AutoRagRpcWire, &json!({"Preflight":[]}))?;
        assert!(decode_autorag_rpc_resp(&wire).is_err());
        assert!(
            serde_json::from_value::<crate::auto_rag::PolicyOwner>(json!({"Staged":"alice"}))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn autorag_rpc_wire_codec_contract() {
        let req = AutoRagRpcReq::QueueStats;
        let resp = AutoRagRpcResp::QueueStats(AutoRagQueueStats::default());
        assert_codec_contract(&req, encode_autorag_rpc_req, decode_autorag_rpc_req);
        assert_codec_contract(&resp, encode_autorag_rpc_resp, decode_autorag_rpc_resp);
    }

    #[test]
    fn autorag_dlq_page_codec_contract() {
        let cursor = "policy-1/entry-1".to_owned();
        let req = AutoRagRpcReq::ListAllDlq {
            limit: Some(2),
            after: Some(cursor.clone()),
        };
        let resp = AutoRagRpcResp::Dlq(AutoRagDlqPage {
            entries: Vec::new(),
            next_cursor: Some(cursor),
        });
        assert_codec_contract(&req, encode_autorag_rpc_req, decode_autorag_rpc_req);
        assert_codec_contract(&resp, encode_autorag_rpc_resp, decode_autorag_rpc_resp);
    }

    #[test]
    fn autorag_policy_dlq_page_codec_contract() {
        let req = AutoRagRpcReq::ListPolicyDlq {
            policy_id: "policy-1".to_owned(),
            limit: Some(1),
            after: Some("policy-1/entry-1".to_owned()),
        };
        let resp = AutoRagRpcResp::PolicyDlq(AutoRagPolicyDlqPage {
            policy: super::super::AutoRagPolicySnapshot {
                binding: None,
                policy_id: "policy-1".to_owned(),
                source_bucket: "docs".to_owned(),
                prefix_filter: "public/".to_owned(),
                target_table: "chunks".to_owned(),
            },
            page: AutoRagDlqPage {
                entries: Vec::new(),
                next_cursor: Some("policy-1/entry-2".to_owned()),
            },
        });
        assert_codec_contract(&req, encode_autorag_rpc_req, decode_autorag_rpc_req);
        assert_codec_contract(&resp, encode_autorag_rpc_resp, decode_autorag_rpc_resp);
    }

    #[test]
    fn autorag_status_batch_codec_contract() {
        let req = AutoRagRpcReq::GetStatuses {
            policy_ids: vec!["policy-1".to_owned()],
        };
        let resp = AutoRagRpcResp::Statuses(vec![None]);
        assert_codec_contract(&req, encode_autorag_rpc_req, decode_autorag_rpc_req);
        assert_codec_contract(&resp, encode_autorag_rpc_resp, decode_autorag_rpc_resp);
    }

    #[test]
    fn bucket_auto_index_rpc_wire_codec_contract() {
        use crate::auto_rag::{BucketAutoIndexPhase, BucketAutoIndexStatus, PutBucketAutoIndexReq};
        let req = AutoRagRpcReq::PutBucketAutoIndex(PutBucketAutoIndexReq {
            bucket: "docs".into(),
            enabled: true,
            target_table: Some("rag.docs".into()),
            provider_id: Some("prov-a".into()),
            sparse_bm25: Some(true),
            include_prefixes: Some(vec!["guides/".into()]),
            include_suffixes: Some(vec![".md".into()]),
            max_object_bytes: Some(1 << 20),
        });
        let resp = AutoRagRpcResp::BucketAutoIndexStatus(Box::new(BucketAutoIndexStatus {
            revision: 1,
            incarnation: None,
            bucket: "docs".into(),
            policy_id: "bucket.docs".into(),
            enabled: true,
            target_table: "rag.docs".into(),
            provider_id: Some("prov-a".into()),
            include_prefixes: vec!["guides/".into()],
            include_suffixes: vec![".md".into()],
            max_object_bytes: 1 << 20,
            state: BucketAutoIndexPhase::Backfilling,
            indexed: 10,
            pending: 90,
            failed: 0,
            generation: 0,
            provider_fingerprint: "fp-0".into(),
            last_reconciled_ms: None,
            other_policies: vec!["custom-1".into()],
        }));
        assert_codec_contract(&req, encode_autorag_rpc_req, decode_autorag_rpc_req);
        assert_codec_contract(&resp, encode_autorag_rpc_resp, decode_autorag_rpc_resp);
    }
}
