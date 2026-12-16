//! Multi-seed `gamja-controller:7443` mTLS client with leader redirect & quorum failover.

mod binary;
mod delivery;
mod enroll;
#[cfg(test)]
mod heartbeat_tests;
mod rpc;

pub use rpc::ConsensusPeerClient;

use super::types::{
    ErasureStatusReply, LivenessDeltaReply, PlacementPolicyGetRequest, PromotionAuditReply,
    PromotionAuditRequest, TreePositionReply, TreePositionRequest,
};
use crate::rpc::http_ctrl::HttpCtrlClient;
use contracts::{
    controller::{
        AdminOpReply, AdminOpRequest, AggregatedLivenessReport, AuditListReply, AuditListRequest,
        ClusterSnapshot, DrainNodeReply, DrainNodeRequest, ErasurePolicyUpdate, ForceRecoverReply,
        ForceRecoverRequest, HeartbeatBatchReply, HeartbeatBatchRequest, HeartbeatReply,
        HeartbeatRequest, IssuedCertListReply, IssuedCertListRequest, IssuedJoinToken,
        JoinTokenSpec, JoinTokenSummary, PlacementPolicyRecord, RevokeCertReply, RevokeCertRequest,
        RevokeJoinTokenRequest, WatchTopologyDeltaReply, WatchTopologyDeltaRequest, binary_codec,
        validate_node_id,
    },
    events::CloudEvent,
    replication::ReplicaId,
};
use model::Result;
use parking_lot::RwLock;
use std::{sync::Arc, time::Duration};

pub(super) const MAX_CTRL_REPLY_BYTES: usize = 8 * 1024 * 1024;
pub(super) const DEFAULT_CTRL_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct ControllerClientInner {
    pub(super) seeds: Vec<String>,
    pub(super) preferred_leader: Option<String>,
    pub(super) http: HttpCtrlClient,
    pub(super) spiffe_uri: Option<String>,
    pub(super) timeout: Duration,
    /// `(replica_id, descriptor_hash)` the controller last accepted; steady-state heartbeats
    /// omit the static `NodeDescriptor` while it matches (cleared on error / `missing_descriptors`).
    pub(super) acked_descriptor: Option<(ReplicaId, u64)>,
}

/// Thread-safe, multi-seed mTLS client for `gamja-controller:7443`.
///
/// Follows HTTP `421` [`contracts::controller::LeaderRedirect`] hints and fails over across the
/// configured controller seeds. Mutations move to another seed only after a definite
/// non-delivery; an attempt that may have been applied returns
/// [`model::Error::OutcomeUnknown`] instead of being replayed (see `delivery`).
#[derive(Clone)]
pub struct ControllerClient {
    pub(super) inner: Arc<RwLock<ControllerClientInner>>,
}

impl ControllerClient {
    /// Send a single-node binary heartbeat, attaching the static `NodeDescriptor` only on first
    /// registration, on descriptor change, or when the controller lists this replica in
    /// `missing_descriptors` (e.g. after controller restart / leader failover).
    pub fn heartbeat(&self, request: &HeartbeatRequest) -> Result<HeartbeatReply> {
        request.validate()?;
        let replica_id = request.status.replica_id;
        let mut batch = binary::heartbeat_request_to_batch(request)?;
        let descriptor_hash = batch.entries[0].descriptor_hash;
        let descriptor = batch.entries[0].descriptor.take();
        if self.inner.read().acked_descriptor != Some((replica_id, descriptor_hash)) {
            batch.entries[0].descriptor = descriptor.clone();
        }
        let mut reply = self.heartbeat_descriptor_batch(&batch)?;
        if reply.missing_descriptors.contains(&replica_id) {
            if batch.entries[0].descriptor.is_some() {
                return Err(model::Error::Conflict(
                    "controller rejected attached heartbeat NodeDescriptor".into(),
                ));
            }
            batch.entries[0].descriptor = descriptor;
            reply = self.heartbeat_descriptor_batch(&batch)?;
            if reply.missing_descriptors.contains(&replica_id) {
                self.inner.write().acked_descriptor = None;
                return Err(model::Error::Conflict(
                    "controller rejected attached heartbeat NodeDescriptor".into(),
                ));
            }
        }
        self.inner.write().acked_descriptor = Some((replica_id, descriptor_hash));
        let desired_state = reply
            .desired_states
            .iter()
            .find(|d| d.replica_id == replica_id)
            .map(|d| d.desired_state);
        Ok(HeartbeatReply {
            revision: reply.revision,
            server_time_ms: reply.server_time_ms,
            desired_state,
            domain_revisions: reply.domain_revisions,
        })
    }

    /// Fail-closed wrapper: any transport error forgets the acked descriptor so the next
    /// heartbeat re-attaches it.
    fn heartbeat_descriptor_batch(
        &self,
        batch: &HeartbeatBatchRequest,
    ) -> Result<HeartbeatBatchReply> {
        self.heartbeat_batch(batch).inspect_err(|_| {
            self.inner.write().acked_descriptor = None;
        })
    }

    pub fn heartbeat_batch(&self, request: &HeartbeatBatchRequest) -> Result<HeartbeatBatchReply> {
        request.validate()?;
        let payload = binary_codec::encode_heartbeat_batch_request(request)?;
        self.query_binary(
            "/v1/ctrl/heartbeat",
            payload,
            None,
            binary_codec::decode_heartbeat_batch_reply,
        )
    }

    pub fn cluster_snapshot(&self) -> Result<ClusterSnapshot> {
        self.query_json("/v1/ctrl/cluster/snapshot", &serde_json::json!({}), None)
    }

    pub fn issue_join_token(&self, spec: &JoinTokenSpec) -> Result<IssuedJoinToken> {
        spec.validate()?;
        self.post_json("/v1/ctrl/tokens/issue", spec, None)
    }

    pub fn issue_join_token_with_request_id(
        &self,
        spec: &JoinTokenSpec,
        request_id: &str,
    ) -> Result<IssuedJoinToken> {
        spec.validate()?;
        self.post_json_with_request_id("/v1/ctrl/tokens/issue", spec, request_id, None)
    }

    pub fn list_join_tokens(&self) -> Result<Vec<JoinTokenSummary>> {
        self.query_json("/v1/ctrl/tokens/list", &serde_json::json!({}), None)
    }

    pub fn revoke_join_token(&self, token_id: [u8; 16]) -> Result<()> {
        let req = RevokeJoinTokenRequest { token_id };
        req.validate()?;
        let _: serde_json::Value = self.post_json("/v1/ctrl/tokens/revoke", &req, None)?;
        Ok(())
    }

    pub fn list_issued_certs(
        &self,
        request: &IssuedCertListRequest,
    ) -> Result<IssuedCertListReply> {
        request.validate()?;
        self.query_json("/v1/ctrl/certs/list", request, None)
    }

    pub fn revoke_cert(&self, request: &RevokeCertRequest) -> Result<RevokeCertReply> {
        request.validate()?;
        self.post_json("/v1/ctrl/certs/revoke", request, None)
    }

    pub fn revoke_cert_with_request_id(
        &self,
        request: &RevokeCertRequest,
        request_id: &str,
    ) -> Result<RevokeCertReply> {
        request.validate()?;
        self.post_json_with_request_id("/v1/ctrl/certs/revoke", request, request_id, None)
    }

    pub fn list_audit(&self, request: &AuditListRequest) -> Result<AuditListReply> {
        request.validate()?;
        self.query_json("/v1/ctrl/audit", request, None)
    }

    pub fn admin_execute(&self, request: &AdminOpRequest) -> Result<AdminOpReply> {
        request.validate()?;
        self.post_json(
            "/v1/ctrl/admin/execute",
            request,
            Some(Duration::from_secs(30)),
        )
    }

    pub fn admin_execute_with_request_id(
        &self,
        request: &AdminOpRequest,
        request_id: &str,
    ) -> Result<AdminOpReply> {
        request.validate()?;
        self.post_json_with_request_id(
            "/v1/ctrl/admin/execute",
            request,
            request_id,
            Some(Duration::from_secs(30)),
        )
    }

    pub fn force_recover(&self, request: &ForceRecoverRequest) -> Result<ForceRecoverReply> {
        request.validate()?;
        self.post_json(
            "/v1/ctrl/admin/force-recover",
            request,
            Some(Duration::from_secs(30)),
        )
    }

    pub fn watch_topology_delta(
        &self,
        request: &WatchTopologyDeltaRequest,
    ) -> Result<WatchTopologyDeltaReply> {
        request.validate()?;
        let first = self.watch_topology_delta_page(request)?;
        if request.snapshot_cursor.is_some() || first.next_snapshot_cursor.is_none() {
            return Ok(first);
        }
        self.assemble_paged_resync(request, first)
    }

    fn watch_topology_delta_page(
        &self,
        request: &WatchTopologyDeltaRequest,
    ) -> Result<WatchTopologyDeltaReply> {
        let extra = Duration::from_millis(request.wait_timeout_ms.saturating_add(5_000));
        let payload = binary_codec::encode_watch_topology_delta_request(request)?;
        self.query_binary(
            "/v1/ctrl/watch-delta",
            payload,
            Some(extra),
            binary_codec::decode_watch_topology_delta_reply,
        )
    }

    fn assemble_paged_resync(
        &self,
        original: &WatchTopologyDeltaRequest,
        first_page: WatchTopologyDeltaReply,
    ) -> Result<WatchTopologyDeltaReply> {
        const MAX_FULL_RESYNC_PAGES: usize = 256;
        const MAX_RESYNC_RESTARTS: usize = 4;

        let mut assembler = binary_codec::FullResyncAssembler::new();
        let mut active_revision = first_page.revision;
        let mut first_delta = first_page.delta.clone();
        let mut active_features = first_page.active_features.clone();
        let mut next_cursor = first_page.next_snapshot_cursor;
        let mut last_meta = (
            first_page.revision,
            first_page.epoch,
            first_page.leader_id,
            first_page.leader_addr.clone(),
        );
        if let Some(full) = assembler.push_reply(first_page)? {
            return Ok(WatchTopologyDeltaReply {
                revision: last_meta.0,
                epoch: last_meta.1,
                leader_id: last_meta.2,
                leader_addr: last_meta.3,
                delta: first_delta,
                active_features,
                full_snapshot: Some(full),
                next_snapshot_cursor: None,
            });
        }

        let mut restarts = 0usize;
        for _ in 0..MAX_FULL_RESYNC_PAGES {
            let Some(cursor) = next_cursor else {
                return Err(model::Error::Corruption(
                    "full-resync loop exited without completing snapshot".into(),
                ));
            };
            let page_req = WatchTopologyDeltaRequest {
                since_revision: original.since_revision,
                wait_timeout_ms: 0,
                max_delta_entries: original.max_delta_entries,
                snapshot_cursor: Some(cursor),
            };
            let page = self.watch_topology_delta_page(&page_req)?;
            if page.revision != active_revision {
                restarts += 1;
                if restarts > MAX_RESYNC_RESTARTS {
                    return Err(model::Error::OutcomeUnknown(
                        "full-resync snapshot revision drifted across too many pages".into(),
                    ));
                }
                assembler = binary_codec::FullResyncAssembler::new();
                active_revision = page.revision;
                first_delta = page.delta.clone();
                active_features = page.active_features.clone();
            } else if page.active_features != active_features {
                return Err(model::Error::Corruption(
                    "inconsistent feature snapshots across resync pages".into(),
                ));
            }
            next_cursor = page.next_snapshot_cursor;
            last_meta = (
                page.revision,
                page.epoch,
                page.leader_id,
                page.leader_addr.clone(),
            );
            if let Some(full) = assembler.push_reply(page)? {
                return Ok(WatchTopologyDeltaReply {
                    revision: last_meta.0,
                    epoch: last_meta.1,
                    leader_id: last_meta.2,
                    leader_addr: last_meta.3,
                    delta: first_delta,
                    active_features,
                    full_snapshot: Some(full),
                    next_snapshot_cursor: None,
                });
            }
        }
        Err(model::Error::Corruption(
            "full-resync exceeded maximum page count".into(),
        ))
    }

    pub fn report_liveness_delta(
        &self,
        request: &AggregatedLivenessReport,
    ) -> Result<LivenessDeltaReply> {
        request.validate()?;
        let payload = binary_codec::encode_liveness_delta_request(request)?;
        self.query_binary(
            "/v1/ctrl/liveness-delta",
            payload,
            None,
            binary_codec::decode_liveness_delta_reply,
        )
    }

    pub fn advance_drain(&self, request: &DrainNodeRequest) -> Result<DrainNodeReply> {
        request.validate()?;
        self.post_json("/v1/ctrl/drain", request, Some(Duration::from_secs(30)))
    }

    pub fn get_erasure_status(&self) -> Result<ErasureStatusReply> {
        self.query_json("/v1/ctrl/erasure-status", &serde_json::json!({}), None)
    }

    pub fn upsert_placement_policy(
        &self,
        policy: &PlacementPolicyRecord,
    ) -> Result<PlacementPolicyRecord> {
        policy.validate()?;
        self.post_json("/v1/ctrl/placement-policy", policy, None)
    }

    /// Returns this command's merged record at apply time, even if superseded before delivery.
    pub fn update_erasure_policy(
        &self,
        update: &ErasurePolicyUpdate,
    ) -> Result<PlacementPolicyRecord> {
        update.validate()?;
        self.post_json("/v1/ctrl/placement-policy/erasure", update, None)
    }

    pub fn get_placement_policy(&self, policy_id: Option<&str>) -> Result<PlacementPolicyRecord> {
        let req = PlacementPolicyGetRequest {
            policy_id: policy_id.map(str::to_owned),
        };
        self.query_json("/v1/ctrl/placement-policy/get", &req, None)
    }

    pub fn report_promotion_audit(
        &self,
        request: &PromotionAuditRequest,
    ) -> Result<PromotionAuditReply> {
        request.validate()?;
        self.post_json("/v1/ctrl/promotion-audit", request, None)
    }

    pub fn tree_position(&self, node_id: Option<&str>) -> Result<TreePositionReply> {
        if let Some(id) = node_id {
            validate_node_id(id)?;
        }
        let req = TreePositionRequest {
            node_id: node_id.map(str::to_owned),
        };
        self.query_json("/v1/ctrl/tree-position", &req, None)
    }

    pub fn list_events(&self) -> Result<Vec<CloudEvent>> {
        self.query_json("/v1/ctrl/events", &serde_json::json!({}), None)
    }
}
