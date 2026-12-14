//! Compact binary (`application/vnd.gamja.ctrl+bin`) RPC helpers for `:7443` hot-path sync routes.

use super::{
    ControllerClient, MAX_CTRL_REPLY_BYTES,
    delivery::{Replay, SeedEvent, deliver_with_content_type},
};
use contracts::controller::{
    CTRL_BINARY_CONTENT_TYPE, HeartbeatBatchRequest, HeartbeatItem, HeartbeatRequest,
    NodeDescriptor, maintenance_kinds_to_mask,
};
use model::Result;
use std::time::Duration;

impl ControllerClient {
    /// Read-only or convergent binary controller request (`Replay::Idempotent`).
    pub(super) fn query_binary<Resp>(
        &self,
        path: &str,
        payload: Vec<u8>,
        timeout_override: Option<Duration>,
        decode: fn(&[u8]) -> Result<Resp>,
    ) -> Result<Resp> {
        self.request_binary_payload(path, payload, timeout_override, Replay::Idempotent, decode)
    }

    fn request_binary_payload<Resp>(
        &self,
        path: &str,
        payload: Vec<u8>,
        timeout_override: Option<Duration>,
        replay: Replay,
        decode: fn(&[u8]) -> Result<Resp>,
    ) -> Result<Resp> {
        let (http, order, base_timeout) = self.ordered_seeds_and_http();
        let timeout = timeout_override.unwrap_or(base_timeout);
        let body = deliver_with_content_type(
            order,
            replay,
            Some(CTRL_BINARY_CONTENT_TYPE),
            |origin| http.post_binary(origin, path, payload.clone(), MAX_CTRL_REPLY_BYTES, timeout),
            |event| match event {
                SeedEvent::Answered(origin) | SeedEvent::Redirected(origin) => {
                    self.set_preferred(origin.to_owned())
                }
                SeedEvent::Failed(origin) => self.clear_preferred_if(origin),
            },
        )?;
        decode(&body)
    }
}

/// Convert a single-node [`HeartbeatRequest`] into a 1-entry [`HeartbeatBatchRequest`] for the
/// binary `/v1/ctrl/heartbeat` wire format.
pub(super) fn heartbeat_request_to_batch(req: &HeartbeatRequest) -> Result<HeartbeatBatchRequest> {
    let descriptor = NodeDescriptor {
        group_id: req.status.group_id,
        node_id: req.status.node_id.clone(),
        pool_id: req.status.pool_id.clone(),
        rack: req.status.rack.clone(),
        rpc_addr: req.status.rpc_addr.clone(),
        metrics_addr: req.status.metrics_addr.clone(),
        zone: req.zone.clone(),
        media_class: req.media_class.clone(),
        tier_role: req.tier_role.clone(),
        labels: req.labels.clone(),
        primary_affinity: req.primary_affinity,
        version: req.status.version.clone(),
    };
    let descriptor_hash = descriptor.descriptor_hash()?;
    let in_flight_maintenance = if !req.in_flight_maintenance.is_empty() {
        maintenance_kinds_to_mask(&req.in_flight_maintenance)
    } else {
        maintenance_kinds_to_mask(&req.status.in_flight_maintenance)
    };
    let reconcile_report = req
        .status
        .replication
        .as_ref()
        .and_then(|r| r.last_reconcile.clone());
    Ok(HeartbeatBatchRequest {
        entries: vec![HeartbeatItem {
            replica_id: req.status.replica_id,
            descriptor_hash,
            descriptor: Some(descriptor),
            node_state: req.status.node_state,
            role: req.status.role,
            last_term: req.status.last_term.get(),
            durable_order: req.status.committed_order,
            in_flight_maintenance,
            capacity_bytes: req.status.disk.capacity_bytes,
            committed_bytes: req.status.disk.committed_bytes,
            memory_used_bytes: req.status.memory.used_bytes,
            memory_budget_bytes: req.status.memory.budget_bytes,
            activity_transactions: u32::try_from(req.status.activity.transactions)
                .unwrap_or(u32::MAX),
            activity_read_views: u32::try_from(req.status.activity.read_views).unwrap_or(u32::MAX),
            activity_write_waiters: u32::try_from(req.status.activity.write_waiters)
                .unwrap_or(u32::MAX),
            activity_journal_waiters: u32::try_from(req.status.activity.journal_waiters)
                .unwrap_or(u32::MAX),
            s3_fifo_hits_total: req.status.memory.s3_fifo_hits_total,
            quorum: contracts::controller::HeartbeatQuorum::from_status(&req.status),
            reconcile_report,
        }],
    })
}
