//! Canonical administrative operation conversion, validation, and digest helpers.

use crate::{decode_hex, encode_hex, table_admin};
pub use contracts::ops::admin::{
    AdminOpExecuteRequest, AdminOpPreviewReply, AdminOpPreviewRequest, CONFIRMATION_TTL_SECS,
    ConsoleAdminOp,
};
use contracts::{
    agent::{
        DeviceOpRequest, NodeState, NodeStateRequest, OnlineGcRequest, PromotePeer,
        PromoteTermRequest, SealSegmentRequest, StepDownRequest,
    },
    controller::{AdminOpKind, JoinTokenSpec, PeerRole},
    replication::{AuthorityTerm, ReplicaGroupId},
};
use model::{Error, Result};
use sha2::{Digest, Sha256};

pub fn validate_admin_op(op: &ConsoleAdminOp) -> Result<()> {
    match op {
        ConsoleAdminOp::TableSplitPartition {
            table,
            partition_id,
            split_key_hex,
            expected_epoch,
        } => table_admin::validate_split_args(
            table,
            *partition_id,
            split_key_hex.as_deref(),
            *expected_epoch,
        ),
        ConsoleAdminOp::TableCompactVectors {
            table,
            index_name,
            partition_id,
        } => table_admin::validate_compact_args(table, index_name, *partition_id),
        _ => {
            let _ = admin_op_to_controller(op)?;
            Ok(())
        }
    }
}

pub fn admin_op_to_controller(op: &ConsoleAdminOp) -> Result<AdminOpKind> {
    let kind = match op {
        ConsoleAdminOp::JoinTokenIssue {
            role,
            node_hint,
            ttl_secs,
            max_uses,
        } => join_token_issue_op(*role, node_hint, *ttl_secs, *max_uses),
        ConsoleAdminOp::JoinTokenRevoke { token_id } => join_token_revoke_op(token_id)?,
        ConsoleAdminOp::NodeCordon {
            target_node_id,
            reason,
        } => node_state_op(target_node_id, NodeState::Cordoned, reason),
        ConsoleAdminOp::NodeUncordon {
            target_node_id,
            reason,
        } => node_state_op(target_node_id, NodeState::Active, reason),
        ConsoleAdminOp::NodeDrain {
            target_node_id,
            reason,
        } => node_state_op(target_node_id, NodeState::Draining, reason),
        ConsoleAdminOp::NodeMaintenance {
            target_node_id,
            reason,
        } => node_state_op(target_node_id, NodeState::Maintenance, reason),
        ConsoleAdminOp::ReplStepDown {
            target_node_id,
            group,
            expected_term,
            drain_timeout_ms,
        } => repl_step_down_op(target_node_id, group, *expected_term, *drain_timeout_ms)?,
        ConsoleAdminOp::ReplPromote {
            target_node_id,
            group,
            new_term,
            min_required_order,
            peers,
        } => repl_promote_op(target_node_id, group, *new_term, *min_required_order, peers)?,
        ConsoleAdminOp::ReplReconcile { target_node_id } => AdminOpKind::TriggerReconcile {
            target_node_id: target_node_id.clone(),
        },
        ConsoleAdminOp::GcTrigger {
            target_node_id,
            mark_timeout_ms,
            dry_run,
        } => gc_trigger_op(target_node_id, *mark_timeout_ms, *dry_run),
        ConsoleAdminOp::SealSegment {
            target_node_id,
            dry_run,
        } => AdminOpKind::SealSegment {
            target_node_id: target_node_id.clone(),
            request: SealSegmentRequest { dry_run: *dry_run },
        },
        ConsoleAdminOp::DeviceOp {
            target_node_id,
            request,
        } => device_admin_op(target_node_id, request),
        ConsoleAdminOp::ScrubIopsSet {
            target_node_id,
            iops_limit,
        } => AdminOpKind::AdjustScrubIops {
            target_node_id: target_node_id.clone(),
            iops_limit: *iops_limit,
        },
        ConsoleAdminOp::RebalanceThrottleSet { target, mbps } => {
            rebalance_throttle_op(target, *mbps)
        }
        ConsoleAdminOp::RackDrain { rack_id, reason } => rack_drain_op(rack_id, reason),
        ConsoleAdminOp::TableSplitPartition { .. } | ConsoleAdminOp::TableCompactVectors { .. } => {
            return Err(Error::InvalidArgument(
                "table operations dispatch directly via controller table API".into(),
            ));
        }
    };
    kind.validate()?;
    Ok(kind)
}

pub(crate) fn admin_op_sha256_hex(op: &ConsoleAdminOp) -> Result<String> {
    let bytes = serde_json::to_vec(op).map_err(Error::backend)?;
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    Ok(encode_hex(&digest))
}

fn join_token_issue_op(
    role: PeerRole,
    node_hint: &Option<String>,
    ttl_secs: u64,
    max_uses: u32,
) -> AdminOpKind {
    AdminOpKind::IssueJoinToken(JoinTokenSpec {
        role,
        node_hint: node_hint.clone(),
        ttl_secs,
        max_uses,
    })
}

fn join_token_revoke_op(token_id: &str) -> Result<AdminOpKind> {
    Ok(AdminOpKind::RevokeJoinToken {
        token_id: decode_hex::<16>(token_id, "token_id must be 32 lowercase hex digits")?,
    })
}

fn device_admin_op(target_node_id: &str, request: &DeviceOpRequest) -> AdminOpKind {
    AdminOpKind::DeviceOp {
        target_node_id: target_node_id.to_owned(),
        request: request.clone(),
    }
}

fn rebalance_throttle_op(target: &str, mbps: u32) -> AdminOpKind {
    AdminOpKind::SetRebalanceThrottle {
        target: target.to_owned(),
        mbps,
    }
}

fn rack_drain_op(rack_id: &str, reason: &str) -> AdminOpKind {
    AdminOpKind::DrainRack {
        rack_id: rack_id.to_owned(),
        reason: reason.to_owned(),
    }
}

fn node_state_op(target_node_id: &str, state: NodeState, reason: &str) -> AdminOpKind {
    AdminOpKind::SetNodeState {
        target_node_id: target_node_id.to_owned(),
        request: NodeStateRequest {
            state,
            reason: reason.to_owned(),
        },
    }
}

fn decode_group_id(group: &str) -> Result<ReplicaGroupId> {
    Ok(ReplicaGroupId(decode_hex::<16>(
        group,
        "group must be 32 lowercase hex digits",
    )?))
}

fn repl_step_down_op(
    target_node_id: &str,
    group: &str,
    expected_term: u64,
    drain_timeout_ms: u64,
) -> Result<AdminOpKind> {
    Ok(AdminOpKind::PlannedStepDown {
        target_node_id: target_node_id.to_owned(),
        request: StepDownRequest {
            group: decode_group_id(group)?,
            expected_term: AuthorityTerm(expected_term),
            drain_timeout_ms,
        },
    })
}

fn repl_promote_op(
    target_node_id: &str,
    group: &str,
    new_term: u64,
    min_required_order: u64,
    peers: &[PromotePeer],
) -> Result<AdminOpKind> {
    Ok(AdminOpKind::PromoteTerm {
        target_node_id: target_node_id.to_owned(),
        request: PromoteTermRequest {
            group: decode_group_id(group)?,
            new_term: AuthorityTerm(new_term),
            min_required_order,
            peers: peers.to_vec(),
            force_subquorum: false,
        },
    })
}

fn gc_trigger_op(target_node_id: &str, mark_timeout_ms: u64, dry_run: bool) -> AdminOpKind {
    AdminOpKind::TriggerOnlineGc {
        target_node_id: target_node_id.to_owned(),
        request: OnlineGcRequest {
            mark_timeout_ms,
            dry_run,
        },
    }
}
