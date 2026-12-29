//! Real Tier-1 and Tier-2 controller/agent RPC execution.

mod promote;

use self::promote::{find_maintenance_conflict, resolve_promote_term_request};
use super::shield::{
    quarantine_principal_blocking, restore_worm_snapshot_blocking, seal_worm_snapshot_blocking,
};
use autopilot::{
    ActionDescriptor, ActionId, ExecutionContext, MaintenanceScopeKind, Tier1Action, Tier2Action,
    check_maintenance_gate, descriptor,
};
use contracts::{
    agent::{NodeState, NodeStateRequest},
    controller::{AdminOpKind, AdminOpReply, AdminOpRequest, ErasurePolicyUpdate},
    replication::ErasurePolicy,
};
use transport::ControllerClient;

/// Execute a Tier-1 autonomous action against the controller with pre-flight maintenance guards.
pub(crate) fn execute_tier1_blocking(
    controller: &ControllerClient,
    action: &Tier1Action,
    exec_ctx: &ExecutionContext,
) -> Result<serde_json::Value, String> {
    match action {
        Tier1Action::AdjustScrubIops {
            node_id,
            iops_limit,
        } => {
            let desc =
                check_maintenance_conflict(controller, ActionId::AdjustScrubIops, Some(node_id))?;
            let digest = format!("tier1:adjust_scrub_iops:{node_id}:{iops_limit}");
            let op = AdminOpKind::AdjustScrubIops {
                target_node_id: node_id.clone(),
                iops_limit: *iops_limit,
            };
            let reply = execute_admin_op(controller, exec_ctx, desc.wire_name, digest, op)?;
            Ok(admin_op_response(
                desc.wire_name,
                None,
                serde_json::json!({ "node_id": node_id, "iops_limit": iops_limit }),
                &reply,
            ))
        }
        Tier1Action::SetRebalanceThrottle { target, mbps } => {
            let desc = check_maintenance_conflict(
                controller,
                ActionId::SetRebalanceThrottle,
                Some(target),
            )?;
            let digest = format!("tier1:set_rebalance_throttle:{target}:{mbps}");
            let op = AdminOpKind::SetRebalanceThrottle {
                target: target.clone(),
                mbps: *mbps,
            };
            let reply = execute_admin_op(controller, exec_ctx, desc.wire_name, digest, op)?;
            Ok(admin_op_response(
                desc.wire_name,
                None,
                serde_json::json!({ "target": target, "mbps": mbps }),
                &reply,
            ))
        }
        Tier1Action::PromoteHealthyStandby {
            group_id,
            standby_replica_id,
        } => {
            let desc =
                check_maintenance_conflict(controller, ActionId::PromoteHealthyStandby, None)?;
            let (target_node_id, reply) = promote_replica_term(
                controller,
                exec_ctx,
                desc.wire_name,
                "tier1:promote_standby",
                group_id,
                standby_replica_id,
            )?;
            Ok(admin_op_response(
                desc.wire_name,
                None,
                serde_json::json!({
                    "group_id": group_id,
                    "standby_replica_id": standby_replica_id,
                    "target_node_id": target_node_id,
                }),
                &reply,
            ))
        }
        Tier1Action::AcknowledgeResolvedAlert {
            incident_id,
            reason,
        } => {
            check_maintenance_conflict(controller, ActionId::AcknowledgeResolvedAlert, None)?;
            Ok(serde_json::json!({
                "acknowledged": true,
                "incident_id": incident_id,
                "reason": reason,
            }))
        }
        Tier1Action::SealWormSnapshot { .. } => {
            check_maintenance_conflict(controller, ActionId::SealWormSnapshot, None)?;
            seal_worm_snapshot_blocking(controller, action, exec_ctx)
        }
        Tier1Action::QuarantinePrincipal { .. } => {
            check_maintenance_conflict(controller, ActionId::QuarantinePrincipal, None)?;
            quarantine_principal_blocking(controller, action, exec_ctx)
        }
    }
}

/// Execute an approved Tier-2 action against the controller with pre-flight maintenance guards.
pub(crate) fn execute_tier2_blocking(
    controller: &ControllerClient,
    action: &Tier2Action,
    exec_ctx: &ExecutionContext,
) -> Result<serde_json::Value, String> {
    action.ensure_automated_execution_supported()?;
    let actor = exec_ctx.actor.as_str();
    match action {
        Tier2Action::DecommissionNode { node_id, reason } => {
            let desc =
                check_maintenance_conflict(controller, ActionId::DecommissionNode, Some(node_id))?;
            let digest = format!("tier2:decommission:{node_id}");
            let op = AdminOpKind::SetNodeState {
                target_node_id: node_id.clone(),
                request: NodeStateRequest {
                    state: NodeState::Draining,
                    reason: reason.clone(),
                },
            };
            let reply = execute_admin_op(controller, exec_ctx, desc.wire_name, digest, op)?;
            Ok(admin_op_response(
                desc.wire_name,
                Some(actor),
                serde_json::json!({ "node_id": node_id }),
                &reply,
            ))
        }
        Tier2Action::ForceFailover {
            group_id,
            target_replica_id,
            reason,
        } => {
            let desc = check_maintenance_conflict(controller, ActionId::ForceFailover, None)?;
            let (target_node_id, reply) = promote_replica_term(
                controller,
                exec_ctx,
                desc.wire_name,
                "tier2:force_failover",
                group_id,
                target_replica_id,
            )?;
            Ok(admin_op_response(
                desc.wire_name,
                Some(actor),
                serde_json::json!({
                    "group_id": group_id,
                    "target_replica_id": target_replica_id,
                    "target_node_id": target_node_id,
                    "reason": reason,
                }),
                &reply,
            ))
        }
        Tier2Action::DrainRack { rack_id, reason } => {
            let desc = check_maintenance_conflict(controller, ActionId::DrainRack, None)?;
            let digest = format!("tier2:drain_rack:{rack_id}");
            let op = AdminOpKind::DrainRack {
                rack_id: rack_id.clone(),
                reason: reason.clone(),
            };
            let reply = execute_admin_op(controller, exec_ctx, desc.wire_name, digest, op)?;
            Ok(admin_op_response(
                desc.wire_name,
                Some(actor),
                serde_json::json!({ "rack_id": rack_id, "reason": reason }),
                &reply,
            ))
        }
        Tier2Action::ChangeErasurePolicy {
            target,
            policy,
            reason,
        } => {
            let policy = policy
                .parse::<ErasurePolicy>()
                .map_err(|err| err.to_string())?;
            let desc = check_maintenance_conflict(controller, ActionId::ChangeErasurePolicy, None)?;
            if actor.trim().is_empty() || exec_ctx.on_behalf_of.trim().is_empty() {
                return Err("ChangeErasurePolicy requires non-empty audited actor".to_owned());
            }
            let committed_policy = controller
                .update_erasure_policy(&ErasurePolicyUpdate {
                    policy_id: target.clone(),
                    erasure_policy: policy,
                })
                .map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "executed": true,
                "action": desc.wire_name,
                "actor": actor,
                "on_behalf_of": exec_ctx.on_behalf_of,
                "reason": reason,
                "policy": committed_policy,
            }))
        }
        Tier2Action::RestoreWormSnapshot { .. } => {
            check_maintenance_conflict(controller, ActionId::RestoreWormSnapshot, None)?;
            restore_worm_snapshot_blocking(controller, action, exec_ctx)
        }
        Tier2Action::DeleteBucketOrVolume { .. }
        | Tier2Action::UpgradeCommit { .. }
        | Tier2Action::UnrecognizedAction { .. } => unreachable!(),
    }
}

fn check_maintenance_conflict(
    controller: &ControllerClient,
    action_id: ActionId,
    target_node: Option<&str>,
) -> Result<&'static ActionDescriptor, String> {
    let desc = descriptor(action_id);
    if !desc.requires_maintenance_guard || desc.maintenance_scope == MaintenanceScopeKind::None {
        return Ok(desc);
    }
    let scoped_node = match desc.maintenance_scope {
        MaintenanceScopeKind::TargetNode => target_node,
        MaintenanceScopeKind::ClusterWide | MaintenanceScopeKind::None => None,
    };
    let snap = controller
        .cluster_snapshot()
        .map_err(|e| format!("maintenance conflict check failed (fail-closed): {e}"))?;
    if let Some(conflict) = find_maintenance_conflict(&snap, scoped_node) {
        if let Err(reason) = check_maintenance_gate(desc, desc.wire_name, true) {
            return Err(format!(
                "suppressed by controller in_flight_maintenance: {conflict} ({reason})"
            ));
        }
        return Err(format!(
            "suppressed by controller in_flight_maintenance: {conflict}"
        ));
    }
    Ok(desc)
}

fn execute_admin_op(
    controller: &ControllerClient,
    exec_ctx: &ExecutionContext,
    action_name: &str,
    confirmation_digest: String,
    op: AdminOpKind,
) -> Result<AdminOpReply, String> {
    let req = AdminOpRequest {
        on_behalf_of: exec_ctx.on_behalf_of.clone(),
        confirmation_digest,
        op,
    };
    let reply = controller.admin_execute(&req).map_err(|e| e.to_string())?;
    if !reply.ok {
        return Err(format!("controller {action_name} failed: {}", reply.detail));
    }
    Ok(reply)
}

fn promote_replica_term(
    controller: &ControllerClient,
    exec_ctx: &ExecutionContext,
    action_name: &str,
    digest_prefix: &str,
    group_id: &str,
    target_hint: &str,
) -> Result<(String, AdminOpReply), String> {
    let snap = controller.cluster_snapshot().map_err(|e| e.to_string())?;
    let (target_node_id, request) = resolve_promote_term_request(&snap, group_id, target_hint)?;
    let digest = format!("{digest_prefix}:{}:{target_node_id}", request.group);
    let op = AdminOpKind::PromoteTerm {
        target_node_id: target_node_id.clone(),
        request,
    };
    let reply = execute_admin_op(controller, exec_ctx, action_name, digest, op)?;
    Ok((target_node_id, reply))
}

fn admin_op_response(
    action: &str,
    actor: Option<&str>,
    fields: serde_json::Value,
    reply: &AdminOpReply,
) -> serde_json::Value {
    let mut base = match actor {
        Some(actor) => serde_json::json!({
            "executed": true,
            "action": action,
            "actor": actor,
            "audit_seq": reply.audit_seq,
            "audit_hash": model::hex::encode(&reply.audit_hash),
            "detail": reply.detail,
        }),
        None => serde_json::json!({
            "applied": true,
            "action": action,
            "audit_seq": reply.audit_seq,
            "audit_hash": model::hex::encode(&reply.audit_hash),
            "detail": reply.detail,
        }),
    };
    if let (serde_json::Value::Object(dst), serde_json::Value::Object(src)) = (&mut base, fields) {
        dst.extend(src);
    }
    base
}
