//! Per-action Tier-2 [`ActionCommand`] implementations and dispatcher.

use super::{
    ActionCommand, CommandContext, dispatch_command, promote::resolve_promote_term_request,
    tier2_executed_response,
};
use autopilot::{ActionDescriptor, ActionId, Tier2Action, descriptor, now_ms};
use contracts::{
    agent::{NodeState, NodeStateRequest},
    controller::{AdminOpKind, PlacementPolicyRecord},
    replication::ErasurePolicy,
};

/// Resolve an approved [`Tier2Action`] to its dedicated [`ActionCommand`] and execute it.
pub(super) fn dispatch_tier2_action(
    action: &Tier2Action,
    ctx: &CommandContext<'_>,
) -> Result<serde_json::Value, String> {
    action.ensure_automated_execution_supported()?;
    match action {
        Tier2Action::DecommissionNode { node_id, reason } => {
            dispatch_command(&DecommissionNodeCommand { node_id, reason }, ctx)
        }
        Tier2Action::ForceFailover {
            group_id,
            target_replica_id,
            reason,
        } => dispatch_command(
            &ForceFailoverCommand {
                group_id,
                target_replica_id,
                reason,
            },
            ctx,
        ),
        Tier2Action::DrainRack { rack_id, reason } => {
            dispatch_command(&DrainRackCommand { rack_id, reason }, ctx)
        }
        Tier2Action::ChangeErasurePolicy {
            target,
            policy,
            reason,
        } => dispatch_command(
            &ChangeErasurePolicyCommand {
                target,
                policy: policy
                    .parse::<ErasurePolicy>()
                    .map_err(|err| err.to_string())?,
                reason,
            },
            ctx,
        ),
        Tier2Action::RestoreWormSnapshot { .. } => {
            dispatch_command(&RestoreWormSnapshotCommand { action }, ctx)
        }
        Tier2Action::DeleteBucketOrVolume { .. }
        | Tier2Action::UpgradeCommit { .. }
        | Tier2Action::UnrecognizedAction { .. } => unreachable!(),
    }
}

struct DecommissionNodeCommand<'a> {
    node_id: &'a str,
    reason: &'a str,
}

impl ActionCommand for DecommissionNodeCommand<'_> {
    fn descriptor(&self) -> &'static ActionDescriptor {
        descriptor(ActionId::DecommissionNode)
    }

    fn target_node(&self) -> Option<&str> {
        Some(self.node_id)
    }

    fn execute(&self, ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
        let ctrl = ctx.controller();
        let digest = format!("tier2:decommission:{}", self.node_id);
        let op = AdminOpKind::SetNodeState {
            target_node_id: self.node_id.to_owned(),
            request: NodeStateRequest {
                state: NodeState::Draining,
                reason: self.reason.to_owned(),
            },
        };
        let reply = ctx.execute_admin_op(ctrl, self.action_name(), digest, op)?;
        Ok(tier2_executed_response(
            self.action_name(),
            ctx.actor(),
            serde_json::json!({ "node_id": self.node_id }),
            &reply,
        ))
    }
}

struct ForceFailoverCommand<'a> {
    group_id: &'a str,
    target_replica_id: &'a str,
    reason: &'a str,
}

impl ActionCommand for ForceFailoverCommand<'_> {
    fn descriptor(&self) -> &'static ActionDescriptor {
        descriptor(ActionId::ForceFailover)
    }

    fn execute(&self, ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
        let ctrl = ctx.controller();
        let snap = ctrl.cluster_snapshot()?;
        let (target_node_id, request) =
            resolve_promote_term_request(&snap, self.group_id, self.target_replica_id, true)?;
        let digest = format!("tier2:force_failover:{}:{target_node_id}", request.group);
        let op = AdminOpKind::PromoteTerm {
            target_node_id: target_node_id.clone(),
            request,
        };
        let reply = ctx.execute_admin_op(ctrl, self.action_name(), digest, op)?;
        Ok(tier2_executed_response(
            self.action_name(),
            ctx.actor(),
            serde_json::json!({
                "group_id": self.group_id,
                "target_replica_id": self.target_replica_id,
                "target_node_id": target_node_id,
                "reason": self.reason,
            }),
            &reply,
        ))
    }
}

struct DrainRackCommand<'a> {
    rack_id: &'a str,
    reason: &'a str,
}

impl ActionCommand for DrainRackCommand<'_> {
    fn descriptor(&self) -> &'static ActionDescriptor {
        descriptor(ActionId::DrainRack)
    }

    fn execute(&self, ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
        let ctrl = ctx.controller();
        let fields = serde_json::json!({
            "rack_id": self.rack_id,
            "reason": self.reason,
        });
        let digest = format!("tier2:drain_rack:{}", self.rack_id);
        let op = AdminOpKind::DrainRack {
            rack_id: self.rack_id.to_owned(),
            reason: self.reason.to_owned(),
        };
        let reply = ctx.execute_admin_op(ctrl, self.action_name(), digest, op)?;
        Ok(tier2_executed_response(
            self.action_name(),
            ctx.actor(),
            fields,
            &reply,
        ))
    }
}

struct ChangeErasurePolicyCommand<'a> {
    target: &'a str,
    policy: ErasurePolicy,
    reason: &'a str,
}

impl ActionCommand for ChangeErasurePolicyCommand<'_> {
    fn descriptor(&self) -> &'static ActionDescriptor {
        descriptor(ActionId::ChangeErasurePolicy)
    }

    fn execute(&self, ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
        if ctx.actor().trim().is_empty() || ctx.on_behalf_of().trim().is_empty() {
            return Err("ChangeErasurePolicy requires non-empty audited actor".to_owned());
        }
        let ctrl = ctx.controller();
        let record = PlacementPolicyRecord {
            policy_id: self.target.to_owned(),
            erasure_policy: self.policy,
            tier1_replicas: None,
            failure_domain: None,
            required_zone: None,
            preferred_media_class: None,
            single_node_disk_ec: false,
            updated_at_ms: now_ms(),
        };
        let saved = ctrl.upsert_placement_policy(&record)?;
        Ok(serde_json::json!({
            "executed": true,
            "action": self.action_name(),
            "actor": ctx.actor(),
            "on_behalf_of": ctx.on_behalf_of(),
            "reason": self.reason,
            "policy": saved,
        }))
    }
}

struct RestoreWormSnapshotCommand<'a> {
    action: &'a Tier2Action,
}

impl ActionCommand for RestoreWormSnapshotCommand<'_> {
    fn descriptor(&self) -> &'static ActionDescriptor {
        descriptor(ActionId::RestoreWormSnapshot)
    }

    fn execute(&self, ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
        let ctrl = ctx.controller();
        ctrl.restore_worm_snapshot(self.action, ctx.exec_ctx())
    }
}
