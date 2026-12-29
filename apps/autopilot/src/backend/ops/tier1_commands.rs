//! Per-action Tier-1 [`ActionCommand`] implementations and dispatcher.

use super::{
    ActionCommand, CommandContext, dispatch_command, promote::resolve_promote_term_request,
    tier1_applied_response,
};
use autopilot::{ActionDescriptor, ActionId, Tier1Action, descriptor};
use contracts::controller::AdminOpKind;

/// Resolve a [`Tier1Action`] to its dedicated [`ActionCommand`] and execute through the shared pipeline.
pub(super) fn dispatch_tier1_action(
    action: &Tier1Action,
    ctx: &CommandContext<'_>,
) -> Result<serde_json::Value, String> {
    match action {
        Tier1Action::AdjustScrubIops {
            node_id,
            iops_limit,
        } => dispatch_command(
            &AdjustScrubIopsCommand {
                node_id,
                iops_limit: *iops_limit,
            },
            ctx,
        ),
        Tier1Action::SetRebalanceThrottle { target, mbps } => dispatch_command(
            &SetRebalanceThrottleCommand {
                target,
                mbps: *mbps,
            },
            ctx,
        ),
        Tier1Action::PromoteHealthyStandby {
            group_id,
            standby_replica_id,
        } => dispatch_command(
            &PromoteHealthyStandbyCommand {
                group_id,
                standby_replica_id,
            },
            ctx,
        ),
        Tier1Action::AcknowledgeResolvedAlert {
            incident_id,
            reason,
        } => dispatch_command(
            &AcknowledgeResolvedAlertCommand {
                incident_id,
                reason,
            },
            ctx,
        ),
        Tier1Action::SealWormSnapshot { .. } => {
            dispatch_command(&SealWormSnapshotCommand { action }, ctx)
        }
        Tier1Action::QuarantinePrincipal { .. } => {
            dispatch_command(&QuarantinePrincipalCommand { action }, ctx)
        }
    }
}

struct AdjustScrubIopsCommand<'a> {
    node_id: &'a str,
    iops_limit: u32,
}

impl ActionCommand for AdjustScrubIopsCommand<'_> {
    fn descriptor(&self) -> &'static ActionDescriptor {
        descriptor(ActionId::AdjustScrubIops)
    }

    fn target_node(&self) -> Option<&str> {
        Some(self.node_id)
    }

    fn execute(&self, ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
        let ctrl = ctx.controller();
        let fields = serde_json::json!({
            "node_id": self.node_id,
            "iops_limit": self.iops_limit,
        });
        let digest = format!(
            "tier1:adjust_scrub_iops:{}:{}",
            self.node_id, self.iops_limit
        );
        let op = AdminOpKind::AdjustScrubIops {
            target_node_id: self.node_id.to_owned(),
            iops_limit: self.iops_limit,
        };
        let reply = ctx.execute_admin_op(ctrl, self.action_name(), digest, op)?;
        Ok(tier1_applied_response(self.action_name(), fields, &reply))
    }
}

struct SetRebalanceThrottleCommand<'a> {
    target: &'a str,
    mbps: u32,
}

impl ActionCommand for SetRebalanceThrottleCommand<'_> {
    fn descriptor(&self) -> &'static ActionDescriptor {
        descriptor(ActionId::SetRebalanceThrottle)
    }

    fn target_node(&self) -> Option<&str> {
        Some(self.target)
    }

    fn execute(&self, ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
        let ctrl = ctx.controller();
        let fields = serde_json::json!({
            "target": self.target,
            "mbps": self.mbps,
        });
        let digest = format!("tier1:set_rebalance_throttle:{}:{}", self.target, self.mbps);
        let op = AdminOpKind::SetRebalanceThrottle {
            target: self.target.to_owned(),
            mbps: self.mbps,
        };
        let reply = ctx.execute_admin_op(ctrl, self.action_name(), digest, op)?;
        Ok(tier1_applied_response(self.action_name(), fields, &reply))
    }
}

struct PromoteHealthyStandbyCommand<'a> {
    group_id: &'a str,
    standby_replica_id: &'a str,
}

impl ActionCommand for PromoteHealthyStandbyCommand<'_> {
    fn descriptor(&self) -> &'static ActionDescriptor {
        descriptor(ActionId::PromoteHealthyStandby)
    }

    fn execute(&self, ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
        let ctrl = ctx.controller();
        let snap = ctrl.cluster_snapshot()?;
        let (target_node_id, request) =
            resolve_promote_term_request(&snap, self.group_id, self.standby_replica_id)?;
        let digest = format!("tier1:promote_standby:{}:{target_node_id}", request.group);
        let op = AdminOpKind::PromoteTerm {
            target_node_id: target_node_id.clone(),
            request,
        };
        let reply = ctx.execute_admin_op(ctrl, self.action_name(), digest, op)?;
        Ok(tier1_applied_response(
            self.action_name(),
            serde_json::json!({
                "group_id": self.group_id,
                "standby_replica_id": self.standby_replica_id,
                "target_node_id": target_node_id,
            }),
            &reply,
        ))
    }
}

struct AcknowledgeResolvedAlertCommand<'a> {
    incident_id: &'a str,
    reason: &'a str,
}

impl ActionCommand for AcknowledgeResolvedAlertCommand<'_> {
    fn descriptor(&self) -> &'static ActionDescriptor {
        descriptor(ActionId::AcknowledgeResolvedAlert)
    }

    fn execute(&self, _ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
        Ok(serde_json::json!({
            "acknowledged": true,
            "incident_id": self.incident_id,
            "reason": self.reason,
        }))
    }
}

struct SealWormSnapshotCommand<'a> {
    action: &'a Tier1Action,
}

impl ActionCommand for SealWormSnapshotCommand<'_> {
    fn descriptor(&self) -> &'static ActionDescriptor {
        descriptor(ActionId::SealWormSnapshot)
    }

    fn execute(&self, ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
        let ctrl = ctx.controller();
        ctrl.seal_worm_snapshot(self.action, ctx.exec_ctx())
    }
}

struct QuarantinePrincipalCommand<'a> {
    action: &'a Tier1Action,
}

impl ActionCommand for QuarantinePrincipalCommand<'_> {
    fn descriptor(&self) -> &'static ActionDescriptor {
        descriptor(ActionId::QuarantinePrincipal)
    }

    fn execute(&self, ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
        let ctrl = ctx.controller();
        ctrl.quarantine_principal(self.action, ctx.exec_ctx())
    }
}
