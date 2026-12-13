//! Real Tier-1 and Tier-2 controller/agent RPC execution via Open/Closed Command handlers.

mod promote;
#[cfg(test)]
pub(super) mod tests;
mod tier1_commands;
mod tier2_commands;

use super::shield::{
    quarantine_principal_blocking, restore_worm_snapshot_blocking, seal_worm_snapshot_blocking,
};
use autopilot::{
    ActionDescriptor, ExecutionContext, MaintenanceScopeKind, Tier1Action, Tier2Action,
    check_maintenance_gate,
};
use contracts::controller::{
    AdminOpKind, AdminOpReply, AdminOpRequest, ClusterSnapshot, ErasurePolicyUpdate,
    PlacementPolicyRecord,
};
use transport::ControllerClient;

pub(crate) use promote::find_maintenance_conflict;

/// Execute a Tier-1 autonomous action via its registered [`ActionCommand`] handler.
pub(crate) fn execute_tier1_blocking(
    controller: &ControllerClient,
    action: &Tier1Action,
    exec_ctx: &ExecutionContext,
) -> Result<serde_json::Value, String> {
    let ctx = CommandContext::new(controller, exec_ctx);
    tier1_commands::dispatch_tier1_action(action, &ctx)
}

/// Execute an approved Tier-2 action via its registered [`ActionCommand`] handler.
pub(crate) fn execute_tier2_blocking(
    controller: &ControllerClient,
    action: &Tier2Action,
    exec_ctx: &ExecutionContext,
) -> Result<serde_json::Value, String> {
    let ctx = CommandContext::new(controller, exec_ctx);
    tier2_commands::dispatch_tier2_action(action, &ctx)
}

/// Internal controller RPC port isolating command handlers from concrete transport clients.
pub(super) trait ControllerOpsPort: Sync {
    fn cluster_snapshot(&self) -> Result<ClusterSnapshot, String>;
    fn admin_execute(&self, req: &AdminOpRequest) -> Result<AdminOpReply, String>;
    fn update_erasure_policy(
        &self,
        record: &ErasurePolicyUpdate,
    ) -> Result<PlacementPolicyRecord, String>;
    fn seal_worm_snapshot(
        &self,
        action: &Tier1Action,
        exec_ctx: &ExecutionContext,
    ) -> Result<serde_json::Value, String>;
    fn quarantine_principal(
        &self,
        action: &Tier1Action,
        exec_ctx: &ExecutionContext,
    ) -> Result<serde_json::Value, String>;
    fn restore_worm_snapshot(
        &self,
        action: &Tier2Action,
        exec_ctx: &ExecutionContext,
    ) -> Result<serde_json::Value, String>;
}

impl ControllerOpsPort for ControllerClient {
    fn cluster_snapshot(&self) -> Result<ClusterSnapshot, String> {
        ControllerClient::cluster_snapshot(self).map_err(|e| e.to_string())
    }

    fn admin_execute(&self, req: &AdminOpRequest) -> Result<AdminOpReply, String> {
        ControllerClient::admin_execute(self, req).map_err(|e| e.to_string())
    }

    fn update_erasure_policy(
        &self,
        record: &ErasurePolicyUpdate,
    ) -> Result<PlacementPolicyRecord, String> {
        ControllerClient::update_erasure_policy(self, record).map_err(|e| e.to_string())
    }

    fn seal_worm_snapshot(
        &self,
        action: &Tier1Action,
        exec_ctx: &ExecutionContext,
    ) -> Result<serde_json::Value, String> {
        seal_worm_snapshot_blocking(self, action, exec_ctx)
    }

    fn quarantine_principal(
        &self,
        action: &Tier1Action,
        exec_ctx: &ExecutionContext,
    ) -> Result<serde_json::Value, String> {
        quarantine_principal_blocking(self, action, exec_ctx)
    }

    fn restore_worm_snapshot(
        &self,
        action: &Tier2Action,
        exec_ctx: &ExecutionContext,
    ) -> Result<serde_json::Value, String> {
        restore_worm_snapshot_blocking(self, action, exec_ctx)
    }
}

/// Scope of `in_flight_maintenance` conflict validation performed before command execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MaintenanceCheck<'a> {
    None,
    ClusterWide,
    Node(&'a str),
}

/// Shared execution context passed to every [`ActionCommand`] handler.
pub(super) struct CommandContext<'a> {
    controller: &'a dyn ControllerOpsPort,
    exec_ctx: &'a ExecutionContext,
}

impl<'a> CommandContext<'a> {
    pub(super) const fn new(
        controller: &'a dyn ControllerOpsPort,
        exec_ctx: &'a ExecutionContext,
    ) -> Self {
        Self {
            controller,
            exec_ctx,
        }
    }

    pub(super) const fn controller(&self) -> &'a dyn ControllerOpsPort {
        self.controller
    }

    pub(super) const fn exec_ctx(&self) -> &'a ExecutionContext {
        self.exec_ctx
    }

    pub(super) fn actor(&self) -> &str {
        self.exec_ctx.actor.as_str()
    }

    pub(super) fn on_behalf_of(&self) -> &str {
        self.exec_ctx.on_behalf_of.as_str()
    }

    /// Submit a controller `AdminOpRequest` and fail explicitly when `reply.ok` is false.
    pub(super) fn execute_admin_op(
        &self,
        ctrl: &dyn ControllerOpsPort,
        action_name: &str,
        confirmation_digest: String,
        op: AdminOpKind,
    ) -> Result<AdminOpReply, String> {
        let req = AdminOpRequest {
            on_behalf_of: self.exec_ctx.on_behalf_of.clone(),
            confirmation_digest,
            op,
        };
        let reply = ctrl.admin_execute(&req)?;
        if !reply.ok {
            return Err(format!("controller {action_name} failed: {}", reply.detail));
        }
        Ok(reply)
    }
}

/// Open/Closed command interface for individual Tier-1 and Tier-2 operational actions.
pub(super) trait ActionCommand {
    fn descriptor(&self) -> &'static ActionDescriptor;

    fn action_name(&self) -> &str {
        self.descriptor().wire_name
    }

    fn target_node(&self) -> Option<&str> {
        None
    }

    fn maintenance_scope(&self) -> MaintenanceCheck<'_> {
        let desc = self.descriptor();
        if !desc.requires_maintenance_guard {
            return MaintenanceCheck::None;
        }
        match desc.maintenance_scope {
            MaintenanceScopeKind::None => MaintenanceCheck::None,
            MaintenanceScopeKind::ClusterWide => MaintenanceCheck::ClusterWide,
            MaintenanceScopeKind::TargetNode => self
                .target_node()
                .map_or(MaintenanceCheck::ClusterWide, MaintenanceCheck::Node),
        }
    }

    fn execute(&self, ctx: &CommandContext<'_>) -> Result<serde_json::Value, String>;
}

/// Shared command dispatch pipeline: pre-flight maintenance conflict guard -> command execution.
pub(super) fn dispatch_command<C: ActionCommand + ?Sized>(
    cmd: &C,
    ctx: &CommandContext<'_>,
) -> Result<serde_json::Value, String> {
    check_maintenance_conflict(
        cmd.descriptor(),
        cmd.action_name(),
        cmd.maintenance_scope(),
        ctx,
    )?;
    cmd.execute(ctx)
}

fn check_maintenance_conflict(
    desc: &ActionDescriptor,
    action_name: &str,
    scope: MaintenanceCheck<'_>,
    ctx: &CommandContext<'_>,
) -> Result<(), String> {
    if !desc.requires_maintenance_guard {
        return Ok(());
    }
    let target_node = match scope {
        MaintenanceCheck::None => return Ok(()),
        MaintenanceCheck::ClusterWide => None,
        MaintenanceCheck::Node(node_id) => Some(node_id),
    };
    let snap = ctx
        .controller()
        .cluster_snapshot()
        .map_err(|e| format!("maintenance conflict check failed (fail-closed): {e}"))?;
    if let Some(conflict) = find_maintenance_conflict(&snap, target_node) {
        if let Err(reason) = check_maintenance_gate(desc, action_name, true) {
            return Err(format!(
                "suppressed by controller in_flight_maintenance: {conflict} ({reason})"
            ));
        }
        return Err(format!(
            "suppressed by controller in_flight_maintenance: {conflict}"
        ));
    }
    Ok(())
}

pub(super) fn tier1_applied_response(
    action: &str,
    fields: serde_json::Value,
    reply: &AdminOpReply,
) -> serde_json::Value {
    let base = serde_json::json!({
        "applied": true,
        "action": action,
        "audit_seq": reply.audit_seq,
        "audit_hash": model::hex::encode(&reply.audit_hash),
        "detail": reply.detail,
    });
    merge_json_fields(base, fields)
}

pub(super) fn tier2_executed_response(
    action: &str,
    actor: &str,
    fields: serde_json::Value,
    reply: &AdminOpReply,
) -> serde_json::Value {
    let base = serde_json::json!({
        "executed": true,
        "action": action,
        "actor": actor,
        "audit_seq": reply.audit_seq,
        "audit_hash": model::hex::encode(&reply.audit_hash),
        "detail": reply.detail,
    });
    merge_json_fields(base, fields)
}

fn merge_json_fields(mut base: serde_json::Value, extra: serde_json::Value) -> serde_json::Value {
    if let (serde_json::Value::Object(dst), serde_json::Value::Object(src)) = (&mut base, extra) {
        for (k, v) in src {
            dst.insert(k, v);
        }
    }
    base
}
