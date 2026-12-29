//! Ransomware Shield Tier-1/Tier-2 blocking executors over `transport::ControllerClient`.

use autopilot::{ExecutionContext, Tier1Action, Tier2Action};
use contracts::security_shield::{QuarantineTarget, WormLockTarget};
use transport::{ControllerClient, QuarantineRequest, RestoreWormRequest, SealWormRequest};

pub(super) fn seal_worm_snapshot_blocking(
    ctrl: &ControllerClient,
    action: &Tier1Action,
    exec_ctx: &ExecutionContext,
) -> Result<serde_json::Value, String> {
    let Tier1Action::SealWormSnapshot {
        scope,
        snapshot_id,
        base_generation,
        retain_secs,
        principal_id,
        reason,
    } = action
    else {
        return Err("expected Tier1Action::SealWormSnapshot".to_owned());
    };
    let req = SealWormRequest {
        lock_id: None,
        target: WormLockTarget {
            scope: scope.clone(),
            snapshot_id: snapshot_id.clone(),
            branch_id: None,
            base_generation: *base_generation,
            principal_id: principal_id.clone(),
            reason: reason.clone(),
        },
        retain_secs: *retain_secs,
        sealed_at_ms: None,
        retain_until_ms: None,
        sealed_by: Some(exec_ctx.actor.clone()),
    };
    let record = ctrl.shield_seal_worm(&req).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "sealed": true,
        "lock_id": record.lock_id,
        "lock": record,
    }))
}

pub(super) fn quarantine_principal_blocking(
    ctrl: &ControllerClient,
    action: &Tier1Action,
    exec_ctx: &ExecutionContext,
) -> Result<serde_json::Value, String> {
    let Tier1Action::QuarantinePrincipal {
        principal_id,
        incident_id,
        worm_lock_id,
        reason,
    } = action
    else {
        return Err("expected Tier1Action::QuarantinePrincipal".to_owned());
    };
    let req = QuarantineRequest {
        target: QuarantineTarget {
            principal_id: principal_id.clone(),
            reason: reason.clone(),
            worm_lock_id: worm_lock_id.clone(),
        },
        incident_id: Some(incident_id.clone()),
        quarantined_by: Some(exec_ctx.actor.clone()),
    };
    let record = ctrl.shield_quarantine(&req).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "quarantined": true,
        "principal_id": record.target.principal_id,
        "record": record,
    }))
}

pub(super) fn restore_worm_snapshot_blocking(
    ctrl: &ControllerClient,
    action: &Tier2Action,
    _exec_ctx: &ExecutionContext,
) -> Result<serde_json::Value, String> {
    let Tier2Action::RestoreWormSnapshot {
        lock_id,
        target_scope,
        target_generation,
        reason,
    } = action
    else {
        return Err("expected Tier2Action::RestoreWormSnapshot".to_owned());
    };
    let req = RestoreWormRequest {
        lock_id: lock_id.clone(),
        target_scope: Some(target_scope.clone()),
        target_generation: Some(*target_generation),
        reason: Some(reason.clone()),
    };
    let reply = ctrl.shield_restore_worm(&req).map_err(|e| e.to_string())?;
    serde_json::to_value(reply).map_err(|e| e.to_string())
}
