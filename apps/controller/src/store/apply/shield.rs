use super::{ApplyRejection, ApplyResult, ops::append_outbox_event_in_tx};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AUDIT_LOG, OPS_STATE, QUARANTINE_CODEC, SHIELD_ALERTS_TOTAL_CODEC, SHIELD_POLICY_CODEC,
    WORM_LOCK_CODEC,
    apply::events::{
        PrincipalQuarantinedPayload, PrincipalUnquarantinedPayload, ShieldPolicyUpdatedPayload,
        WormExpiredPayload, WormRestoredPayload, WormSealedPayload, encode_event_data,
    },
    commands::{ApplyOutcome, ControllerCommand, RaftMeta},
    snapshot::{SecuritySnapshotDelta, SnapshotDelta},
};
use contracts::{
    events::{CloudEvent, EventSeverity},
    security_shield::{QuarantinedPrincipal, ShieldPolicy, WORM_LOCK_PREFIX, WormLockRecord},
};
use model::Result;

pub(in crate::store) const OPS_SHIELD_POLICY_KEY: &[u8] = b"shield_policy";
pub(in crate::store) const OPS_SHIELD_ALERTS_TOTAL_KEY: &[u8] = b"shield_alerts_total";
pub(in crate::store) const OPS_WORM_LOCK_PREFIX: &[u8] = WORM_LOCK_PREFIX;
pub(in crate::store) const OPS_QUARANTINE_PREFIX: &[u8] = b"\x82quarantine/";

pub(in crate::store) fn worm_lock_ops_key(lock_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(OPS_WORM_LOCK_PREFIX.len() + lock_id.len());
    key.extend_from_slice(OPS_WORM_LOCK_PREFIX);
    key.extend_from_slice(lock_id.as_bytes());
    key
}

pub(in crate::store) fn quarantine_ops_key(principal_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(OPS_QUARANTINE_PREFIX.len() + principal_id.len());
    key.extend_from_slice(OPS_QUARANTINE_PREFIX);
    key.extend_from_slice(principal_id.as_bytes());
    key
}

fn finalize_shield_tx(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    mut delta: SnapshotDelta,
    evt: CloudEvent,
    evt_time_ms: u64,
    audit: AuditInput,
) -> ApplyResult {
    let next_rev = meta.revision.saturating_add(1);
    append_outbox_event_in_tx(tx, meta, &mut delta, evt, evt_time_ms)?;
    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = next_rev;
    meta.domain_revisions.shield = meta.domain_revisions.shield.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn increment_suspected_alerts_in_tx(
    tx: &volume::kv::WriteTransaction<'_>,
    delta: &mut SnapshotDelta,
) -> Result<()> {
    let mut tbl = tx.open_table(OPS_STATE)?;
    let current = SHIELD_ALERTS_TOTAL_CODEC
        .get_from(&tbl, OPS_SHIELD_ALERTS_TOTAL_KEY)?
        .unwrap_or(0);
    let next = current.saturating_add(1);
    SHIELD_ALERTS_TOTAL_CODEC.put_into(&mut tbl, OPS_SHIELD_ALERTS_TOTAL_KEY, &next)?;
    delta.security.shield_suspected_alerts_delta = delta
        .security
        .shield_suspected_alerts_delta
        .saturating_add(1);
    Ok(())
}

pub(super) fn apply_shield_command(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
) -> ApplyResult {
    match cmd {
        ControllerCommand::UpsertShieldPolicy {
            expected_policy_revision,
            policy,
            audit,
        } => apply_upsert_shield_policy(tx, meta, expected_policy_revision, *policy, *audit),
        ControllerCommand::SealWormSnapshot { lock, audit } => {
            apply_seal_worm_snapshot(tx, meta, *lock, *audit)
        }
        ControllerCommand::DeleteWormSnapshot {
            lock_id,
            now_ms,
            audit,
        } => apply_delete_worm_snapshot(tx, meta, lock_id, now_ms, *audit),
        ControllerCommand::RestoreWormSnapshot(cmd) => apply_restore_worm_snapshot(tx, meta, *cmd),
        ControllerCommand::QuarantinePrincipal { record, audit } => {
            apply_quarantine_principal(tx, meta, *record, *audit)
        }
        ControllerCommand::UnquarantinePrincipal {
            principal_id,
            now_ms,
            audit,
        } => apply_unquarantine_principal(tx, meta, principal_id, now_ms, *audit),
        _ => Err(ApplyRejection::invalid_arg("unexpected non-shield command").into()),
    }
}

fn apply_upsert_shield_policy(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    expected_policy_revision: u64,
    policy: ShieldPolicy,
    audit: AuditInput,
) -> ApplyResult {
    if expected_policy_revision != meta.shield_policy_revision {
        return Err(ApplyRejection::conflict("Shield policy changed since it was read").into());
    }
    policy.validate().map_err(ApplyRejection::invalid)?;
    let next_rev = meta
        .revision
        .checked_add(1)
        .ok_or_else(|| ApplyRejection::resource_exhausted("Shield policy revision exhausted"))?;
    let mut tbl = tx.open_table(OPS_STATE)?;
    SHIELD_POLICY_CODEC.put_into(&mut tbl, OPS_SHIELD_POLICY_KEY, &policy)?;
    drop(tbl);

    let delta = SnapshotDelta {
        security: SecuritySnapshotDelta {
            shield_policy: Some(policy.clone()),
            ..SecuritySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("shield-policy-{next_rev}"),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.security.shield_policy_updated",
        audit.timestamp_ms,
        "shield-policy",
        EventSeverity::Info,
        encode_event_data(&ShieldPolicyUpdatedPayload {
            enabled: policy.enabled,
            auto_worm_freeze: policy.auto_worm_freeze,
            auto_quarantine_principal: policy.auto_quarantine_principal,
            compression_ratio_floor: policy.compression_ratio_floor,
            min_burst_ops: policy.min_burst_ops,
            min_burst_bytes: policy.min_burst_bytes,
            window_secs: policy.window_secs,
            worm_retain_secs: policy.worm_retain_secs,
        })?,
    );
    let ts = audit.timestamp_ms;
    let applied = finalize_shield_tx(tx, meta, delta, evt, ts, audit)?;
    meta.shield_policy_revision = meta.revision;
    Ok(applied)
}

fn apply_seal_worm_snapshot(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    lock: WormLockRecord,
    audit: AuditInput,
) -> ApplyResult {
    lock.validate().map_err(ApplyRejection::invalid)?;
    let mut tbl = tx.open_table(OPS_STATE)?;
    let key = worm_lock_ops_key(&lock.lock_id);
    if tbl.get(key.as_slice())?.is_some() {
        return Err(ApplyRejection::conflict(format!(
            "WORM lock '{}' already exists and is immutable",
            lock.lock_id
        ))
        .into());
    }
    WORM_LOCK_CODEC.put_into(&mut tbl, key.as_slice(), &lock)?;
    drop(tbl);

    let next_rev = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        security: SecuritySnapshotDelta {
            upsert_worm_locks: vec![lock.clone()],
            ..SecuritySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("worm-seal-{}-{next_rev}", lock.lock_id),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.security.worm_sealed",
        lock.sealed_at_ms,
        lock.lock_id.clone(),
        EventSeverity::Warning,
        encode_event_data(&WormSealedPayload {
            lock_id: &lock.lock_id,
            scope: &lock.target.scope,
            snapshot_id: &lock.target.snapshot_id,
            base_generation: lock.target.base_generation,
            retain_until_ms: lock.retain_until_ms,
            principal_id: &lock.target.principal_id,
        })?,
    );
    let ts = audit.timestamp_ms;
    finalize_shield_tx(tx, meta, delta, evt, ts, audit)
}

fn apply_delete_worm_snapshot(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    lock_id: String,
    now_ms: u64,
    audit: AuditInput,
) -> ApplyResult {
    let mut tbl = tx.open_table(OPS_STATE)?;
    let key = worm_lock_ops_key(&lock_id);
    let lock = WORM_LOCK_CODEC
        .get_from(&tbl, key.as_slice())?
        .ok_or_else(|| ApplyRejection::not_found(format!("WORM lock '{lock_id}' not found")))?;

    if !lock.can_expire_at(now_ms) {
        return Err(ApplyRejection::unauthorized(format!(
            "WORM lock '{lock_id}' is immutable until retain_until_ms={}",
            lock.retain_until_ms
        ))
        .into());
    }

    let _ = tbl.remove(key.as_slice())?;
    drop(tbl);

    let next_rev = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        security: SecuritySnapshotDelta {
            delete_worm_locks: vec![lock_id.clone()],
            ..SecuritySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("worm-delete-{lock_id}-{next_rev}"),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.security.worm_expired",
        now_ms,
        lock_id,
        EventSeverity::Info,
        encode_event_data(&WormExpiredPayload {
            lock_id: &lock.lock_id,
            retain_until_ms: lock.retain_until_ms,
            deleted_at_ms: now_ms,
        })?,
    );
    finalize_shield_tx(tx, meta, delta, evt, now_ms, audit)
}

fn apply_restore_worm_snapshot(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    params: crate::store::commands::RestoreWormSnapshotCmd,
) -> ApplyResult {
    let crate::store::commands::RestoreWormSnapshotCmd {
        lock_id,
        target_scope,
        target_generation,
        reason,
        now_ms,
        audit,
    } = params;
    if target_scope.trim().is_empty() || reason.trim().is_empty() {
        return Err(ApplyRejection::invalid_arg(
            "restore target_scope and reason must be non-empty",
        )
        .into());
    }
    let tbl = tx.open_table(OPS_STATE)?;
    let key = worm_lock_ops_key(&lock_id);
    let lock = WORM_LOCK_CODEC
        .get_from(&tbl, key.as_slice())?
        .ok_or_else(|| ApplyRejection::not_found(format!("WORM lock '{lock_id}' not found")))?;
    drop(tbl);

    let next_rev = meta.revision.saturating_add(1);
    let evt = CloudEvent::new(
        format!("worm-restore-{lock_id}-{next_rev}"),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.security.worm_restored",
        now_ms,
        lock_id,
        EventSeverity::Warning,
        encode_event_data(&WormRestoredPayload {
            lock_id: &lock.lock_id,
            snapshot_id: &lock.target.snapshot_id,
            target_scope: &target_scope,
            target_generation,
            reason: &reason,
        })?,
    );
    finalize_shield_tx(tx, meta, SnapshotDelta::default(), evt, now_ms, audit)
}

fn apply_quarantine_principal(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    record: QuarantinedPrincipal,
    audit: AuditInput,
) -> ApplyResult {
    record.validate().map_err(ApplyRejection::invalid)?;
    let mut tbl = tx.open_table(OPS_STATE)?;
    let key = quarantine_ops_key(&record.target.principal_id);
    QUARANTINE_CODEC.put_into(&mut tbl, key.as_slice(), &record)?;
    drop(tbl);

    let next_rev = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        security: SecuritySnapshotDelta {
            upsert_quarantined: vec![record.clone()],
            ..SecuritySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("shield-quarantine-{next_rev}"),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.security.principal_quarantined",
        record.quarantined_at_ms,
        record.target.principal_id.clone(),
        EventSeverity::Critical,
        encode_event_data(&PrincipalQuarantinedPayload {
            principal_id: &record.target.principal_id,
            incident_id: &record.incident_id,
            worm_lock_id: record.target.worm_lock_id.as_deref(),
            reason: &record.target.reason,
        })?,
    );
    let ts = audit.timestamp_ms;
    finalize_shield_tx(tx, meta, delta, evt, ts, audit)
}

fn apply_unquarantine_principal(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    principal_id: String,
    now_ms: u64,
    audit: AuditInput,
) -> ApplyResult {
    if principal_id.trim().is_empty() {
        return Err(ApplyRejection::invalid_arg("principal_id must be non-empty").into());
    }
    let mut tbl = tx.open_table(OPS_STATE)?;
    let key = quarantine_ops_key(&principal_id);
    let prior = QUARANTINE_CODEC
        .get_from(&tbl, key.as_slice())?
        .ok_or_else(|| {
            ApplyRejection::not_found(format!("principal '{principal_id}' is not quarantined"))
        })?;
    let _ = tbl.remove(key.as_slice())?;
    drop(tbl);

    let next_rev = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        security: SecuritySnapshotDelta {
            delete_quarantined: vec![principal_id.clone()],
            ..SecuritySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("shield-unquarantine-{next_rev}"),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.security.principal_unquarantined",
        now_ms,
        principal_id,
        EventSeverity::Info,
        encode_event_data(&PrincipalUnquarantinedPayload {
            principal_id: &prior.target.principal_id,
            incident_id: &prior.incident_id,
            released_at_ms: now_ms,
        })?,
    );
    finalize_shield_tx(tx, meta, delta, evt, now_ms, audit)
}
