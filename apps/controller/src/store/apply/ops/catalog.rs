use super::{append_outbox_event_in_tx, finish_audited_op};
use crate::audit::AuditInput;
use crate::store::{
    HOOK_CONFIGS_TABLE, HOOK_DLQ_TABLE, HookRegistration, ILM_POLICIES_TABLE,
    SNAPSHOT_SCHEDULES_TABLE, TENANT_QUOTAS_TABLE,
    apply::{
        ApplyRejection, ApplyResult,
        events::{QuotaUpdatedPayload, encode_event_data},
    },
    commands::{ApplyOutcome, RaftMeta},
    snapshot::{OpsSnapshotDelta, SnapshotDelta},
};
use contracts::{
    events::{CloudEvent, EventSeverity, HookDlqEntry, HookUpsertRequest},
    ops::{IlmPolicy, SnapshotSchedule, TenantQuota},
};

/// Preserve an existing hook's HMAC secret when an upsert request leaves `secret`
/// omitted, empty, `[REDACTED]`, or equal to the current masked preview.
fn preserve_hook_secret(incoming: &mut HookUpsertRequest, existing: &HookUpsertRequest) {
    let masked = existing
        .secret
        .as_ref()
        .map(|s| contracts::events::mask_secret(s.expose_secret()));
    let keep = match incoming.secret.as_ref() {
        None => true,
        Some(secret) => {
            let raw = secret.expose_secret();
            raw.is_empty()
                || raw == contracts::REDACTED
                || masked.as_deref().is_some_and(|m| m == raw)
        }
    };
    if keep {
        incoming.secret = existing.secret.clone();
    }
}

fn next_hook_revision(meta: &RaftMeta) -> Result<u64, ApplyRejection> {
    meta.domain_revisions
        .hooks
        .checked_add(1)
        .ok_or_else(|| ApplyRejection::resource_exhausted("hook revision exhausted"))
}

pub(super) fn apply_upsert_hook(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    mut hook: HookUpsertRequest,
    audit: AuditInput,
    ctx: crate::store::apply::ApplyContext<'_>,
) -> ApplyResult {
    let mut tbl = tx.open_table(HOOK_CONFIGS_TABLE.def())?;
    let revision = next_hook_revision(meta)?;
    let incarnation =
        if let Some(existing) = HOOK_CONFIGS_TABLE.get_from(&tbl, hook.id.as_bytes())? {
            preserve_hook_secret(&mut hook, &existing.hook);
            existing.incarnation
        } else {
            if ctx.hook_identity_version == 0 {
                0
            } else {
                revision
            }
        };
    hook.validate_with_loopback(ctx.allow_loopback_hooks)
        .map_err(ApplyRejection::invalid)?;
    // A delete can remove the source of a patch, and rotation can make a
    // previously returned preview stale. Neither value is a replacement key.
    hooks::engine::validate_resolved_secret(&hook).map_err(ApplyRejection::invalid)?;
    let config = Box::new(hook.to_masked_config());
    let id = hook.id.clone();
    let registration = HookRegistration { incarnation, hook };
    HOOK_CONFIGS_TABLE.put_into(&mut tbl, id.as_bytes(), &registration)?;
    drop(tbl);

    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            hook_changes: vec![(id, Some(registration))],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    meta.domain_revisions.hooks = revision;
    let audit = super::commit_audit(tx, meta, audit)?;
    Ok((
        ApplyOutcome::HookUpserted {
            revision: meta.revision,
            audit,
            config,
        },
        delta,
    ))
}

pub(super) fn apply_delete_hook(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    hook_id: String,
    audit: AuditInput,
) -> ApplyResult {
    let revision = next_hook_revision(meta)?;
    if !HOOK_CONFIGS_TABLE.delete(tx, hook_id.as_bytes())? {
        return Err(ApplyRejection::not_found("hook not found").into());
    }

    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            hook_changes: vec![(hook_id, None)],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    meta.domain_revisions.hooks = revision;
    finish_audited_op(tx, meta, audit, delta)
}

// Replicated admission limit, independent of local memory and startup options.
// Leave room in the default 64 MiB controller image for progress and recovery.
const MAX_DLQ_BYTES: usize = 4 * 1024 * 1024;

pub(super) fn apply_upsert_hook_dlq(
    ctx: crate::store::apply::ApplyContext<'_>,
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    entry: HookDlqEntry,
) -> ApplyResult {
    let mut tbl = tx.open_table(HOOK_DLQ_TABLE.def())?;
    let key = entry.entry_id.as_bytes();
    let bytes = HOOK_DLQ_TABLE.codec().encode(&entry)?;
    let previous = tbl
        .get(key)?
        .map(|v| v.value().len() + key.len())
        .unwrap_or_default();
    let total = ctx
        .dlq_bytes
        .get()
        .checked_sub(previous)
        .and_then(|n| n.checked_add(key.len() + bytes.len()))
        .ok_or_else(|| model::Error::Corruption("invalid hook byte accounting".into()))?;
    // Already over budget after upgrade? Permit draining or shrinking only.
    if total > MAX_DLQ_BYTES && total > ctx.dlq_bytes.get() {
        return Err(ApplyRejection::resource_exhausted("hook dead letter byte limit").into());
    }
    if previous == 0 {
        meta.hook_dlq_head_seq = meta.hook_dlq_head_seq.saturating_add(1);
    }
    tbl.insert(key, bytes.as_slice())?;
    ctx.dlq_bytes.set(total);
    drop(tbl);
    meta.revision = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            dlq_changes: vec![(entry.entry_id.clone(), Some(entry.map_event(Into::into)))],
            dlq_bytes: Some(total),
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        delta,
    ))
}

pub(super) fn apply_remove_hook_dlq(
    ctx: crate::store::apply::ApplyContext<'_>,
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    entry_id: String,
) -> ApplyResult {
    let mut tbl = tx.open_table(HOOK_DLQ_TABLE.def())?;
    if let Some(old) = tbl.remove(entry_id.as_bytes())? {
        ctx.dlq_bytes.set(
            ctx.dlq_bytes
                .get()
                .checked_sub(entry_id.len() + old.value().len())
                .ok_or_else(|| model::Error::Corruption("invalid hook byte accounting".into()))?,
        );
    }
    meta.revision = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            dlq_changes: vec![(entry_id, None)],
            dlq_bytes: Some(ctx.dlq_bytes.get()),
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        delta,
    ))
}

pub(super) fn apply_upsert_tenant_quota(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    quota: TenantQuota,
    audit: AuditInput,
) -> ApplyResult {
    quota.validate().map_err(ApplyRejection::invalid)?;
    TENANT_QUOTAS_TABLE.put(tx, quota.tenant_id.as_bytes(), &quota)?;

    let mut delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_quotas: vec![quota.clone()],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let sev = if quota.limits.hard_bytes > 0 && quota.limits.warn_at_pct >= 95 {
        EventSeverity::Warning
    } else {
        EventSeverity::Info
    };
    let evt = CloudEvent::new(
        format!("quota-{}-{}", quota.tenant_id, audit.timestamp_ms),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.quota.updated",
        audit.timestamp_ms,
        quota.tenant_id.clone(),
        sev,
        encode_event_data(&QuotaUpdatedPayload {
            tenant_id: &quota.tenant_id,
            soft_bytes: quota.limits.soft_bytes,
            hard_bytes: quota.limits.hard_bytes,
            max_iops: quota.limits.max_iops,
            max_bandwidth_bps: quota.limits.max_bandwidth_bps,
            warn_at_pct: quota.limits.warn_at_pct,
        })?,
    );
    append_outbox_event_in_tx(tx, meta, &mut delta, evt, audit.timestamp_ms)?;

    meta.domain_revisions.quota = meta.domain_revisions.quota.saturating_add(1);
    finish_audited_op(tx, meta, audit, delta)
}

pub(super) fn apply_upsert_ilm_policy(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    policy: IlmPolicy,
    audit: AuditInput,
) -> ApplyResult {
    policy.validate().map_err(ApplyRejection::invalid)?;
    ILM_POLICIES_TABLE.put(tx, policy.policy_id.as_bytes(), &policy)?;

    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_ilm_policies: vec![policy],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    finish_audited_op(tx, meta, audit, delta)
}

pub(super) fn apply_upsert_snapshot_schedule(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    schedule: SnapshotSchedule,
    audit: AuditInput,
) -> ApplyResult {
    schedule.validate().map_err(ApplyRejection::invalid)?;
    SNAPSHOT_SCHEDULES_TABLE.put(tx, schedule.schedule_id.as_bytes(), &schedule)?;

    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_snapshot_schedules: vec![schedule],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    finish_audited_op(tx, meta, audit, delta)
}
