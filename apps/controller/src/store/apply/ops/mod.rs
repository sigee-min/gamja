mod catalog;
mod progress;
mod runtime;
mod topology;

pub(in crate::store) use runtime::{OPS_REBALANCE_THROTTLE_PREFIX, OPS_SCRUB_IOPS_PREFIX};

use super::{ApplyRejection, ApplyResult};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AUDIT_LOG, MAX_OUTBOX_EVENTS, OUTBOX_EVENTS_TABLE,
    commands::{ApplyOutcome, ControllerCommand, RaftMeta},
    snapshot::SnapshotDelta,
};
use contracts::events::{CloudEvent, OutboxEventRecord};
use model::Result;

pub(super) fn append_outbox_event_in_tx(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    delta: &mut SnapshotDelta,
    event: CloudEvent,
    created_at_ms: u64,
) -> Result<()> {
    if event.validate().is_err() {
        return Ok(());
    }
    meta.outbox_head_seq = meta.outbox_head_seq.saturating_add(1).max(1);
    let record = OutboxEventRecord {
        seq: meta.outbox_head_seq,
        event,
        created_at_ms,
    };
    let mut tbl = tx.open_table(OUTBOX_EVENTS_TABLE.def())?;
    OUTBOX_EVENTS_TABLE.put_into(&mut tbl, record.seq.to_be_bytes().as_slice(), &record)?;
    let prune_before = meta
        .outbox_head_seq
        .saturating_sub(MAX_OUTBOX_EVENTS as u64);
    if prune_before > 0 {
        let mut stale_keys = Vec::new();
        for row in tbl.iter()? {
            let (k, _) = row?;
            if let Ok(bytes) = <[u8; 8]>::try_from(k.value()) {
                let seq = u64::from_be_bytes(bytes);
                if seq <= prune_before {
                    stale_keys.push(bytes.to_vec());
                } else {
                    break;
                }
            }
        }
        for key in stale_keys {
            let _ = tbl.remove(key.as_slice())?;
        }
    }
    delta.ops.outbox_events.push(record);
    Ok(())
}

/// Append an audit log entry, advance `meta.revision`, and package an [`ApplyResult`].
fn finish_audited_op(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    audit: AuditInput,
    delta: SnapshotDelta,
) -> ApplyResult {
    let entry = commit_audit(tx, meta, audit)?;
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(entry),
        },
        delta,
    ))
}

fn commit_audit(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    audit: AuditInput,
) -> model::Result<Box<contracts::controller::AuditEntry>> {
    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    Ok(Box::new(entry))
}

pub(super) fn apply_ops_command(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
    ctx: super::ApplyContext<'_>,
) -> ApplyResult {
    match cmd {
        ControllerCommand::RecordOutboxEvent {
            event,
            created_at_ms,
        } => runtime::apply_record_outbox_event(tx, meta, *event, created_at_ms),
        ControllerCommand::PinHookBatch { first } => progress::pin(tx, meta, first, ctx),
        ControllerCommand::SetOutboxDispatchCursor { seq } => progress::advance(tx, meta, seq, ctx),
        ControllerCommand::UpsertHook { hook, audit } => {
            catalog::apply_upsert_hook(tx, meta, *hook, *audit, ctx)
        }
        ControllerCommand::DeleteHook { hook_id, audit } => {
            catalog::apply_delete_hook(tx, meta, hook_id, *audit)
        }
        ControllerCommand::CompleteHookTarget { target, entry } => {
            progress::complete(tx, meta, *target, entry, ctx)
        }
        ControllerCommand::UpsertHookDlq { entry } => {
            catalog::apply_upsert_hook_dlq(ctx, tx, meta, *entry)
        }
        ControllerCommand::RemoveHookDlq { entry_id } => {
            catalog::apply_remove_hook_dlq(ctx, tx, meta, entry_id)
        }
        ControllerCommand::UpsertTenantQuota { quota, audit } => {
            catalog::apply_upsert_tenant_quota(tx, meta, *quota, *audit)
        }
        ControllerCommand::UpsertIlmPolicy { policy, audit } => {
            catalog::apply_upsert_ilm_policy(tx, meta, *policy, *audit)
        }
        ControllerCommand::UpsertSnapshotSchedule { schedule, audit } => {
            catalog::apply_upsert_snapshot_schedule(tx, meta, *schedule, *audit)
        }
        ControllerCommand::UpdateFeatureGate { gate, audit } => {
            topology::apply_update_feature_gate(tx, meta, *gate, *audit)
        }
        ControllerCommand::UpsertExternalAuth { config, audit } => {
            topology::apply_upsert_external_auth(tx, meta, *config, *audit)
        }
        ControllerCommand::RotateScimToken(cmd) => {
            topology::apply_rotate_scim_token(tx, meta, *cmd)
        }
        ControllerCommand::SetScrubIops { config, audit } => {
            runtime::apply_set_scrub_iops(tx, meta, config, *audit)
        }
        ControllerCommand::SetRebalanceThrottle { config, audit } => {
            runtime::apply_set_rebalance_throttle(tx, meta, config, *audit)
        }
        _ => Err(ApplyRejection::invalid_arg("unexpected non-ops command").into()),
    }
}
