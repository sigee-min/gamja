pub(in crate::store) mod catalog;
pub(in crate::store) mod progress;
pub(in crate::store) mod runtime;
pub(in crate::store) mod storage_profiles;
pub(in crate::store) mod topology;

pub(in crate::store) use runtime::{OPS_REBALANCE_THROTTLE_PREFIX, OPS_SCRUB_IOPS_PREFIX};

use super::ApplyResult;
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AUDIT_LOG, MAX_OUTBOX_EVENTS, OUTBOX_EVENTS_TABLE,
    commands::{ApplyOutcome, RaftMeta},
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
