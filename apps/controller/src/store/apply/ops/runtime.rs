use super::{append_outbox_event_in_tx, finish_audited_op};
use crate::audit::AuditInput;
use crate::store::{
    OPS_STATE, REBALANCE_THROTTLE_CODEC, SCRUB_IOPS_CODEC,
    apply::{
        ApplyRejection, ApplyResult,
        events::{RebalanceThrottleAdjustedPayload, ScrubIopsAdjustedPayload, encode_event_data},
        shield,
    },
    commands::{ApplyOutcome, RaftMeta},
    snapshot::{OpsSnapshotDelta, SnapshotDelta},
};
use contracts::{
    controller::AdminOpKind,
    events::{CloudEvent, EventSeverity},
};
use transport::control::{RebalanceThrottleRecord, ScrubIopsLimitRecord};

pub(in crate::store) const OPS_SCRUB_IOPS_PREFIX: &[u8] = b"\x82scrub_iops/";
pub(in crate::store) const OPS_REBALANCE_THROTTLE_PREFIX: &[u8] = b"\x82rebal_mbps/";

fn scrub_iops_ops_key(target_node_id: &str) -> Vec<u8> {
    [OPS_SCRUB_IOPS_PREFIX, target_node_id.as_bytes()].concat()
}

fn rebalance_throttle_ops_key(target: &str) -> Vec<u8> {
    [OPS_REBALANCE_THROTTLE_PREFIX, target.as_bytes()].concat()
}

pub(super) fn apply_record_outbox_event(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    event: CloudEvent,
    created_at_ms: u64,
) -> ApplyResult {
    event.validate().map_err(ApplyRejection::invalid)?;
    let mut delta = SnapshotDelta::default();
    if event.event_type == contracts::security_shield::RANSOMWARE_EVENT {
        shield::increment_suspected_alerts_in_tx(tx, &mut delta)?;
    }
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, event, created_at_ms)?;
    meta.revision = meta.revision.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        delta,
    ))
}

pub(super) fn apply_set_scrub_iops(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    config: ScrubIopsLimitRecord,
    audit: AuditInput,
) -> ApplyResult {
    (AdminOpKind::AdjustScrubIops {
        target_node_id: config.target_node_id.clone(),
        iops_limit: config.iops_limit,
    })
    .validate()
    .map_err(ApplyRejection::invalid)?;
    let mut tbl = tx.open_table(OPS_STATE)?;
    let key = scrub_iops_ops_key(&config.target_node_id);
    SCRUB_IOPS_CODEC.put_into(&mut tbl, key.as_slice(), &config)?;
    drop(tbl);

    let mut delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_scrub_iops: vec![config.clone()],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!(
            "scrub-iops-{}-{}",
            config.target_node_id, audit.timestamp_ms
        ),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.ops.scrub_iops_adjusted",
        audit.timestamp_ms,
        config.target_node_id.clone(),
        EventSeverity::Info,
        encode_event_data(&ScrubIopsAdjustedPayload {
            target_node_id: &config.target_node_id,
            iops_limit: config.iops_limit,
        })?,
    );
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, audit.timestamp_ms)?;

    meta.domain_revisions.limits = meta.domain_revisions.limits.saturating_add(1);
    finish_audited_op(tx, meta, audit, delta)
}

pub(super) fn apply_set_rebalance_throttle(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    config: RebalanceThrottleRecord,
    audit: AuditInput,
) -> ApplyResult {
    (AdminOpKind::SetRebalanceThrottle {
        target: config.target.clone(),
        mbps: config.mbps,
    })
    .validate()
    .map_err(ApplyRejection::invalid)?;
    let mut tbl = tx.open_table(OPS_STATE)?;
    let key = rebalance_throttle_ops_key(&config.target);
    REBALANCE_THROTTLE_CODEC.put_into(&mut tbl, key.as_slice(), &config)?;
    drop(tbl);

    let mut delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_rebalance_throttles: vec![config.clone()],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("rebal-throttle-{}-{}", config.target, audit.timestamp_ms),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.ops.rebalance_throttle_adjusted",
        audit.timestamp_ms,
        config.target.clone(),
        EventSeverity::Info,
        encode_event_data(&RebalanceThrottleAdjustedPayload {
            target: &config.target,
            mbps: config.mbps,
        })?,
    );
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, audit.timestamp_ms)?;

    meta.domain_revisions.limits = meta.domain_revisions.limits.saturating_add(1);
    finish_audited_op(tx, meta, audit, delta)
}
