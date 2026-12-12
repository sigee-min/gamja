use super::{append_outbox_event_in_tx, finish_audited_op};
use crate::audit::AuditInput;
use crate::store::{
    EXTERNAL_AUTH_CODEC, FEATURE_GATE_CODEC, OPS_EXTERNAL_AUTH_KEY, OPS_FEATURE_GATE_KEY,
    OPS_STATE,
    apply::{
        ApplyResult,
        events::{FeatureGateActivatedPayload, encode_event_data},
    },
    commands::{ApplyOutcome, RaftMeta, RejectedKind, RotateScimTokenCmd},
    snapshot::{SecuritySnapshotDelta, SnapshotDelta, TopologySnapshotDelta},
};
use contracts::{
    events::{CloudEvent, EventSeverity},
    ops::ClusterFeatureGate,
};

pub(super) fn apply_update_feature_gate(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    gate: ClusterFeatureGate,
    audit: AuditInput,
) -> ApplyResult {
    let mut tbl = tx.open_table(OPS_STATE)?;
    FEATURE_GATE_CODEC.put_into(&mut tbl, OPS_FEATURE_GATE_KEY, &gate)?;
    drop(tbl);

    let mut delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            feature_gate: Some(gate.clone()),
            ..TopologySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!(
            "upgrade-gate-{}-{}",
            gate.min_node_version, audit.timestamp_ms
        ),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.upgrade.feature_gate_activated",
        audit.timestamp_ms,
        gate.min_node_version.clone(),
        EventSeverity::Info,
        encode_event_data(&FeatureGateActivatedPayload {
            min_node_version: &gate.min_node_version,
            active_features: &gate.active_features,
        })?,
    );
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, audit.timestamp_ms)?;

    finish_audited_op(tx, meta, audit, delta)
}

pub(super) fn apply_upsert_external_auth(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    request: contracts::ops::ControllerExternalAuthUpsertReq,
    audit: AuditInput,
) -> ApplyResult {
    let tbl = tx.open_table(OPS_STATE)?;
    let current = EXTERNAL_AUTH_CODEC
        .get_from(&tbl, OPS_EXTERNAL_AUTH_KEY)?
        .unwrap_or_default();
    drop(tbl);
    let config = match current.merge(request, audit.timestamp_ms) {
        Ok(config) => config,
        Err(model::Error::Conflict(message)) => {
            return Ok(ApplyOutcome::rejected(RejectedKind::Conflict, message));
        }
        Err(e) => return Ok(ApplyOutcome::invalid_arg(e.to_string())),
    };
    save_external_auth(tx, meta, config, audit)
}

pub(super) fn apply_rotate_scim_token(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: RotateScimTokenCmd,
) -> ApplyResult {
    let tbl = tx.open_table(OPS_STATE)?;
    let mut config = EXTERNAL_AUTH_CODEC
        .get_from(&tbl, OPS_EXTERNAL_AUTH_KEY)?
        .unwrap_or_default();
    drop(tbl);
    config.revision = match config.to_masked_config().next_revision() {
        Ok(revision) => revision,
        Err(err) => {
            return Ok(ApplyOutcome::rejected(
                RejectedKind::Conflict,
                err.to_string(),
            ));
        }
    };
    config.scim.token_hash = Some(cmd.token_hash);
    config.scim.token_masked = Some(cmd.token_masked);
    config.scim.static_bearer_token = cmd.static_bearer_token;
    config.updated_at_ms = cmd.updated_at_ms;
    save_external_auth(tx, meta, config, cmd.audit)
}

fn save_external_auth(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    config: crate::store::StoredExternalAuthConfig,
    audit: AuditInput,
) -> ApplyResult {
    let mut tbl = tx.open_table(OPS_STATE)?;
    EXTERNAL_AUTH_CODEC.put_into(&mut tbl, OPS_EXTERNAL_AUTH_KEY, &config)?;
    drop(tbl);

    let delta = SnapshotDelta {
        security: SecuritySnapshotDelta {
            external_auth: Some(config),
            ..SecuritySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    finish_audited_op(tx, meta, audit, delta)
}
