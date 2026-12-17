use super::{append_outbox_event_in_tx, finish_audited_op};
use crate::audit::AuditInput;
use crate::store::{
    AGENTS_TABLE, EXTERNAL_AUTH_CODEC, FEATURE_GATE_CODEC, OPS_EXTERNAL_AUTH_KEY,
    OPS_FEATURE_GATE_KEY, OPS_STATE, REPLICA_GROUPS_TABLE,
    apply::{
        ApplyRejection, ApplyResult,
        events::{FeatureGateActivatedPayload, encode_event_data},
    },
    commands::{ApplyOutcome, RaftMeta, RejectedKind, RotateScimTokenCmd},
    snapshot::{SecuritySnapshotDelta, SnapshotDelta, TopologySnapshotDelta},
};
use contracts::{
    events::{CloudEvent, EventSeverity},
    ops::ClusterFeatureGate,
};

// Read through the write transaction so earlier commands in the same Raft
// batch are visible. A published snapshot can still predate those commands.
fn validate_activation(
    tx: &volume::kv::WriteTransaction<'_>,
    gate: &ClusterFeatureGate,
) -> ApplyResult<()> {
    let floor = semver::Version::parse(&gate.min_node_version)
        .map_err(|_| ApplyRejection::invalid_arg("invalid feature gate version"))?;
    if let Some(current) =
        FEATURE_GATE_CODEC.get_from(&tx.open_table(OPS_STATE)?, OPS_FEATURE_GATE_KEY)?
    {
        let previous = semver::Version::parse(&current.min_node_version)
            .map_err(|_| ApplyRejection::conflict("invalid persisted feature gate floor"))?;
        if floor.cmp_precedence(&previous).is_lt() {
            return Err(
                ApplyRejection::conflict("feature gate advanced, retry verification").into(),
            );
        }
    }
    let mut healthy = std::collections::HashSet::new();
    let agents = tx.open_table(AGENTS_TABLE.def())?;
    for row in agents.iter()? {
        let (_, value) = row?;
        let agent = AGENTS_TABLE.codec().decode(value.value())?;
        let version = semver::Version::parse(crate::store::agent_version(&agent)).ok();
        if !crate::store::healthy(&agent) || !crate::store::meets(version.as_ref(), &floor) {
            return Err(ApplyRejection::conflict(format!(
                "agent {} no longer eligible, retry verification",
                agent.node_id
            ))
            .into());
        }
        healthy.insert(agent.replica_id);
    }
    if healthy.is_empty() {
        return Err(ApplyRejection::conflict("missing upgrade evidence").into());
    }
    let groups = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
    for row in groups.iter()? {
        let (_, value) = row?;
        let group = REPLICA_GROUPS_TABLE.codec().decode(value.value())?;
        let (count, quorum) = crate::store::group_health(&group, &healthy);
        if group.sub_quorum_fail_closed || count < quorum {
            return Err(ApplyRejection::conflict("group lost quorum, retry verification").into());
        }
    }
    Ok(())
}

pub(super) fn apply_update_feature_gate(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    gate: ClusterFeatureGate,
    audit: AuditInput,
) -> ApplyResult {
    validate_activation(tx, &gate)?;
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
    append_outbox_event_in_tx(tx, meta, &mut delta, evt, audit.timestamp_ms)?;

    finish_audited_op(tx, meta, audit, delta)
}

pub(super) fn apply_upsert_external_auth(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    request: contracts::ops::ControllerExternalAuthUpsertReq,
    audit: AuditInput,
) -> ApplyResult {
    let tbl = tx.open_table(OPS_STATE)?;
    let current = EXTERNAL_AUTH_CODEC
        .get_from(&tbl, OPS_EXTERNAL_AUTH_KEY)?
        .unwrap_or_default();
    drop(tbl);
    let config = match current.merge(
        request,
        audit.timestamp_ms,
        audit.actor_role == contracts::controller::PeerRole::Console,
    ) {
        Ok(config) => config,
        Err(model::Error::Conflict(message)) => {
            return Ok(ApplyOutcome::rejected(RejectedKind::Conflict, message));
        }
        Err(e) => return Ok(ApplyOutcome::invalid_arg(e.to_string())),
    };
    save_external_auth(tx, meta, config, audit)
}

pub(super) fn apply_rotate_scim_token(
    tx: &volume::kv::WriteTransaction<'_>,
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
    tx: &volume::kv::WriteTransaction<'_>,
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
