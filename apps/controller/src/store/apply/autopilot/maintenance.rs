//! Maintenance, placement-policy, agent state-transition, and expired-artifact GC handlers.

use super::super::{ApplyRejection, ApplyResult, ops::append_outbox_event_in_tx};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AGENTS_TABLE, AUDIT_LOG, ISSUED_CERTS_TABLE, JOIN_TOKENS_TABLE, PLACEMENT_POLICIES_TABLE,
    REPLICA_GROUPS_TABLE,
    apply::events::{AdminAgentStatePayload, AgentStateUpdatedPayload, encode_event_data},
    commands::{ApplyOutcome, RaftMeta},
    snapshot::{SnapshotDelta, TopologySnapshotDelta},
};
use contracts::{
    agent::NodeState,
    controller::{ErasurePolicyUpdate, PlacementPolicyRecord, ReplicaGroupRecord},
    events::{CloudEvent, EventSeverity},
    replication::ReplicaId,
};

fn node_state_event_meta(state: NodeState) -> (EventSeverity, &'static str) {
    let sev = match state {
        NodeState::Fenced | NodeState::Degraded => EventSeverity::Warning,
        _ => EventSeverity::Info,
    };
    let evt_type = if matches!(
        state,
        NodeState::Maintenance | NodeState::Draining | NodeState::Cordoned
    ) {
        "io.gamja.node.maintenance_changed"
    } else if matches!(state, NodeState::Fenced | NodeState::Degraded) {
        "io.gamja.node.quarantined"
    } else {
        "io.gamja.node.state_changed"
    };
    (sev, evt_type)
}

pub(in crate::store::apply) fn apply_update_erasure_policy(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    update: ErasurePolicyUpdate,
    audit: AuditInput,
) -> ApplyResult {
    // The published snapshot can lag earlier commands in this same Raft batch.
    let existing = PLACEMENT_POLICIES_TABLE.get_from(
        &tx.open_table(PLACEMENT_POLICIES_TABLE.def())?,
        update.policy_id.as_bytes(),
    )?;
    let mut policy = existing.unwrap_or_else(|| PlacementPolicyRecord {
        policy_id: update.policy_id,
        ..Default::default()
    });
    policy.erasure_policy = update.erasure_policy;
    policy.updated_at_ms = policy.updated_at_ms.max(audit.timestamp_ms);
    let committed = Box::new(policy.clone());
    let (audit, delta) = persist_placement(tx, meta, policy, audit)?;
    Ok((
        ApplyOutcome::Placement {
            revision: meta.revision,
            audit,
            policy: committed,
        },
        delta,
    ))
}

pub(in crate::store::apply) fn apply_upsert_placement_policy(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    policy: PlacementPolicyRecord,
    audit: AuditInput,
) -> ApplyResult {
    let (audit, delta) = persist_placement(tx, meta, policy, audit)?;
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(audit),
        },
        delta,
    ))
}

fn persist_placement(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    policy: PlacementPolicyRecord,
    audit: AuditInput,
) -> ApplyResult<(Box<contracts::controller::AuditEntry>, SnapshotDelta)> {
    policy.validate().map_err(ApplyRejection::invalid)?;
    PLACEMENT_POLICIES_TABLE.put(tx, policy.policy_id.as_bytes(), &policy)?;

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.policy = meta.domain_revisions.policy.saturating_add(1);
    let delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            upsert_policies: vec![policy],
            ..TopologySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((Box::new(entry), delta))
}

pub(in crate::store::apply) fn apply_set_agents_state(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    updates: Vec<(ReplicaId, NodeState)>,
    audit: Option<AuditInput>,
) -> ApplyResult {
    let mut delta = SnapshotDelta::default();
    let mut agents_tbl = tx.open_table(AGENTS_TABLE.def())?;
    for (replica_id, new_state) in updates {
        if let Some(mut rec) =
            AGENTS_TABLE.get_from(&agents_tbl, replica_id.as_bytes().as_slice())?
            && rec.node_state != new_state
        {
            rec.node_state = new_state;
            if let Some(st) = rec.last_status.as_mut() {
                st.node_state = new_state;
            }
            AGENTS_TABLE.put_into(&mut agents_tbl, replica_id.as_bytes().as_slice(), &rec)?;
            if matches!(new_state, NodeState::Fenced | NodeState::Maintenance) {
                delta.topology.unavailable_replicas.push(replica_id);
            }
            delta.topology.agents.push(rec);
        }
    }
    drop(agents_tbl);

    let ts = audit.as_ref().map_or(0, |a| a.timestamp_ms);
    let actor = audit
        .as_ref()
        .map_or_else(|| "controller".to_owned(), |a| a.actor.clone());
    let changed_agents = delta.topology.agents.clone();
    for rec in &changed_agents {
        let (sev, evt_type) = node_state_event_meta(rec.node_state);
        let evt = CloudEvent::new(
            format!("state-{}-{ts}-{}", rec.node_id, rec.node_state.as_str()),
            format!("gamja-controller/{actor}"),
            evt_type,
            ts,
            rec.node_id.clone(),
            sev,
            encode_event_data(&AgentStateUpdatedPayload {
                replica_id: rec.replica_id.to_hex(),
                state: rec.node_state.as_str(),
            })?,
        );
        let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, ts)?;
    }

    let entry = if let Some(audit_input) = audit {
        let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
        Some(Box::new(append_audit_entry(
            &mut audit_tbl,
            &mut meta.audit_head_seq,
            &mut meta.audit_head_hash,
            audit_input,
        )?))
    } else {
        None
    };

    if !delta.topology.agents.is_empty() {
        meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    }
    if !delta.topology.agents.is_empty() || entry.is_some() {
        meta.revision = meta.revision.saturating_add(1);
    }
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: entry,
        },
        delta,
    ))
}

pub(in crate::store::apply) fn apply_gc_expired_state(
    tx: &kv::WriteTransaction<'_>,
    meta: &RaftMeta,
    now_ms: u64,
) -> ApplyResult {
    let mut delta = SnapshotDelta::default();

    // Evict expired join tokens.
    {
        let mut tok_tbl = tx.open_table(JOIN_TOKENS_TABLE.def())?;
        let expired: Vec<_> = JOIN_TOKENS_TABLE
            .scan(&tok_tbl)?
            .into_iter()
            .filter(|rec| now_ms >= rec.summary.expires_at_ms)
            .map(|rec| rec.summary.token_id)
            .collect();
        for tok_id in expired {
            let _ = tok_tbl.remove(tok_id.as_slice())?;
            delta.topology.evicted_tokens.push(tok_id);
        }
    }

    // Evict expired issued certificates.
    {
        let mut cert_tbl = tx.open_table(ISSUED_CERTS_TABLE.def())?;
        let expired_serials: Vec<_> = ISSUED_CERTS_TABLE
            .scan(&cert_tbl)?
            .into_iter()
            .filter(|rec| now_ms >= rec.expires_at_ms)
            .map(|rec| rec.serial)
            .collect();
        if !expired_serials.is_empty() {
            for serial in expired_serials {
                let _ = cert_tbl.remove(serial.to_be_bytes().as_slice())?;
            }
            delta.topology.issued_certs_count = Some(cert_tbl.len()? as usize);
        }
    }

    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        delta,
    ))
}

pub(in crate::store::apply) fn apply_admin_audit_and_state(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    audit: AuditInput,
    agent_state_update: Option<(ReplicaId, NodeState)>,
    group_update: Option<ReplicaGroupRecord>,
) -> ApplyResult {
    let mut delta = SnapshotDelta::default();
    if let Some((replica_id, new_state)) = agent_state_update {
        let mut tbl = tx.open_table(AGENTS_TABLE.def())?;
        if let Some(mut rec) = AGENTS_TABLE.get_from(&tbl, replica_id.as_bytes().as_slice())? {
            rec.node_state = new_state;
            if let Some(st) = rec.last_status.as_mut() {
                st.node_state = new_state;
            }
            AGENTS_TABLE.put_into(&mut tbl, replica_id.as_bytes().as_slice(), &rec)?;
            delta.topology.agents.push(rec.clone());
            let (sev, evt_type) = node_state_event_meta(new_state);
            let evt = CloudEvent::new(
                format!("admin-state-{}-{}", rec.node_id, audit.timestamp_ms),
                format!("gamja-controller/{}", audit.actor),
                evt_type,
                audit.timestamp_ms,
                rec.node_id,
                sev,
                encode_event_data(&AdminAgentStatePayload {
                    replica_id: replica_id.to_hex(),
                    state: new_state.as_str(),
                    action: &audit.action,
                })?,
            );
            let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, audit.timestamp_ms)?;
        }
    }
    if let Some(group) = group_update {
        REPLICA_GROUPS_TABLE.put(tx, group.group_id.as_bytes().as_slice(), &group)?;
        delta.topology.replica_groups.push(group);
    }
    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    if !delta.topology.agents.is_empty() || !delta.topology.replica_groups.is_empty() {
        meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    }
    meta.revision = meta.revision.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}
