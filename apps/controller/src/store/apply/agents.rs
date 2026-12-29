use super::{ApplyRejection, ApplyResult, ops::append_outbox_event_in_tx};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AGENTS_TABLE, AUDIT_LOG, MAX_RECORDS, REPLICA_GROUPS_TABLE, ReplicaTermPolicy,
    apply::events::{AgentStateChangePayload, FailoverCompletedPayload, encode_event_data},
    commands::{ApplyOutcome, RaftMeta, RestoreGroupQuorumCmd},
    same_membership,
    snapshot::SnapshotDelta,
};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, AuditEntry, ReplicaGroupRecord},
    events::{CloudEvent, EventSeverity},
    replication::{ReplicaGroupId, ReplicaId, ReplicaRole, quorum_size},
};
use std::collections::HashSet;

pub(super) fn is_effectively_fenced(agent: &AgentRecord) -> bool {
    agent.node_state == NodeState::Fenced || crate::store::pending_fence(agent)
}

pub(super) fn is_effectively_available(agent: &AgentRecord) -> bool {
    !is_effectively_fenced(agent) && agent.node_state != NodeState::Maintenance
}

fn agent_record_limit() -> u64 {
    MAX_RECORDS
}

/// What a report may do to a fence this record already holds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::store) enum Release {
    No,
    /// The member reports Active in a role and term the group row allows.
    Compatible,
    /// A voter quorum confirmed that this member was elected.
    Elected,
}

pub(in crate::store) fn apply_upsert_agent(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    mut record: Box<AgentRecord>,
    release: Release,
) -> ApplyResult {
    let mut delta = SnapshotDelta::default();
    let previous = {
        let tbl = tx.open_table(AGENTS_TABLE.def())?;
        let prev = AGENTS_TABLE.get_from(&tbl, record.replica_id.as_bytes().as_slice())?;
        if prev.is_none() && tbl.len()? >= agent_record_limit() {
            return Err(ApplyRejection::resource_exhausted("agents table limit reached").into());
        }
        prev
    };
    // Preserve committed operator state and effective fences against stale
    // heartbeats. A report releases a fence only with the evidence of `release`.
    let was_fenced = previous.as_ref().is_some_and(is_effectively_fenced);
    let group = find_group_for_agent(tx, &record, previous.as_ref())?;
    let allow_clear = was_fenced
        && record.node_state != NodeState::Fenced
        && record.last_status.as_ref().is_some_and(|status| {
            status.role == record.role
                && match release {
                    Release::No => false,
                    Release::Compatible => {
                        record.node_state == NodeState::Active
                            && status.node_state == NodeState::Active
                            && ReplicaTermPolicy::can_clear_fenced(
                                group.as_ref(),
                                record.replica_id,
                                record.role,
                                status.last_term,
                            )
                    }
                    Release::Elected => status.node_state != NodeState::Fenced,
                }
        });
    if let Some(status) = record.last_status.as_mut()
        && record.role != ReplicaRole::Standalone
        && status.group_id.is_some()
        && group.as_ref().is_some_and(|g| {
            ReplicaTermPolicy::superseded(g, record.replica_id, record.role, status.last_term)
        })
    {
        record.role = ReplicaRole::Follower;
        status.role = ReplicaRole::Follower;
        record.node_state = NodeState::Fenced;
    }

    let fenced = record.node_state == NodeState::Fenced;
    let keep_fence = was_fenced && !allow_clear;
    if fenced && let Some(status) = record.last_status.as_mut() {
        status.node_state = NodeState::Fenced;
    }
    if let Some(prev) = &previous {
        let prev_restricted = crate::store::operator_restricted(prev.node_state);
        if keep_fence
            || (prev_restricted && record.node_state != prev.node_state)
            || (!prev_restricted && crate::store::operator_restricted(record.node_state))
        {
            record.node_state = prev.node_state;
        }
        if !fenced
            && !allow_clear
            && let Some(status) = record.last_status.as_mut()
        {
            if keep_fence {
                status.node_state = NodeState::Fenced;
            } else if (prev_restricted && status.node_state != prev.node_state)
                || (!prev_restricted && crate::store::operator_restricted(status.node_state))
            {
                status.node_state = record.node_state;
            }
        }
    }

    let mut tbl = tx.open_table(AGENTS_TABLE.def())?;
    AGENTS_TABLE.put_into(&mut tbl, record.replica_id.as_bytes().as_slice(), &record)?;
    drop(tbl);

    if let Some(prev) = previous {
        let prev_state = if was_fenced {
            NodeState::Fenced
        } else {
            prev.node_state
        };
        if fenced || keep_fence {
            record.node_state = NodeState::Fenced;
        }
        emit_agent_state_change_event(tx, meta, &mut delta, prev_state, &record)?;
    }

    delta.topology.agents.push(*record);
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        delta,
    ))
}

pub(in crate::store) fn apply_restore_group_quorum(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: RestoreGroupQuorumCmd,
) -> ApplyResult {
    let Some(mut group) = load_replica_group(tx, cmd.group_id)? else {
        return Err(ApplyRejection::not_found(format!(
            "replica group {} not found for quorum restoration",
            cmd.group_id
        ))
        .into());
    };
    if group.term != cmd.expected_term {
        return Err(ApplyRejection::conflict(format!(
            "quorum restore stale term for group {}: expected {}, persisted {}",
            cmd.group_id, cmd.expected_term, group.term
        ))
        .into());
    }
    if group.leader_replica != cmd.expected_leader {
        return Err(ApplyRejection::conflict(format!(
            "quorum restore stale leader for group {}: expected {}, persisted {}",
            cmd.group_id, cmd.expected_leader, group.leader_replica
        ))
        .into());
    }
    if !same_membership(&group.members, &cmd.expected_members) {
        return Err(ApplyRejection::conflict(format!(
            "quorum restore stale membership for group {}",
            cmd.group_id
        ))
        .into());
    }
    if !group.sub_quorum_fail_closed {
        return Err(ApplyRejection::conflict(format!(
            "quorum restore rejected for group {}: group is not sub-quorum fail-closed",
            cmd.group_id
        ))
        .into());
    }

    let quorum = quorum_size(group.members.len());
    let mut seen = HashSet::with_capacity(group.members.len());
    let mut eligible = 0usize;
    let mut leader_eligible = false;
    {
        let agents_tbl = tx.open_table(AGENTS_TABLE.def())?;
        for &member in &group.members {
            if !seen.insert(member) {
                continue;
            }
            if let Some(agent) = AGENTS_TABLE.get_from(&agents_tbl, member.as_bytes().as_slice())?
                && is_effectively_available(&agent)
            {
                eligible += 1;
                if member == group.leader_replica {
                    leader_eligible = agent.role == ReplicaRole::Primary;
                }
            }
        }
    }
    if !leader_eligible {
        return Err(ApplyRejection::conflict(format!(
            "quorum restore rejected for group {}: leader {} is not an eligible Primary",
            cmd.group_id, group.leader_replica
        ))
        .into());
    }
    if eligible < quorum {
        return Err(ApplyRejection::conflict(format!(
            "quorum restore rejected for group {}: {eligible}/{} eligible member(s), quorum requires {quorum}",
            cmd.group_id,
            group.members.len(),
        ))
        .into());
    }

    let mut delta = SnapshotDelta::default();
    group.sub_quorum_fail_closed = false;
    persist_replica_group(tx, &mut delta, group)?;
    let restored_group = delta.topology.replica_groups.first().cloned();
    let entry = record_failover_audit(tx, meta, &mut delta, restored_group.as_ref(), cmd.audit)?;
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(entry),
        },
        delta,
    ))
}

/// The same record as any other report, after the group row has followed a
/// confirmed election. An unconfirmed one only leaves the row where it is.
pub(in crate::store) fn observe_election(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    record: Box<AgentRecord>,
    report: contracts::replication::ElectionReport,
    mut votes: std::collections::BTreeSet<ReplicaId>,
) -> ApplyResult {
    let current = load_replica_group(tx, report.group)?;
    let agents = tx.open_table(AGENTS_TABLE.def())?;
    for id in votes.clone() {
        let voter = AGENTS_TABLE.get_from(&agents, id.as_bytes().as_slice())?;
        if id != report.leader
            && !voter.is_some_and(|v| {
                v.last_status
                    .is_some_and(|s| s.group_id == Some(report.group) && s.last_term == report.term)
            })
        {
            votes.remove(&id);
        }
    }
    drop(agents);
    let elected = ReplicaTermPolicy::accepts(current.as_ref(), report.leader, report.term)
        && record.replica_id == report.leader
        && record.role == ReplicaRole::Primary
        && report.configuration.store(report.leader) == Some(report.store)
        && record.last_status.as_ref().is_some_and(|s| {
            s.group_id == Some(report.group)
                && s.last_term == report.term
                && !s.replication.as_ref().is_some_and(|r| r.fenced)
        })
        && ReplicaTermPolicy::confirmed(&report, &votes);
    if !elected {
        return apply_upsert_agent(tx, meta, record, Release::Compatible);
    }
    let group = ReplicaGroupRecord {
        group_id: report.group,
        term: report.term,
        leader_replica: report.leader,
        members: report.configuration.voter_ids().into_iter().collect(),
        erasure: current.as_ref().and_then(|g| g.erasure),
        last_promotion_ms: current.as_ref().map_or(0, |g| {
            if report.term > g.term {
                record.last_heartbeat_ms
            } else {
                g.last_promotion_ms
            }
        }),
        sub_quorum_fail_closed: false,
    };
    group.validate()?;
    REPLICA_GROUPS_TABLE.put(tx, group.group_id.as_bytes().as_slice(), &group)?;
    let (result, mut delta) = apply_upsert_agent(tx, meta, record, Release::Elected)?;
    delta.topology.replica_groups.push(group);
    Ok((result, delta))
}

fn find_group_for_agent(
    tx: &volume::kv::WriteTransaction<'_>,
    record: &AgentRecord,
    previous: Option<&AgentRecord>,
) -> model::Result<Option<ReplicaGroupRecord>> {
    for gid in [
        record.last_status.as_ref().and_then(|s| s.group_id),
        previous
            .and_then(|p| p.last_status.as_ref())
            .and_then(|s| s.group_id),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(grp) = load_replica_group(tx, gid)? {
            return Ok(Some(grp));
        }
    }
    let grp_tbl = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
    for row in grp_tbl.iter()? {
        let (_, val) = row?;
        let grp = REPLICA_GROUPS_TABLE.codec().decode(val.value())?;
        if grp.leader_replica == record.replica_id || grp.members.contains(&record.replica_id) {
            return Ok(Some(grp));
        }
    }
    Ok(None)
}

fn load_replica_group(
    tx: &volume::kv::WriteTransaction<'_>,
    gid: ReplicaGroupId,
) -> model::Result<Option<ReplicaGroupRecord>> {
    let grp_tbl = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
    REPLICA_GROUPS_TABLE.get_from(&grp_tbl, gid.as_bytes().as_slice())
}

fn persist_replica_group(
    tx: &volume::kv::WriteTransaction<'_>,
    delta: &mut SnapshotDelta,
    group: ReplicaGroupRecord,
) -> model::Result<()> {
    REPLICA_GROUPS_TABLE.put(tx, group.group_id.as_bytes().as_slice(), &group)?;
    delta.topology.replica_groups.push(group);
    Ok(())
}

fn emit_agent_state_change_event(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    delta: &mut SnapshotDelta,
    prev: NodeState,
    record: &AgentRecord,
) -> model::Result<()> {
    if prev == record.node_state {
        return Ok(());
    }
    let sev = match record.node_state {
        NodeState::Fenced | NodeState::Degraded => EventSeverity::Warning,
        _ => EventSeverity::Info,
    };
    let evt_type = match record.node_state {
        NodeState::Degraded | NodeState::Fenced => "io.gamja.node.quarantined",
        NodeState::Maintenance | NodeState::Draining | NodeState::Cordoned => {
            "io.gamja.node.maintenance_changed"
        }
        _ => "io.gamja.node.state_changed",
    };
    let evt = CloudEvent::new(
        format!(
            "agent-hb-{}-{}-{}",
            record.node_id,
            record.last_heartbeat_ms,
            record.node_state.as_str()
        ),
        "gamja-controller/heartbeat",
        evt_type,
        record.last_heartbeat_ms,
        record.node_id.clone(),
        sev,
        encode_event_data(&AgentStateChangePayload {
            replica_id: record.replica_id.to_hex(),
            from: prev.as_str(),
            to: record.node_state.as_str(),
        })?,
    );
    append_outbox_event_in_tx(tx, meta, delta, evt, record.last_heartbeat_ms)?;
    Ok(())
}

fn record_failover_audit(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    delta: &mut SnapshotDelta,
    failover_group: Option<&ReplicaGroupRecord>,
    audit_input: AuditInput,
) -> model::Result<Box<AuditEntry>> {
    if let Some(grp) = failover_group {
        let evt = CloudEvent::new(
            format!(
                "failover-{}-{}",
                grp.group_id.to_hex(),
                audit_input.timestamp_ms
            ),
            format!("gamja-controller/{}", audit_input.actor),
            "io.gamja.failover.completed",
            audit_input.timestamp_ms,
            grp.group_id.to_hex(),
            EventSeverity::Warning,
            encode_event_data(&FailoverCompletedPayload {
                group_id: grp.group_id.to_hex(),
                leader_replica: grp.leader_replica.to_hex(),
                term: grp.term.0,
                sub_quorum_fail_closed: grp.sub_quorum_fail_closed,
            })?,
        );
        append_outbox_event_in_tx(tx, meta, delta, evt, audit_input.timestamp_ms)?;
    }
    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    Ok(Box::new(append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit_input,
    )?))
}
