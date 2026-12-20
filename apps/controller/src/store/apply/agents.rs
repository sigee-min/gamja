use super::{ApplyRejection, ApplyResult, ops::append_outbox_event_in_tx};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AGENTS_TABLE, AUDIT_LOG, MAX_RECORDS, PrimaryClaimOutcome, REPLICA_GROUPS_TABLE,
    ReplicaTermPolicy,
    apply::events::{AgentStateChangePayload, FailoverCompletedPayload, encode_event_data},
    commands::{AgentRoleUpdate, ApplyOutcome, RaftMeta, RestoreGroupQuorumCmd},
    same_membership,
    snapshot::SnapshotDelta,
};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, AuditEntry, ReplicaGroupRecord},
    events::{CloudEvent, EventSeverity},
    replication::{
        AuthorityTerm, MAX_REPLICAS_PER_GROUP, ReplicaGroupId, ReplicaId, ReplicaRole, quorum_size,
    },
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

pub(in crate::store) fn apply_upsert_agent(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    mut record: Box<AgentRecord>,
    clear_fence: bool,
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
    // heartbeats. Fence release requires ClearAgentFence with Active status
    // evidence valid under ReplicaTermPolicy against the committed group.
    let was_fenced = previous.as_ref().is_some_and(is_effectively_fenced);
    let incoming_role = record.role;
    let allow_clear = if clear_fence
        && was_fenced
        && record.node_state == NodeState::Active
        && let Some(status) = record.last_status.as_ref()
        && status.node_state == NodeState::Active
        && status.role == incoming_role
    {
        let existing_group = find_group_for_agent(tx, &record, previous.as_ref())?;
        ReplicaTermPolicy::can_clear_fenced(
            existing_group.as_ref(),
            record.replica_id,
            incoming_role,
            status.last_term,
        )
    } else {
        false
    };
    reconcile_agent_replica_group(tx, &mut record, &mut delta)?;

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

pub(in crate::store) fn apply_commit_failover_update(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    group_update: Option<ReplicaGroupRecord>,
    agent_updates: Vec<AgentRoleUpdate>,
    audit: Option<AuditInput>,
) -> ApplyResult {
    let mut delta = SnapshotDelta::default();
    if let Some(group) = group_update {
        persist_replica_group(tx, &mut delta, group)?;
    }
    if !agent_updates.is_empty() {
        apply_agent_role_updates(tx, &mut delta, agent_updates)?;
    }
    let failover_group = delta.topology.replica_groups.first().cloned();
    let entry = audit
        .map(|audit_input| {
            record_failover_audit(tx, meta, &mut delta, failover_group.as_ref(), audit_input)
        })
        .transpose()?;
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: entry,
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

/// Reconcile Tier 1 replica group registration and prevent stale-term Primary hijack.
fn reconcile_agent_replica_group(
    tx: &volume::kv::WriteTransaction<'_>,
    record: &mut AgentRecord,
    delta: &mut SnapshotDelta,
) -> model::Result<()> {
    let Some(gid) = record
        .last_status
        .as_ref()
        .and_then(|s| s.group_id)
        .filter(|_| record.role != ReplicaRole::Standalone)
    else {
        return Ok(());
    };
    let reported_term = record
        .last_status
        .as_ref()
        .map_or(AuthorityTerm(1), |s| s.last_term);

    match load_replica_group(tx, gid)? {
        Some(grp) => reconcile_existing_replica_group(tx, grp, reported_term, record, delta),
        None if record.role == ReplicaRole::Primary => {
            bootstrap_replica_group(tx, gid, reported_term, record, delta)
        }
        None => {
            // A Follower heartbeated before its Primary established the group:
            // store it in AGENTS and wait for the Primary to register the group so
            // FailoverReconciler never prematurely promotes during initial bootstrap.
            Ok(())
        }
    }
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

fn reconcile_existing_replica_group(
    tx: &volume::kv::WriteTransaction<'_>,
    mut grp: ReplicaGroupRecord,
    reported_term: AuthorityTerm,
    record: &mut AgentRecord,
    delta: &mut SnapshotDelta,
) -> model::Result<()> {
    let mut grp_changed = ensure_group_member(&mut grp, record.replica_id);
    if record.role == ReplicaRole::Primary {
        grp_changed |= reconcile_primary_claim(tx, &mut grp, reported_term, record)?;
    }
    if grp_changed {
        persist_replica_group(tx, delta, grp)?;
    }
    Ok(())
}

fn ensure_group_member(grp: &mut ReplicaGroupRecord, replica_id: ReplicaId) -> bool {
    if grp.members.contains(&replica_id) || grp.members.len() >= MAX_REPLICAS_PER_GROUP {
        return false;
    }
    grp.members.push(replica_id);
    grp.members.sort();
    true
}

fn reconcile_primary_claim(
    tx: &volume::kv::WriteTransaction<'_>,
    grp: &mut ReplicaGroupRecord,
    reported_term: AuthorityTerm,
    record: &mut AgentRecord,
) -> model::Result<bool> {
    let leader_is_follower = if reported_term == grp.term
        && record.replica_id != grp.leader_replica
        && grp.last_promotion_ms == 0
    {
        is_agent_follower(tx, grp.leader_replica)?
    } else {
        false
    };
    match ReplicaTermPolicy::evaluate_primary_claim(
        grp,
        record.replica_id,
        record.role,
        reported_term,
        leader_is_follower,
    ) {
        PrimaryClaimOutcome::NotPrimary | PrimaryClaimOutcome::AcceptCurrentLeader => Ok(false),
        PrimaryClaimOutcome::PromoteEqualTermHandoff => {
            grp.leader_replica = record.replica_id;
            Ok(true)
        }
        PrimaryClaimOutcome::DemoteRivalPrimary => {
            record.role = ReplicaRole::Follower;
            Ok(false)
        }
        PrimaryClaimOutcome::FenceStaleOrRoguePrimary => {
            fence_stale_primary(record);
            Ok(false)
        }
    }
}

fn fence_stale_primary(record: &mut AgentRecord) {
    record.role = ReplicaRole::Follower;
    if let Some(st) = record.last_status.as_mut() {
        st.role = ReplicaRole::Follower;
    }
    record.node_state = NodeState::Fenced;
}

fn is_agent_follower(
    tx: &volume::kv::WriteTransaction<'_>,
    replica_id: ReplicaId,
) -> model::Result<bool> {
    let agents_tbl = tx.open_table(AGENTS_TABLE.def())?;
    Ok(AGENTS_TABLE
        .get_from(&agents_tbl, replica_id.as_bytes().as_slice())?
        .is_some_and(|a| a.role == ReplicaRole::Follower))
}

fn bootstrap_replica_group(
    tx: &volume::kv::WriteTransaction<'_>,
    gid: ReplicaGroupId,
    reported_term: AuthorityTerm,
    record: &AgentRecord,
    delta: &mut SnapshotDelta,
) -> model::Result<()> {
    let init_term = ReplicaTermPolicy::bootstrap_term(reported_term);
    let members = collect_group_members(tx, gid, record.replica_id)?;
    let new_grp = ReplicaGroupRecord {
        group_id: gid,
        leader_replica: record.replica_id,
        term: init_term,
        members,
        erasure: None,
        last_promotion_ms: 0,
        sub_quorum_fail_closed: false,
    };
    persist_replica_group(tx, delta, new_grp)
}

/// Gather any Followers for `gid` that already sent heartbeats before the Primary finished booting.
fn collect_group_members(
    tx: &volume::kv::WriteTransaction<'_>,
    gid: ReplicaGroupId,
    leader_id: ReplicaId,
) -> model::Result<Vec<ReplicaId>> {
    let mut members = vec![leader_id];
    let mut seen = HashSet::from([leader_id]);
    let agents_tbl = tx.open_table(AGENTS_TABLE.def())?;
    for row in agents_tbl.iter()? {
        if members.len() >= MAX_REPLICAS_PER_GROUP {
            break;
        }
        let (_, val) = row?;
        let existing = AGENTS_TABLE.codec().decode(val.value())?;
        if existing.last_status.as_ref().and_then(|s| s.group_id) == Some(gid)
            && seen.insert(existing.replica_id)
        {
            members.push(existing.replica_id);
        }
    }
    members.sort();
    Ok(members)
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

fn apply_agent_role_updates(
    tx: &volume::kv::WriteTransaction<'_>,
    delta: &mut SnapshotDelta,
    agent_updates: Vec<AgentRoleUpdate>,
) -> model::Result<()> {
    let mut tbl = tx.open_table(AGENTS_TABLE.def())?;
    for upd in agent_updates {
        let Some(mut rec) = AGENTS_TABLE.get_from(&tbl, upd.replica_id.as_bytes().as_slice())?
        else {
            continue;
        };
        apply_role_update_to_record(&mut rec, &upd);
        AGENTS_TABLE.put_into(&mut tbl, upd.replica_id.as_bytes().as_slice(), &rec)?;
        delta.topology.agents.push(rec);
    }
    Ok(())
}

fn apply_role_update_to_record(rec: &mut AgentRecord, upd: &AgentRoleUpdate) {
    rec.role = upd.role;
    if let Some(state) = upd.node_state {
        rec.node_state = state;
    }
    if let Some(hb) = upd.heartbeat_ms {
        rec.last_heartbeat_ms = hb;
    }
    let Some(st) = rec.last_status.as_mut() else {
        return;
    };
    st.role = upd.role;
    if let Some(state) = upd.node_state {
        st.node_state = state;
    }
    if let Some(term) = upd.term {
        st.last_term = term;
        if let Some(repl) = st.replication.as_mut() {
            repl.role = upd.role;
            repl.term = term;
        }
    }
    if let Some(ord) = upd.durable_order {
        st.last_order = st.last_order.max(ord);
        st.committed_order = st.committed_order.max(ord);
        st.applied_order = st.applied_order.max(ord);
    }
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
