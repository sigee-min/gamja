use super::{ApplyRejection, ApplyResult, ops::append_outbox_event_in_tx};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AGENTS_TABLE, AUDIT_LOG, FEATURE_GATE_CODEC, MAX_RECORDS, OPS_FEATURE_GATE_KEY, OPS_STATE,
    PrimaryClaimOutcome, REPLICA_GROUPS_TABLE, ReplicaTermPolicy,
    apply::events::{AgentStateChangePayload, FailoverCompletedPayload, encode_event_data},
    commands::{AgentRoleUpdate, ApplyOutcome, RaftMeta, RejectedKind, RestoreGroupQuorumCmd},
    feature_gate, same_membership,
    snapshot::SnapshotDelta,
};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, AuditEntry, ReplicaGroupRecord},
    events::{CloudEvent, EventSeverity},
    ops::ClusterFeatureGate,
    replication::{AuthorityTerm, MAX_REPLICAS_PER_GROUP, ReplicaGroupId, ReplicaId, ReplicaRole},
};
use std::collections::HashSet;

#[cfg(test)]
std::thread_local! {
    static TEST_AGENT_RECORD_LIMIT: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn agent_record_limit() -> u64 {
    #[cfg(test)]
    if let Some(limit) = TEST_AGENT_RECORD_LIMIT.with(std::cell::Cell::get) {
        return limit;
    }
    MAX_RECORDS
}

pub(super) fn apply_upsert_agent(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    mut record: Box<AgentRecord>,
    clear_fence: bool,
) -> ApplyResult {
    let mut delta = SnapshotDelta::default();
    let previous = {
        let tbl = tx.open_table(AGENTS_TABLE.def())?;
        let prev = AGENTS_TABLE.get_from(&tbl, record.replica_id.as_bytes().as_slice())?;
        if prev.is_none() && tbl.len()? >= agent_record_limit() {
            return Ok((
                ApplyOutcome::Rejected {
                    kind: RejectedKind::ResourceExhausted,
                    message: "agents table limit reached".into(),
                },
                delta,
            ));
        }
        prev
    };
    // Activation may have committed since heartbeat validation, including earlier in this batch.
    let gate = FEATURE_GATE_CODEC
        .get_from(&tx.open_table(OPS_STATE)?, OPS_FEATURE_GATE_KEY)?
        .unwrap_or_default();
    if feature_gate::excludes_reader(&gate, feature_gate::agent_version(&record)) {
        record.node_state = NodeState::Fenced;
        delta.topology.unavailable_replicas.push(record.replica_id);
    } else {
        reconcile_agent_replica_group(tx, &gate, &mut record, &mut delta)?;
    }

    // Another heartbeat may already have cleared the fence in this transaction
    // or a prior commit. Each clear still respects the current operator state.
    let was_fenced = previous
        .as_ref()
        .is_some_and(|prev| feature_gate::requires_fence(&gate, prev));
    let fenced = record.node_state == NodeState::Fenced;
    if fenced {
        feature_gate::fence(&mut record);
    }
    if (fenced || was_fenced || clear_fence)
        && let Some(prev) = &previous
        && feature_gate::operator_restricted(prev.node_state)
    {
        record.node_state = prev.node_state;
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
        if fenced {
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

pub(super) fn apply_commit_failover_update(
    tx: &kv::WriteTransaction<'_>,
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

pub(super) fn apply_restore_group_quorum(
    tx: &kv::WriteTransaction<'_>,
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
    tx: &kv::WriteTransaction<'_>,
    gate: &ClusterFeatureGate,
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
            bootstrap_replica_group(tx, gate, gid, reported_term, record, delta)
        }
        None => {
            // A Follower heartbeated before its Primary established the group:
            // store it in AGENTS and wait for the Primary to register the group so
            // FailoverReconciler never prematurely promotes during initial bootstrap.
            Ok(())
        }
    }
}

fn load_replica_group(
    tx: &kv::WriteTransaction<'_>,
    gid: ReplicaGroupId,
) -> model::Result<Option<ReplicaGroupRecord>> {
    let grp_tbl = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
    REPLICA_GROUPS_TABLE.get_from(&grp_tbl, gid.as_bytes().as_slice())
}

fn persist_replica_group(
    tx: &kv::WriteTransaction<'_>,
    delta: &mut SnapshotDelta,
    group: ReplicaGroupRecord,
) -> model::Result<()> {
    REPLICA_GROUPS_TABLE.put(tx, group.group_id.as_bytes().as_slice(), &group)?;
    delta.topology.replica_groups.push(group);
    Ok(())
}

fn reconcile_existing_replica_group(
    tx: &kv::WriteTransaction<'_>,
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
    tx: &kv::WriteTransaction<'_>,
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

fn is_agent_follower(tx: &kv::WriteTransaction<'_>, replica_id: ReplicaId) -> model::Result<bool> {
    let agents_tbl = tx.open_table(AGENTS_TABLE.def())?;
    Ok(AGENTS_TABLE
        .get_from(&agents_tbl, replica_id.as_bytes().as_slice())?
        .is_some_and(|a| a.role == ReplicaRole::Follower))
}

fn bootstrap_replica_group(
    tx: &kv::WriteTransaction<'_>,
    gate: &ClusterFeatureGate,
    gid: ReplicaGroupId,
    reported_term: AuthorityTerm,
    record: &AgentRecord,
    delta: &mut SnapshotDelta,
) -> model::Result<()> {
    let init_term = ReplicaTermPolicy::bootstrap_term(reported_term);
    let members = collect_group_members(tx, gate, gid, record.replica_id)?;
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
    tx: &kv::WriteTransaction<'_>,
    gate: &ClusterFeatureGate,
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
            && !feature_gate::excludes_reader(gate, feature_gate::agent_version(&existing))
            && seen.insert(existing.replica_id)
        {
            members.push(existing.replica_id);
        }
    }
    members.sort();
    Ok(members)
}

fn emit_agent_state_change_event(
    tx: &kv::WriteTransaction<'_>,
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
    let _ = append_outbox_event_in_tx(tx, meta, delta, evt, record.last_heartbeat_ms)?;
    Ok(())
}

fn apply_agent_role_updates(
    tx: &kv::WriteTransaction<'_>,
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
    tx: &kv::WriteTransaction<'_>,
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
        let _ = append_outbox_event_in_tx(tx, meta, delta, evt, audit_input.timestamp_ms)?;
    }
    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    Ok(Box::new(append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit_input,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{ControllerCommand, ControllerStore};
    use contracts::controller::PeerRole;
    use tempfile::tempdir;

    fn agent_record(
        id: u8,
        role: &str,
        node_state: &str,
        gid: ReplicaGroupId,
        term: u64,
        hb_ms: u64,
    ) -> Box<AgentRecord> {
        let rid = ReplicaId([id; 16]).to_hex();
        let g = gid.to_hex();
        let raw = format!(
            r#"{{"replica_id":"{rid}","pool_id":"pool-a","node_id":"node-{id}","rack":"rack-1","rpc_addr":"127.0.0.1:700{id}","role":"{role}","node_state":"{node_state}","last_heartbeat_ms":{hb_ms},"last_status":{{"replica_id":"{rid}","pool_id":"pool-a","node_id":"node-{id}","rack":"rack-1","node_state":"{node_state}","role":"{role}","group_id":"{g}","last_term":{term},"last_order":1,"committed_order":1,"applied_order":1,"generation":1,"uptime_secs":1,"version":"0.1.0","rpc_addr":"127.0.0.1:700{id}","disk":{{"capacity_bytes":0,"committed_bytes":0,"reusable_bytes":0,"unallocated_bytes":0,"append_only":false,"oldest_pinned_snapshot_age_secs":0,"pending_free_segments":0,"gc_runs_total":0,"gc_reclaimed_bytes_total":0,"gc_adaptive_threshold_percent":0}},"memory":{{"budget_bytes":0,"used_bytes":0,"peak_bytes":0,"cache_bytes":0,"rss_bytes":0,"s3_fifo_small_entries":0,"s3_fifo_main_entries":0,"s3_fifo_ghost_entries":0,"s3_fifo_hits_total":0,"s3_fifo_misses_total":0,"s3_fifo_promotions_total":0,"elastic_reclaims_total":0,"elastic_reclaimed_bytes_total":0,"memory_denials_total":0}},"activity":{{"transactions":0,"journal_appends":0,"journal_waiters":0,"read_views":0,"write_waiters":0,"draining":false}}}}}}"#
        );
        Box::new(serde_json::from_str(&raw).unwrap())
    }

    fn apply_cmd(store: &ControllerStore, cmd: &ControllerCommand) {
        let batch = store.stage_leader_batch(AuthorityTerm(1), cmd).unwrap();
        store.apply_committed_up_to(batch.last_order()).unwrap();
    }

    #[test]
    fn upsert_agent_bootstraps_group_fences_stale_primary_and_handles_handoff() {
        let dir = tempdir().unwrap();
        let gid = ReplicaGroupId([9; 16]);
        let store = ControllerStore::open(dir.path(), gid, ReplicaId([1; 16])).unwrap();

        // Follower heartbeats before Primary: stored without creating group yet.
        apply_cmd(
            &store,
            &ControllerCommand::UpsertAgent {
                record: agent_record(2, "follower", "active", gid, 1, 100),
            },
        );
        assert!(store.list_replica_groups().unwrap().is_empty());

        // Primary bootstraps the group and picks up the already-seen Follower.
        apply_cmd(
            &store,
            &ControllerCommand::UpsertAgent {
                record: agent_record(1, "primary", "active", gid, 2, 110),
            },
        );
        let groups = store.list_replica_groups().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].leader_replica, ReplicaId([1; 16]));
        assert_eq!(groups[0].term, AuthorityTerm(2));
        assert_eq!(
            groups[0].members,
            vec![ReplicaId([1; 16]), ReplicaId([2; 16])]
        );

        // Stale-term Primary (term 1 < 2) MUST be demoted and fenced.
        apply_cmd(
            &store,
            &ControllerCommand::UpsertAgent {
                record: agent_record(3, "primary", "active", gid, 1, 120),
            },
        );
        let agents = store.list_agents().unwrap();
        let groups = store.list_replica_groups().unwrap();
        let stale = agents
            .iter()
            .find(|a| a.replica_id == ReplicaId([3; 16]))
            .unwrap();
        assert_eq!(stale.role, ReplicaRole::Follower);
        assert_eq!(stale.node_state, NodeState::Fenced);
        assert_eq!(
            stale.last_status.as_ref().unwrap().role,
            ReplicaRole::Follower
        );
        assert_eq!(groups[0].leader_replica, ReplicaId([1; 16]));

        // Equal-term Primary rival while current leader is still Primary is demoted to Follower.
        apply_cmd(
            &store,
            &ControllerCommand::UpsertAgent {
                record: agent_record(2, "primary", "active", gid, 2, 130),
            },
        );
        let agents = store.list_agents().unwrap();
        let groups = store.list_replica_groups().unwrap();
        let rival = agents
            .iter()
            .find(|a| a.replica_id == ReplicaId([2; 16]))
            .unwrap();
        assert_eq!(rival.role, ReplicaRole::Follower);
        assert_eq!(groups[0].leader_replica, ReplicaId([1; 16]));

        // If current leader steps down to Follower (with last_promotion_ms == 0),
        // an equal-term Primary cleanly takes over leadership.
        apply_cmd(
            &store,
            &ControllerCommand::UpsertAgent {
                record: agent_record(1, "follower", "maintenance", gid, 2, 135),
            },
        );
        apply_cmd(
            &store,
            &ControllerCommand::UpsertAgent {
                record: agent_record(2, "primary", "active", gid, 2, 136),
            },
        );
        let groups = store.list_replica_groups().unwrap();
        assert_eq!(groups[0].leader_replica, ReplicaId([2; 16]));
        let events = store.list_outbox_events(0, 50).unwrap();
        assert!(
            events
                .iter()
                .any(|e| e.event.event_type == "io.gamja.node.maintenance_changed")
        );

        // Self-chosen higher-term Primary claim via UpsertAgent MUST be fenced and MUST NOT bump term.
        apply_cmd(
            &store,
            &ControllerCommand::UpsertAgent {
                record: agent_record(3, "primary", "active", gid, 99, 140),
            },
        );
        let agents = store.list_agents().unwrap();
        let groups = store.list_replica_groups().unwrap();
        let rogue = agents
            .iter()
            .find(|a| a.replica_id == ReplicaId([3; 16]))
            .unwrap();
        assert_eq!(groups[0].term, AuthorityTerm(2));
        assert_eq!(groups[0].leader_replica, ReplicaId([2; 16]));
        assert_eq!(rogue.role, ReplicaRole::Follower);
        assert_eq!(rogue.node_state, NodeState::Fenced);

        // CommitFailoverUpdate updates group, agent roles/orders, and emits failover outbox event.
        let mut promoted = groups[0].clone();
        promoted.term = AuthorityTerm(4);
        promoted.leader_replica = ReplicaId([1; 16]);
        promoted.last_promotion_ms = 200;
        apply_cmd(
            &store,
            &ControllerCommand::CommitFailoverUpdate {
                group_update: Some(Box::new(promoted)),
                agent_updates: vec![AgentRoleUpdate {
                    replica_id: ReplicaId([1; 16]),
                    role: ReplicaRole::Primary,
                    node_state: Some(NodeState::Active),
                    term: Some(AuthorityTerm(4)),
                    durable_order: Some(99),
                    heartbeat_ms: Some(200),
                }],
                audit: Some(Box::new(AuditInput {
                    timestamp_ms: 200,
                    actor: "failover".into(),
                    actor_role: PeerRole::Controller,
                    action: "failover".into(),
                    target: gid.to_hex(),
                    confirmation_digest: None,
                    outcome: "ok".into(),
                    detail: "test failover".into(),
                })),
            },
        );
        let agents = store.list_agents().unwrap();
        let leader = agents
            .iter()
            .find(|a| a.replica_id == ReplicaId([1; 16]))
            .unwrap();
        assert_eq!(leader.role, ReplicaRole::Primary);
        assert_eq!(leader.last_heartbeat_ms, 200);
        assert_eq!(
            leader.last_status.as_ref().unwrap().last_term,
            AuthorityTerm(4)
        );
        assert_eq!(leader.last_status.as_ref().unwrap().last_order, 99);
        assert_eq!(leader.last_status.as_ref().unwrap().committed_order, 99);
        assert_eq!(leader.last_status.as_ref().unwrap().applied_order, 99);
        let events = store.list_outbox_events(0, 50).unwrap();
        assert!(
            events
                .iter()
                .any(|e| e.event.event_type == "io.gamja.failover.completed")
        );
    }

    #[test]
    fn mixed_outcome_batch_at_agent_record_limit_propagates_rejection_and_protects_group() {
        let dir = tempdir().unwrap();
        let gid = ReplicaGroupId([0x44; 16]);
        let store = ControllerStore::open(dir.path(), gid, ReplicaId([1; 16])).unwrap();

        // Seed one valid Primary agent so the replica group exists and we have an existing agent
        // that can still be updated at the table limit.
        apply_cmd(
            &store,
            &ControllerCommand::UpsertAgent {
                record: agent_record(1, "primary", "active", gid, 1, 100),
            },
        );

        // Cap AGENTS_TABLE at 1 record (the existing Primary) so the new Follower is rejected
        // with ResourceExhausted while the existing Primary update succeeds in the same Batch.
        TEST_AGENT_RECORD_LIMIT.with(|c| c.set(Some(1)));
        let staged = store
            .stage_leader_batch(
                AuthorityTerm(1),
                &ControllerCommand::Batch {
                    commands: vec![
                        ControllerCommand::UpsertAgent {
                            record: agent_record(2, "follower", "active", gid, 1, 200),
                        },
                        ControllerCommand::UpsertAgent {
                            record: agent_record(1, "primary", "active", gid, 1, 250),
                        },
                    ],
                },
            )
            .unwrap();
        let outcomes = store.apply_committed_up_to(staged.last_order()).unwrap();
        TEST_AGENT_RECORD_LIMIT.with(|c| c.set(None));
        let (_, outcome) = outcomes.into_iter().last().unwrap();

        // Child 0 was Rejected, child 1 was Ok; `into_result()` must NOT swallow child 0.
        match &outcome {
            ApplyOutcome::Batch(children) => {
                assert_eq!(children.len(), 2);
                assert!(matches!(
                    children[0],
                    ApplyOutcome::Rejected {
                        kind: RejectedKind::ResourceExhausted,
                        ..
                    }
                ));
                assert!(matches!(children[1], ApplyOutcome::Ok { .. }));
            }
            other => panic!("expected Batch outcome, got {other:?}"),
        }
        assert!(matches!(
            outcome.into_result(),
            Err(model::Error::ResourceExhausted(_))
        ));

        // Dependent replica group must NOT contain the rejected agent 2.
        let grp = store.find_replica_group(gid).unwrap().unwrap();
        assert_eq!(grp.members, vec![ReplicaId([1; 16])]);
    }

    fn apply_cmd_outcome(store: &ControllerStore, cmd: &ControllerCommand) -> ApplyOutcome {
        let batch = store.stage_leader_batch(AuthorityTerm(1), cmd).unwrap();
        let outcomes = store.apply_committed_up_to(batch.last_order()).unwrap();
        outcomes.into_iter().last().unwrap().1
    }

    fn restore_audit(gid: ReplicaGroupId) -> AuditInput {
        AuditInput {
            timestamp_ms: 5_000,
            actor: "ctrl-1".into(),
            actor_role: PeerRole::Controller,
            action: "auto_failover_quorum_restored".into(),
            target: gid.to_hex(),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: "quorum restored".into(),
        }
    }

    #[test]
    fn restore_group_quorum_enforces_term_leader_membership_and_fail_closed_guards() {
        let dir = tempdir().unwrap();
        let gid = ReplicaGroupId([0x55; 16]);
        let r1 = ReplicaId([1; 16]);
        let r2 = ReplicaId([2; 16]);
        let r3 = ReplicaId([3; 16]);
        let r4 = ReplicaId([4; 16]);
        let store = ControllerStore::open(dir.path(), gid, r1).unwrap();

        // Missing group -> NotFound.
        let missing = apply_cmd_outcome(
            &store,
            &ControllerCommand::RestoreGroupQuorum(Box::new(RestoreGroupQuorumCmd {
                group_id: gid,
                expected_term: AuthorityTerm(3),
                expected_leader: r1,
                expected_members: vec![r1, r2, r3],
                audit: restore_audit(gid),
            })),
        );
        assert!(matches!(
            missing,
            ApplyOutcome::Rejected {
                kind: RejectedKind::NotFound,
                ..
            }
        ));

        let seeded = ReplicaGroupRecord {
            group_id: gid,
            leader_replica: r1,
            term: AuthorityTerm(3),
            members: vec![r1, r2, r3],
            erasure: Some(contracts::replication::ErasureScheme::Rs {
                data_shards: 2,
                parity_shards: 1,
            }),
            last_promotion_ms: 1_234,
            sub_quorum_fail_closed: true,
        };
        apply_cmd(
            &store,
            &ControllerCommand::UpsertReplicaGroup {
                record: Box::new(seeded.clone()),
            },
        );
        let rev_before = store.raft_meta().revision;

        // Term mismatch, leader mismatch, and membership mismatch must each reject with Conflict
        // while leaving the group, revision, and audit log completely untouched.
        let mismatched = [
            RestoreGroupQuorumCmd {
                group_id: gid,
                expected_term: AuthorityTerm(2),
                expected_leader: r1,
                expected_members: vec![r1, r2, r3],
                audit: restore_audit(gid),
            },
            RestoreGroupQuorumCmd {
                group_id: gid,
                expected_term: AuthorityTerm(3),
                expected_leader: r2,
                expected_members: vec![r1, r2, r3],
                audit: restore_audit(gid),
            },
            RestoreGroupQuorumCmd {
                group_id: gid,
                expected_term: AuthorityTerm(3),
                expected_leader: r1,
                expected_members: vec![r1, r2],
                audit: restore_audit(gid),
            },
            RestoreGroupQuorumCmd {
                group_id: gid,
                expected_term: AuthorityTerm(3),
                expected_leader: r1,
                expected_members: vec![r1, r2, r4],
                audit: restore_audit(gid),
            },
        ];
        for bad in mismatched {
            let outcome = apply_cmd_outcome(
                &store,
                &ControllerCommand::RestoreGroupQuorum(Box::new(bad)),
            );
            assert!(matches!(
                outcome,
                ApplyOutcome::Rejected {
                    kind: RejectedKind::Conflict,
                    ..
                }
            ));
        }
        assert_eq!(*store.find_replica_group(gid).unwrap().unwrap(), seeded);
        assert_eq!(store.raft_meta().revision, rev_before);
        assert!(store.list_audit(0, 10).unwrap().0.is_empty());

        // Matching term, leader, and membership (even in permuted order) clears ONLY
        // `sub_quorum_fail_closed`, preserves all other fields, and records the audit entry.
        let ok = apply_cmd_outcome(
            &store,
            &ControllerCommand::RestoreGroupQuorum(Box::new(RestoreGroupQuorumCmd {
                group_id: gid,
                expected_term: AuthorityTerm(3),
                expected_leader: r1,
                expected_members: vec![r3, r1, r2],
                audit: restore_audit(gid),
            })),
        );
        assert!(matches!(ok, ApplyOutcome::Ok { audit: Some(_), .. }));
        let persisted = store.find_replica_group(gid).unwrap().unwrap();
        assert!(!persisted.sub_quorum_fail_closed);
        assert_eq!(persisted.term, seeded.term);
        assert_eq!(persisted.leader_replica, seeded.leader_replica);
        assert_eq!(persisted.members, seeded.members);
        assert_eq!(persisted.erasure, seeded.erasure);
        assert_eq!(persisted.last_promotion_ms, seeded.last_promotion_ms);

        let (entries, _, _, _) = store.list_audit(0, 10).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].action, "auto_failover_quorum_restored");
        assert_eq!(store.verify_full_audit_chain().unwrap(), 1);

        // Re-applying once `sub_quorum_fail_closed` is already false rejects with Conflict
        // and does not duplicate audit entries.
        let duplicate = apply_cmd_outcome(
            &store,
            &ControllerCommand::RestoreGroupQuorum(Box::new(RestoreGroupQuorumCmd {
                group_id: gid,
                expected_term: AuthorityTerm(3),
                expected_leader: r1,
                expected_members: vec![r1, r2, r3],
                audit: restore_audit(gid),
            })),
        );
        assert!(matches!(
            duplicate,
            ApplyOutcome::Rejected {
                kind: RejectedKind::Conflict,
                ..
            }
        ));
        assert_eq!(store.list_audit(0, 10).unwrap().0.len(), 1);
    }
}
