use super::{
    ApiState,
    heartbeat_state::{
        agent_durable_fields_changed, build_agent_record, build_agent_status,
        group_requires_upsert, resolve_effective_state,
    },
    response::{error_json, error_response, ok_binary, propose_error_response},
};
use crate::{
    store::{ApplyOutcome, ControllerCommand, ControllerStore, ReplicaTermPolicy},
    svc::autopilot,
    tree::authorized_subtree_for_agents,
};
use contracts::{
    agent::{AgentStatus, MaintenanceKind, NodeState},
    controller::{
        AgentRecord, DesiredNodeState, HeartbeatBatchReply, HeartbeatBatchRequest, NodeDescriptor,
        PeerRole, ReplicaGroupRecord, binary_codec, maintenance_mask_to_kinds,
    },
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
};
use pki::{PeerPrincipal, now_ms};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use transport::ControllerHttpResponse;

struct PreparedHeartbeat {
    replica_id: ReplicaId,
    descriptor_hash: u64,
    attached_descriptor: Option<NodeDescriptor>,
    descriptor: NodeDescriptor,
    existing: Option<Arc<AgentRecord>>,
    existing_group: Option<ReplicaGroupRecord>,
    leader_is_follower: bool,
    desired_state: Option<NodeState>,
    effective_state: NodeState,
    status: AgentStatus,
    maintenance: Vec<MaintenanceKind>,
    cmd_idx: Option<usize>,
}

pub(super) fn handle_agent_heartbeat_batch(
    state: &ApiState,
    peer: PeerPrincipal,
    req: HeartbeatBatchRequest,
    propose: impl FnOnce(ControllerCommand) -> Result<ApplyOutcome, crate::consensus::ProposeError>,
) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    if peer.role != PeerRole::Agent {
        return error_json(
            403,
            "heartbeat requires an authenticated mTLS Agent PeerPrincipal",
        );
    }

    let now_ms = now_ms();
    let store = state.consensus.store();
    let gate = store.feature_gate();
    let reporter = peer.node_id();
    let agents_snapshot = store.agents_snapshot();
    let mut relay_subtree: Option<Option<BTreeSet<String>>> = None;
    let is_authorized_node =
        |node_id: &str, cache: &mut Option<Option<BTreeSet<String>>>| -> bool {
            if node_id == reporter {
                return true;
            }
            let subtree = cache
                .get_or_insert_with(|| authorized_subtree_for_agents(&agents_snapshot, reporter));
            subtree.as_ref().is_some_and(|set| set.contains(node_id))
        };

    // Phase 1: Read-only authorization, descriptor resolution, and term validation across ALL
    // entries before mutating descriptor_cache, ephemeral liveness, or Raft state.
    let mut missing_descriptors = Vec::new();
    let mut prepared = Vec::with_capacity(req.entries.len());
    let mut batch_descriptors: BTreeMap<ReplicaId, (u64, NodeDescriptor)> = BTreeMap::new();
    let mut evolving_groups: BTreeMap<ReplicaGroupId, ReplicaGroupRecord> = BTreeMap::new();
    let mut evolving_roles: BTreeMap<ReplicaId, ReplicaRole> = BTreeMap::new();

    for mut item in req.entries {
        let existing_by_replica = store
            .find_agent_by_replica_id(item.replica_id)
            .ok()
            .flatten();

        let (descriptor, attached_descriptor) = match item.descriptor.take() {
            Some(desc) => (desc.clone(), Some(desc)),
            None => match batch_descriptors
                .get(&item.replica_id)
                .filter(|(h, _)| *h == item.descriptor_hash)
                .map(|(_, d)| d.clone())
                .or_else(|| {
                    state
                        .descriptor_cache
                        .get(&item.replica_id)
                        .filter(|(h, _)| *h == item.descriptor_hash)
                        .map(|(_, d)| d)
                }) {
                Some(desc) => (desc, None),
                None => {
                    if let Some(ex) = existing_by_replica.as_ref()
                        && !is_authorized_node(&ex.node_id, &mut relay_subtree)
                    {
                        return error_json(
                            403,
                            "heartbeat replica_id is outside authenticated peer's authorized scope",
                        );
                    }
                    missing_descriptors.push(item.replica_id);
                    continue;
                }
            },
        };

        if !is_authorized_node(&descriptor.node_id, &mut relay_subtree) {
            return error_json(
                403,
                "heartbeat node_id is outside authenticated mTLS Agent PeerPrincipal or relay scope",
            );
        }
        if let Some(ex) = existing_by_replica.as_ref()
            && ex.node_id != descriptor.node_id
        {
            return error_json(
                403,
                "heartbeat replica_id is already bound to a different node_id",
            );
        }

        let maintenance = match maintenance_mask_to_kinds(item.in_flight_maintenance) {
            Ok(kinds) => kinds,
            Err(err) => return error_response(err),
        };

        let existing = store
            .find_agent_by_node_id(&descriptor.node_id)
            .ok()
            .flatten();
        let existing_group = resolve_latest_group(
            store,
            &evolving_groups,
            descriptor.group_id,
            existing.as_deref(),
            item.replica_id,
        );
        let group_id = descriptor
            .group_id
            .or_else(|| existing_group.as_ref().map(|g| g.group_id));
        let last_term = AuthorityTerm(item.last_term);
        if group_id.is_some()
            && !ReplicaTermPolicy::is_heartbeat_term_authorized(
                existing_group.as_ref(),
                store.raft_meta().cluster_epoch,
                last_term,
            )
        {
            return error_json(
                403,
                "heartbeat last_term exceeds controller-authorized term",
            );
        }

        let status = build_agent_status(
            &item,
            &descriptor,
            group_id,
            &maintenance,
            existing.as_deref().and_then(|a| a.last_status.as_ref()),
        );
        let leader_is_follower = existing_group.as_ref().is_some_and(|grp| {
            status.role == ReplicaRole::Primary
                && status.last_term == grp.term
                && status.replica_id != grp.leader_replica
                && grp.last_promotion_ms == 0
                && evolving_roles
                    .get(&grp.leader_replica)
                    .copied()
                    .or_else(|| {
                        store
                            .find_agent_by_replica_id(grp.leader_replica)
                            .ok()
                            .flatten()
                            .map(|a| a.role)
                    })
                    .is_some_and(|role| role == ReplicaRole::Follower)
        });
        let desired_state = existing.as_ref().map(|a| a.node_state);
        let effective_state = resolve_effective_state(
            &gate,
            desired_state,
            &status,
            existing_group.as_ref(),
            leader_is_follower,
        );
        let expected_role = ReplicaTermPolicy::effective_role(
            existing_group.as_ref(),
            status.replica_id,
            status.role,
            status.last_term,
            leader_is_follower,
        );

        // Advance projected group/role state so subsequent same-group heartbeats in this batch
        // reconcile against the latest membership and term/leader state.
        if let Some(gid) = group_id
            && effective_state != NodeState::Fenced
            && group_requires_upsert(existing_group.as_ref(), &status, leader_is_follower)
        {
            let mut next_group = existing_group.clone().unwrap_or(ReplicaGroupRecord {
                group_id: gid,
                leader_replica: status.replica_id,
                term: ReplicaTermPolicy::bootstrap_term(last_term),
                members: vec![status.replica_id],
                erasure: None,
                last_promotion_ms: 0,
                sub_quorum_fail_closed: false,
            });
            if !next_group.members.contains(&status.replica_id) {
                next_group.members.push(status.replica_id);
                next_group.members.sort();
            }
            if status.role == ReplicaRole::Primary
                && last_term == next_group.term
                && next_group.last_promotion_ms == 0
                && (status.replica_id == next_group.leader_replica || leader_is_follower)
            {
                next_group.leader_replica = status.replica_id;
            }
            evolving_groups.insert(gid, next_group);
        }
        evolving_roles.insert(status.replica_id, expected_role);
        if let Some(desc) = attached_descriptor.as_ref() {
            batch_descriptors.insert(item.replica_id, (item.descriptor_hash, desc.clone()));
        }

        prepared.push(PreparedHeartbeat {
            replica_id: item.replica_id,
            descriptor_hash: item.descriptor_hash,
            attached_descriptor,
            descriptor,
            existing,
            existing_group,
            leader_is_follower,
            desired_state,
            effective_state,
            status,
            maintenance,
            cmd_idx: None,
        });
    }

    // Phase 2: Evaluate collective gray-failure isolation budget across ALL degrading entries
    // in this batch before building durable Raft commands.
    let degrading_candidates: Vec<ReplicaId> = prepared
        .iter()
        .filter(|p| {
            p.desired_state == Some(NodeState::Active) && p.effective_state == NodeState::Degraded
        })
        .map(|p| p.replica_id)
        .collect();
    let mut brake_events = Vec::new();
    if !degrading_candidates.is_empty() {
        let all_agents = state.ephemeral.merge_agents(&agents_snapshot);
        let all_groups = store.list_replica_groups_arc().unwrap_or_default();
        let decision = autopilot::evaluate_gray_failure_brake(
            &state.consensus,
            &all_agents,
            &all_groups,
            &degrading_candidates,
            "agent heartbeat degraded signal",
        );
        let allowed: BTreeSet<ReplicaId> = decision.allowed.into_iter().collect();
        brake_events = decision.events;
        for entry in &mut prepared {
            if entry.desired_state == Some(NodeState::Active)
                && entry.effective_state == NodeState::Degraded
                && !allowed.contains(&entry.replica_id)
            {
                entry.effective_state = NodeState::Active;
            }
        }
    }

    // Phase 3: Build & validate all durable Raft commands before mutating any state.
    let mut pending_commands = Vec::new();
    for entry in &mut prepared {
        let expected_role = ReplicaTermPolicy::effective_role(
            entry.existing_group.as_ref(),
            entry.status.replica_id,
            entry.status.role,
            entry.status.last_term,
            entry.leader_is_follower,
        );
        let group_needs_upsert = entry.effective_state != NodeState::Fenced
            && group_requires_upsert(
                entry.existing_group.as_ref(),
                &entry.status,
                entry.leader_is_follower,
            );
        let durable_changed = agent_durable_fields_changed(
            entry.existing.as_deref(),
            entry.status.replica_id,
            &entry.descriptor,
            expected_role,
            entry.effective_state,
        );
        if durable_changed
            || group_needs_upsert
            || super::heartbeat_state::quorum_changed(
                entry.existing.as_ref().and_then(|a| a.last_status.as_ref()),
                &entry.status,
            )
        {
            let record = build_agent_record(
                entry.descriptor.clone(),
                entry.status.clone(),
                expected_role,
                entry.effective_state,
                now_ms,
            );
            if let Err(err) = record.validate() {
                return error_response(err);
            }
            entry.cmd_idx = Some(pending_commands.len());
            // `apply_upsert_agent` reconciles replica group membership/leader inside the Raft
            // transaction against the latest committed tx state, keeping same-group batches and
            // rejected-agent limits atomic and consistent.
            let record = Box::new(record);
            pending_commands.push(
                if entry.desired_state == Some(NodeState::Fenced)
                    && entry.effective_state == NodeState::Active
                {
                    ControllerCommand::ClearAgentFence { record }
                } else {
                    ControllerCommand::UpsertAgent { record }
                },
            );
        }
    }

    // Phase 4: Propose Raft batch (if needed) and inspect EVERY child outcome before updating
    // ephemeral liveness / descriptor caches.
    let revision = if pending_commands.is_empty() {
        store.raft_meta().revision
    } else {
        let expected_outcomes = pending_commands.len();
        let command = if expected_outcomes == 1
            && let Some(single) = pending_commands.pop()
        {
            single
        } else {
            ControllerCommand::Batch {
                commands: pending_commands,
            }
        };
        let committed = match propose(command) {
            Ok(o) => o,
            Err(err) => return propose_error_response(err),
        };
        let (outcomes, first_err, max_rev) = inspect_batch_outcomes(committed, expected_outcomes);
        if let Some(err) = first_err {
            // Only persist volatile caches for entries whose Raft subcommand actually committed.
            commit_ephemeral_entries(state, &prepared, Some(&outcomes), now_ms);
            if !brake_events.is_empty() {
                autopilot::record_gray_failure_brake_events(&state.consensus, &brake_events);
            }
            return error_response(err);
        }
        max_rev
    };

    if !brake_events.is_empty() {
        autopilot::record_gray_failure_brake_events(&state.consensus, &brake_events);
    }
    commit_ephemeral_entries(state, &prepared, None, now_ms);

    // A concurrent activation can fence even a first heartbeat at apply time.
    let committed_gate = store.feature_gate();
    let desired_states: Vec<DesiredNodeState> = prepared
        .iter()
        .filter_map(|entry| {
            let incompatible =
                crate::store::feature_gate::excludes_reader(&committed_gate, &entry.status.version);
            (entry.desired_state.is_some() || incompatible).then_some(DesiredNodeState {
                replica_id: entry.replica_id,
                desired_state: if incompatible {
                    NodeState::Fenced
                } else if entry.cmd_idx.is_some() && entry.effective_state != NodeState::Fenced {
                    // Apply may restore an operator restriction hidden by the reader fence.
                    store
                        .find_agent_by_replica_id(entry.replica_id)
                        .ok()
                        .flatten()
                        .map_or(NodeState::Fenced, |agent| agent.node_state)
                } else {
                    entry.effective_state
                },
            })
        })
        .collect();

    let meta = store.raft_meta();
    ok_binary(
        &HeartbeatBatchReply {
            revision,
            epoch: meta.cluster_epoch.max(1),
            server_time_ms: now_ms,
            domain_revisions: meta.domain_revisions,
            desired_states,
            missing_descriptors,
        },
        binary_codec::encode_heartbeat_batch_reply,
    )
}

fn resolve_latest_group(
    store: &ControllerStore,
    evolving_groups: &BTreeMap<ReplicaGroupId, ReplicaGroupRecord>,
    desc_gid: Option<ReplicaGroupId>,
    existing: Option<&AgentRecord>,
    replica_id: ReplicaId,
) -> Option<ReplicaGroupRecord> {
    let existing_gid = existing
        .and_then(|a| a.last_status.as_ref())
        .and_then(|s| s.group_id);
    desc_gid
        .and_then(|gid| evolving_groups.get(&gid).cloned())
        .or_else(|| existing_gid.and_then(|gid| evolving_groups.get(&gid).cloned()))
        .or_else(|| {
            evolving_groups
                .values()
                .find(|g| g.members.contains(&replica_id))
                .cloned()
        })
        .or_else(|| {
            desc_gid
                .and_then(|gid| store.find_replica_group(gid).ok().flatten())
                .or_else(|| {
                    existing_gid.and_then(|gid| store.find_replica_group(gid).ok().flatten())
                })
                .or_else(|| store.find_replica_group_by_replica(replica_id))
                .map(|arc| (*arc).clone())
        })
}

fn inspect_batch_outcomes(
    committed: ApplyOutcome,
    expected_len: usize,
) -> (Vec<bool>, Option<model::Error>, u64) {
    let children = match committed {
        ApplyOutcome::Batch(items) => items,
        single => vec![single],
    };
    let mut succeeded = Vec::with_capacity(children.len().max(expected_len));
    let mut first_err = None;
    let mut max_rev = 0u64;
    for child in children {
        match child.into_result() {
            Ok((rev, _)) => {
                succeeded.push(true);
                max_rev = max_rev.max(rev);
            }
            Err(err) => {
                succeeded.push(false);
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }
    (succeeded, first_err, max_rev)
}

fn commit_ephemeral_entries(
    state: &ApiState,
    prepared: &[PreparedHeartbeat],
    cmd_succeeded: Option<&[bool]>,
    now_ms: u64,
) {
    for entry in prepared {
        if let (Some(idx), Some(mask)) = (entry.cmd_idx, cmd_succeeded)
            && !mask.get(idx).copied().unwrap_or(false)
        {
            continue;
        }
        if let Some(desc) = entry.attached_descriptor.as_ref() {
            state
                .descriptor_cache
                .insert(entry.replica_id, (entry.descriptor_hash, desc.clone()));
        }
        if entry.status.node_state == NodeState::Active {
            state.ephemeral.clear_gray_failure_brake(entry.replica_id);
        }
        // Record volatile liveness/telemetry in EphemeralControlPlane RAM (0 Raft WAL fsyncs, 0 revision bumps).
        state.ephemeral.record_heartbeat(
            entry.status.replica_id,
            &entry.status.node_id,
            now_ms,
            entry.maintenance.clone(),
            Some(entry.status.clone()),
            entry.status.node_state == NodeState::Degraded,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::RejectedKind;

    #[test]
    fn inspect_batch_outcomes_propagates_earlier_rejection_and_tracks_mask() {
        let mixed = ApplyOutcome::Batch(vec![
            ApplyOutcome::Rejected {
                kind: RejectedKind::ResourceExhausted,
                message: "agents table limit reached".into(),
            },
            ApplyOutcome::Ok {
                revision: 42,
                audit: None,
            },
        ]);
        let (mask, err, max_rev) = inspect_batch_outcomes(mixed.clone(), 2);
        assert_eq!(mask, vec![false, true]);
        assert_eq!(max_rev, 42);
        assert!(matches!(err, Some(model::Error::ResourceExhausted(_))));
        assert!(matches!(
            mixed.into_result(),
            Err(model::Error::ResourceExhausted(_))
        ));
    }

    fn upgrade_request(
        replica_id: ReplicaId,
        version: &str,
        count: usize,
    ) -> HeartbeatBatchRequest {
        let descriptor = NodeDescriptor {
            node_id: "reader".into(),
            pool_id: "11".repeat(16),
            rpc_addr: "127.0.0.1:7000".into(),
            version: version.into(),
            ..Default::default()
        };
        let item = contracts::controller::HeartbeatItem {
            replica_id,
            descriptor_hash: descriptor.descriptor_hash().unwrap(),
            descriptor: Some(descriptor),
            node_state: NodeState::Active,
            role: ReplicaRole::Standalone,
            last_term: 1,
            durable_order: 1,
            in_flight_maintenance: 0,
            capacity_bytes: 0,
            committed_bytes: 0,
            memory_used_bytes: 0,
            memory_budget_bytes: 0,
            activity_transactions: 0,
            activity_read_views: 0,
            activity_write_waiters: 0,
            activity_journal_waiters: 0,
            s3_fifo_hits_total: 0,
            quorum: None,
            reconcile_report: None,
        };
        HeartbeatBatchRequest {
            entries: vec![item; count],
        }
    }

    #[test]
    fn repeated_fence_clears_preserve_operator_state() -> model::Result<()> {
        for restriction in [NodeState::Maintenance, NodeState::Cordoned] {
            for overlap in [false, true] {
                check_fence_clears(restriction, overlap)?;
            }
        }
        Ok(())
    }

    fn check_fence_clears(restriction: NodeState, overlap: bool) -> model::Result<()> {
        let dir = tempfile::tempdir()?;
        let gid = ReplicaGroupId([9; 16]);
        let controller = ReplicaId([1; 16]);
        let cfg = serde_json::from_value(serde_json::json!({
            "cluster_id": "upgrade", "group_id": gid, "replica_id": controller,
            "node_id": "ctrl", "bind": "127.0.0.1:7443",
            "advertise_addr": "https://127.0.0.1:7443", "state_dir": dir.path()
        }))
        .unwrap();
        let store = ControllerStore::open(dir.path(), gid, controller)?;
        let consensus = crate::consensus::ConsensusEngine::new(
            cfg,
            Arc::new(store),
            vec![],
            vec![],
            zeroize::Zeroizing::new(vec![]),
        )?;
        let state = ApiState {
            ephemeral: Arc::clone(consensus.ephemeral()),
            consensus,
            k8s_enroll: None,
            ca_sign_lock: parking_lot::Mutex::new(()),
            descriptor_cache: model::cache::ShardedCache::new(64),
        };
        let peer = PeerPrincipal {
            role: PeerRole::Agent,
            node_id: "reader".into(),
            fingerprint: [1; 16],
        };
        let admin = PeerPrincipal {
            role: PeerRole::CliAdmin,
            node_id: "admin".into(),
            fingerprint: [2; 16],
        };
        let replica_id = ReplicaId([2; 16]);
        let send = |version, count| {
            handle_agent_heartbeat_batch(
                &state,
                peer.clone(),
                upgrade_request(replica_id, version, count),
                |command| state.consensus.propose(command),
            )
        };
        let check = |response: ControllerHttpResponse, desired_state, count| {
            assert_eq!(response.status, 200);
            let reply = binary_codec::decode_heartbeat_batch_reply(&response.body).unwrap();
            assert_eq!(
                reply.desired_states,
                vec![
                    DesiredNodeState {
                        replica_id,
                        desired_state
                    };
                    count
                ]
            );
        };
        assert_eq!(send("0.1.2", 1).status, 200);
        assert!(
            crate::svc::ops::verify_and_activate_upgrade(&state.consensus, &admin, "0.1.2")
                .unwrap()
                .verified
        );
        state
            .consensus
            .propose(ControllerCommand::SetAgentsState {
                updates: vec![(replica_id, restriction)],
                audit: None,
            })
            .unwrap()
            .into_result()?;
        check(send("0.1.1", 1), NodeState::Fenced, 1);
        let before = state.consensus.store().raft_meta().revision;
        if overlap {
            // Commit the second request after the first has prepared its command,
            // but before it proposes. Both see the same fenced snapshot.
            let response = handle_agent_heartbeat_batch(
                &state,
                peer.clone(),
                upgrade_request(replica_id, "0.1.2", 1),
                |command| {
                    check(send("0.1.2", 1), restriction, 1);
                    state.consensus.propose(command)
                },
            );
            check(response, restriction, 1);
        } else {
            check(send("0.1.2", 2), restriction, 2);
        }
        assert_eq!(state.consensus.store().raft_meta().revision, before + 2);
        drop(state);
        let reopened = ControllerStore::open(dir.path(), gid, controller)?;
        let agent = reopened.find_agent_by_replica_id(replica_id)?.unwrap();
        assert_eq!(agent.node_state, restriction);
        assert_eq!(agent.last_status.as_ref().unwrap().version, "0.1.2");
        Ok(())
    }
}
