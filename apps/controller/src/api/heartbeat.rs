use super::{
    ApiState,
    heartbeat_state::{
        agent_durable_fields_changed, build_agent_record, build_agent_status,
        disk_inventory_durable_changed, resolve_effective_state,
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
    direct: bool,
    report: Option<contracts::replication::ElectionReport>,
    observed: Option<(contracts::replication::ElectionReport, BTreeSet<ReplicaId>)>,
    desired_state: Option<NodeState>,
    effective_state: NodeState,
    /// Fenced here only because the decided group row has moved past it.
    behind: bool,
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
            descriptor.group_id,
            existing.as_deref(),
            item.replica_id,
        );
        let group_id = descriptor
            .group_id
            .or_else(|| existing_group.as_ref().map(|g| g.group_id));
        let last_term = AuthorityTerm(item.last_term);
        let status = build_agent_status(
            &item,
            &descriptor,
            group_id,
            &maintenance,
            existing.as_deref().and_then(|a| a.last_status.as_ref()),
        );
        // Only a direct authenticated member can attest to a vote. A relay
        // still contributes liveness for the rest of its authorized subtree.
        let direct = descriptor.node_id == reporter;
        let report = item
            .quorum
            .as_ref()
            // A cordoned, draining or fenced member still votes.
            .filter(|q| !q.fenced)
            .and_then(|q| q.election.as_ref())
            .filter(|r| {
                direct
                    && Some(r.group) == group_id
                    && r.term == last_term
                    && r.configuration.validate().is_ok()
                    && r.configuration.is_voter(item.replica_id)
                    && r.configuration.store(item.replica_id) == Some(r.store)
                    && r.configuration.order <= item.durable_order
                    && item.durable_order > 0
                    && (item.role == ReplicaRole::Primary) == (r.leader == item.replica_id)
            });
        let observed = report
            .filter(|r| {
                r.leader == item.replica_id
                    && ReplicaTermPolicy::accepts(existing_group.as_ref(), r.leader, r.term)
            })
            .and_then(|r| {
                let cfg = &r.configuration;
                let mut nodes = BTreeSet::from([descriptor.node_id.clone()]);
                let mut votes = BTreeSet::from([item.replica_id]);
                let freshness = state.consensus.config().failover_grace_ms.max(
                    state
                        .consensus
                        .config()
                        .heartbeat_interval_ms
                        .saturating_mul(3),
                );
                for id in cfg.voters.keys().chain(cfg.joint.keys()) {
                    if let Some(Some((at, node, other))) = state.reports.get(id)
                        && now_ms.saturating_sub(at) <= freshness
                        && other.group == r.group
                        && other.term == r.term
                        && other.leader == r.leader
                        && other.configuration == *cfg
                        && cfg.store(*id) == Some(other.store)
                        && nodes.insert(node)
                    {
                        votes.insert(*id);
                    }
                }
                ReplicaTermPolicy::confirmed(r, &votes).then(|| (r.clone(), votes))
            });
        let desired_state = existing.as_ref().map(|a| a.node_state);
        // A confirmed election releases the fence of the member it elected.
        let effective_state = resolve_effective_state(
            desired_state.filter(|d| observed.is_none() || *d != NodeState::Fenced),
            &status,
            existing_group.as_ref().filter(|_| observed.is_none()),
        );
        let behind = status.node_state != NodeState::Fenced
            && existing_group.as_ref().is_some_and(|g| {
                ReplicaTermPolicy::superseded(g, item.replica_id, status.role, status.last_term)
            });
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
            direct,
            report: report.cloned(),
            observed,
            desired_state,
            effective_state,
            behind,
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
        let all_agents = state.consensus.ephemeral().merge_agents(&agents_snapshot);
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
        let expected_role = entry.status.role;
        let group_needs_upsert = entry.observed.as_ref().is_some_and(|(r, _)| {
            entry.existing_group.as_ref().is_none_or(|g| {
                g.term != r.term || !g.members.iter().eq(r.configuration.voter_ids().iter())
            })
        });
        let durable_changed = agent_durable_fields_changed(
            entry.existing.as_deref(),
            entry.status.replica_id,
            &entry.descriptor,
            expected_role,
            entry.effective_state,
        ) || entry
            .existing
            .as_deref()
            .is_some_and(|ex| disk_inventory_durable_changed(&ex.disks, &entry.descriptor.disks));
        if durable_changed
            || group_needs_upsert
            || super::heartbeat_state::quorum_changed(
                entry.existing.as_ref().and_then(|a| a.last_status.as_ref()),
                &entry.status,
            )
        {
            let disks = entry.descriptor.disks.clone();
            let mut record = build_agent_record(
                entry.descriptor.clone(),
                entry.status.clone(),
                expected_role,
                entry.effective_state,
                now_ms,
            );
            record.disks = disks;
            if let Err(err) = record.validate() {
                return error_response(err);
            }
            entry.cmd_idx = Some(pending_commands.len());
            // Only a corroborated observation may publish the elected member.
            // The Raft transaction rechecks voter eligibility against current records.
            let record = Box::new(record);
            pending_commands.push(if let Some((report, votes)) = entry.observed.take() {
                ControllerCommand::ObserveElection {
                    record,
                    report: Box::new(report),
                    votes,
                }
            } else if entry.desired_state == Some(NodeState::Fenced)
                && entry.effective_state == NodeState::Active
            {
                ControllerCommand::ClearAgentFence { record }
            } else {
                ControllerCommand::UpsertAgent { record }
            });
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
        let (first_err, max_rev) = inspect_batch_outcomes(committed);
        if let Some(err) = first_err {
            // A rejected record does not make its reporter any less alive.
            commit_ephemeral_entries(state, &prepared, now_ms);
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
    commit_ephemeral_entries(state, &prepared, now_ms);

    let desired_states: Vec<DesiredNodeState> = prepared
        .iter()
        .filter_map(|entry| {
            // The data plane refuses a member that is behind by its term. Telling
            // it to fence itself would outlive the reason.
            let told = entry.desired_state.is_some()
                && !(entry.behind && entry.effective_state == NodeState::Fenced);
            told.then(|| DesiredNodeState {
                replica_id: entry.replica_id,
                desired_state: if entry.cmd_idx.is_some()
                    && entry.effective_state != NodeState::Fenced
                {
                    // Apply may restore an operator restriction hidden by the fence.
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
    desc_gid: Option<ReplicaGroupId>,
    existing: Option<&AgentRecord>,
    replica_id: ReplicaId,
) -> Option<ReplicaGroupRecord> {
    let existing_gid = existing
        .and_then(|a| a.last_status.as_ref())
        .and_then(|s| s.group_id);
    desc_gid
        .and_then(|gid| store.find_replica_group(gid).ok().flatten())
        .or_else(|| existing_gid.and_then(|gid| store.find_replica_group(gid).ok().flatten()))
        .or_else(|| store.find_replica_group_by_replica(replica_id))
        .map(|arc| (*arc).clone())
}

fn inspect_batch_outcomes(committed: ApplyOutcome) -> (Option<model::Error>, u64) {
    let children = match committed {
        ApplyOutcome::Batch(items) => items,
        single => vec![single],
    };
    let mut first_err = None;
    let mut max_rev = 0u64;
    for child in children {
        match child.into_result() {
            Ok((rev, _)) => max_rev = max_rev.max(rev),
            Err(err) => {
                first_err.get_or_insert(err);
            }
        }
    }
    (first_err, max_rev)
}

fn commit_ephemeral_entries(state: &ApiState, prepared: &[PreparedHeartbeat], now_ms: u64) {
    for entry in prepared {
        if entry.direct {
            state.reports.insert(
                entry.replica_id,
                entry
                    .report
                    .clone()
                    .map(|r| (now_ms, entry.descriptor.node_id.clone(), r)),
            );
        }
        if let Some(desc) = entry.attached_descriptor.as_ref() {
            state
                .descriptor_cache
                .insert(entry.replica_id, (entry.descriptor_hash, desc.clone()));
        }
        if entry.status.node_state == NodeState::Active {
            state
                .consensus
                .ephemeral()
                .clear_gray_failure_brake(entry.replica_id);
        }
        // Record volatile liveness/telemetry in EphemeralRuntime RAM (0 Raft WAL fsyncs, 0 revision bumps).
        state.consensus.ephemeral().record_heartbeat(
            entry.status.replica_id,
            &entry.status.node_id,
            now_ms,
            entry.maintenance.clone(),
            Some(entry.status.clone()),
            entry.status.node_state == NodeState::Degraded,
        );
    }
}
