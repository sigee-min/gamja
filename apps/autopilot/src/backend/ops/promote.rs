//! Snapshot resolution and maintenance conflict checks for backend ops.

use contracts::{
    agent::{NodeState, PromotePeer, PromoteTermRequest},
    controller::{AgentRecord, ClusterSnapshot, ReplicaGroupRecord},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
};
use std::collections::HashMap;

pub(super) fn resolve_promote_term_request(
    snap: &ClusterSnapshot,
    group_id_str: &str,
    target_hint: &str,
    force_subquorum: bool,
) -> Result<(String, PromoteTermRequest), String> {
    let group = find_replica_group(snap, group_id_str)?;
    let members = group_agents(group, snap.agents.iter());
    let target_agent = find_target_agent(&members, group.leader_replica, target_hint)?;
    let peers = collect_promote_peers(&members, target_agent);

    let new_term = AuthorityTerm(group.term.0.max(snap.term.0).saturating_add(1).max(1));
    let min_required_order = target_agent
        .last_status
        .as_ref()
        .map_or(0, |s| s.applied_order);

    let request = PromoteTermRequest {
        group: group.group_id,
        new_term,
        min_required_order,
        peers,
        force_subquorum,
    };
    request.validate().map_err(|e| e.to_string())?;
    Ok((target_agent.node_id.clone(), request))
}

fn find_replica_group<'a>(
    snap: &'a ClusterSnapshot,
    group_id_str: &str,
) -> Result<&'a ReplicaGroupRecord, String> {
    if let Ok(gid) = ReplicaGroupId::from_hex(group_id_str) {
        return snap
            .replica_groups
            .iter()
            .find(|g| g.group_id == gid)
            .ok_or_else(|| {
                format!("replica group '{group_id_str}' not found in cluster snapshot")
            });
    }

    snap.agents
        .iter()
        .find(|a| a.node_id == group_id_str)
        .and_then(|a| a.last_status.as_ref().and_then(|s| s.group_id))
        .and_then(|gid| snap.replica_groups.iter().find(|g| g.group_id == gid))
        .or_else(|| {
            (snap.replica_groups.len() == 1
                && matches!(group_id_str, "unspecified" | "cluster" | ""))
            .then(|| &snap.replica_groups[0])
        })
        .ok_or_else(|| format!("replica group '{group_id_str}' not found in cluster snapshot"))
}

/// Scan the snapshot once, keeping only group members in controller preference order.
pub(super) fn group_agents<'a>(
    group: &ReplicaGroupRecord,
    agents: impl Iterator<Item = &'a AgentRecord>,
) -> Vec<&'a AgentRecord> {
    let mut by_id: HashMap<_, _> = group.members.iter().map(|id| (*id, None)).collect();
    for agent in agents {
        if let Some(slot) = by_id.get_mut(&agent.replica_id) {
            *slot = Some(agent);
        }
    }
    group
        .members
        .iter()
        .filter_map(|id| by_id.remove(id).flatten())
        .collect()
}

fn find_target_agent<'a>(
    members: &[&'a AgentRecord],
    leader: ReplicaId,
    target_hint: &str,
) -> Result<&'a AgentRecord, String> {
    let automatic = matches!(
        target_hint,
        "healthy-replica" | "standby-auto" | "unspecified" | ""
    );
    let requested_id = ReplicaId::from_hex(target_hint).ok();
    members
        .iter()
        .copied()
        .find(|agent| {
            agent.replica_id != leader
                && agent.role == ReplicaRole::Follower
                && agent.node_state == NodeState::Active
                && (automatic
                    || agent.node_id == target_hint
                    || Some(agent.replica_id) == requested_id)
        })
        .ok_or_else(|| {
            format!("target replica '{target_hint}' not found among active group followers")
        })
}

fn collect_promote_peers(members: &[&AgentRecord], target_agent: &AgentRecord) -> Vec<PromotePeer> {
    members
        .iter()
        .filter(|a| a.replica_id != target_agent.replica_id && !a.rpc_addr.is_empty())
        .map(|a| PromotePeer {
            replica: a.replica_id,
            node: a.node_id.clone(),
            rpc_addr: a.rpc_addr.clone(),
        })
        .collect()
}

pub(crate) fn find_maintenance_conflict(
    snap: &ClusterSnapshot,
    target_node: Option<&str>,
) -> Option<String> {
    for agent in &snap.agents {
        if target_node.is_some_and(|t| agent.node_id != t) {
            continue;
        }
        let kinds = agent
            .last_status
            .as_ref()
            .map(|s| s.in_flight_maintenance.as_slice())
            .unwrap_or(&[]);
        if !kinds.is_empty() {
            let names: Vec<_> = kinds.iter().map(|k| k.as_str()).collect();
            return Some(format!(
                "node={} kinds=[{}]",
                agent.node_id,
                names.join(",")
            ));
        }
        if matches!(
            agent.node_state,
            NodeState::Draining | NodeState::Maintenance
        ) {
            return Some(format!("node={} state={}", agent.node_id, agent.node_state));
        }
    }
    None
}
