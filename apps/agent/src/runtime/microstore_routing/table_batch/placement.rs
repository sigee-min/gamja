use contracts::agent::NodeState;
use contracts::controller::{ClusterMapEpoch, TopologyDelta, WatchTopologyDeltaReply};
use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole};
use contracts::table::branch_rpc::{TableForkOp, TableForkRequest};
use contracts::table::decision::{BranchReservation, DecisionAuthority};
use model::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

/// The decision bucket routes a reservation, never the physical inventory.
/// A partial, ambiguous, moving or unavailable cover cannot produce absence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BranchCover {
    pub(super) epoch: u64,
    pub(super) revision: u64,
    pub(super) local: DecisionAuthority,
    pub(super) participants: BTreeMap<ReplicaGroupId, (ReplicaId, AuthorityTerm)>,
}

impl BranchCover {
    pub(crate) fn fork_request(
        &self,
        hold: &BranchReservation,
        group: ReplicaGroupId,
        op: TableForkOp,
    ) -> Result<TableForkRequest> {
        let term = self
            .participants
            .get(&group)
            .ok_or_else(|| Error::conflict("original fork owner unavailable"))?
            .1;
        Ok(TableForkRequest {
            hold: hold.clone(),
            target: DecisionAuthority { group, term },
            epoch: self.epoch,
            revision: self.revision,
            op,
        })
    }
}

pub(super) fn authority_within(bound: DecisionAuthority, owner: DecisionAuthority) -> bool {
    bound.group == owner.group && bound.term <= owner.term
}

pub(super) fn install_digest(
    identity: [u8; 16],
    rev: u64,
    lineage: &[u8],
    body: &[u8],
) -> [u8; 16] {
    let mut hash = blake3::Hasher::new_derive_key("gamja branch install v1");
    hash.update(&identity);
    hash.update(&rev.to_be_bytes());
    hash.update(&(lineage.len() as u64).to_be_bytes());
    hash.update(lineage);
    hash.update(body);
    let mut operation = [0; 16];
    operation.copy_from_slice(&hash.finalize().as_bytes()[..16]);
    operation
}

fn empty_delta(delta: &TopologyDelta, epoch: u64, from: u64, to: u64, full: bool) -> bool {
    delta.requires_full_resync == full
        && delta.is_empty()
        && delta.from_revision == from
        && delta.to_revision == to
        && delta.epoch == epoch
}

pub(super) fn extract_snapshot(reply: WatchTopologyDeltaReply) -> Result<ClusterMapEpoch> {
    let map = reply
        .full_snapshot
        .ok_or_else(|| Error::conflict("missing branch topology"))?;
    if reply.next_snapshot_cursor.is_some()
        || reply
            .delta
            .is_some_and(|d| !empty_delta(&d, map.epoch, 0, map.revision, true))
        || (reply.epoch, reply.revision) != (map.epoch, map.revision)
    {
        return Err(Error::conflict("partial branch topology"));
    }
    Ok(map)
}

pub(super) fn build_cover(
    map: ClusterMapEpoch,
    replica: ReplicaId,
    local: DecisionAuthority,
) -> Result<BranchCover> {
    map.validate()?;
    let unavailable = || Error::conflict("incomplete branch topology");
    if map.epoch == 0 || map.revision == 0 || !map.unavailable_replicas.is_empty() {
        return Err(unavailable());
    }
    local.group.validate()?;
    local.term.validate()?;
    let mut participants = BTreeMap::new();
    let mut registered = BTreeSet::new();
    for agent in &map.agents {
        if agent.node_state != NodeState::Active || !registered.insert(agent.replica_id) {
            return Err(unavailable());
        }
    }
    let mut members = BTreeSet::new();
    // Standalone registration has no controller group. Inventory still probes
    // the actual local authority and rechecks the cover after both passes.
    if let [agent] = map.agents.as_slice()
        && agent.role == ReplicaRole::Standalone
        && agent.replica_id == replica
        && map.replica_groups.is_empty()
        && map.decision_group.is_none()
        && agent.last_status.as_ref().is_none_or(|status| {
            status.replica_id == replica
                && status.node_id == agent.node_id
                && status.last_term == local.term
                && !status.activity.draining
                && status.role == ReplicaRole::Standalone
                && status.group_id.is_none()
                && status.node_state == agent.node_state
                && status.replication.is_none()
        })
    {
        participants.insert(local.group, (replica, local.term));
        members.insert(replica);
    }
    for group in &map.replica_groups {
        if group.sub_quorum_fail_closed
            || group.members.iter().any(|id| !members.insert(*id))
            || participants
                .insert(group.group_id, (group.leader_replica, group.term))
                .is_some()
        {
            return Err(unavailable());
        }
    }
    if members != registered || participants.get(&local.group) != Some(&(replica, local.term)) {
        return Err(unavailable());
    }
    Ok(BranchCover {
        epoch: map.epoch,
        revision: map.revision,
        local,
        participants,
    })
}

pub(super) fn delta_unchanged(
    epoch: u64,
    since: u64,
    min_rev: u64,
    reply: &WatchTopologyDeltaReply,
) -> bool {
    reply.epoch == epoch
        && reply.revision >= min_rev
        && reply.next_snapshot_cursor.is_none()
        && reply.full_snapshot.is_none()
        && reply
            .delta
            .as_ref()
            .is_some_and(|d| empty_delta(d, epoch, since, reply.revision, false))
}
