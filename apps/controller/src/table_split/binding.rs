//! A replicated split borrows two existing groups. The controller never
//! provisions voters or sends table mutations directly to followers.
use super::*;
use contracts::{
    agent::{AgentAdmin, AgentStatus},
    replication::quorum_size,
};

pub(crate) fn standalone(group: &ReplicaGroupRecord, agent: &AgentRecord) -> bool {
    group.members.as_slice() == [agent.replica_id]
        && group.leader_replica == agent.replica_id
        && agent.role == ReplicaRole::Standalone
        && agent
            .last_status
            .as_ref()
            .is_none_or(|s| s.group_id.is_none() && s.role == ReplicaRole::Standalone)
}

pub(crate) fn independent(
    source: &ReplicaGroupRecord,
    target: &ReplicaGroupRecord,
    dir: &PartitionDirectorySnapshot,
) -> bool {
    source.group_id != target.group_id
        && !target.members.iter().any(|r| source.members.contains(r))
        // Each engine has a single split fence per table.
        && !dir.partitions.iter().any(|p| p.group_id == target.group_id)
}

pub(crate) fn successor(original: &ReplicaGroupRecord, current: &ReplicaGroupRecord) -> bool {
    crate::store::same_membership(&original.members, &current.members)
        && current_authority(original, current)
}

fn current_authority(original: &ReplicaGroupRecord, current: &ReplicaGroupRecord) -> bool {
    original.group_id == current.group_id
        && (current.term > original.term
            || (current.term == original.term && current.leader_replica == original.leader_replica))
}

// A controller-created standalone target has no committed group until flip.
// Enrolled single-member primaries already have a committed group and must
// use the same term-fenced RPCs and recovery as larger quorum groups.
pub(super) fn replicated(store: &ControllerStore, op: &TableSplitOp) -> Result<bool> {
    if op.source_group.members.len() != 1 || op.target_group.members.len() != 1 {
        return Ok(true);
    }
    let agent = store
        .find_agent_by_replica_id(op.source_group.leader_replica)?
        .ok_or(Error::NotFound)?;
    Ok(!standalone(&op.source_group, &agent))
}

pub(crate) fn eligible(group: &ReplicaGroupRecord) -> bool {
    group.members.len() >= 2 && group.is_quorum_group()
}

pub(crate) fn registered(group: &ReplicaGroupRecord, id: ReplicaId, a: &AgentRecord) -> bool {
    let leader = id == group.leader_replica;
    let role = if leader {
        ReplicaRole::Primary
    } else {
        ReplicaRole::Follower
    };
    a.replica_id == id
        && a.role == role
        && a.last_status.as_ref().is_some_and(|s| {
            s.group_id == Some(group.group_id)
                && s.replica_id == id
                && s.node_id == a.node_id
                && s.last_term <= group.term
                && (!leader || (s.last_term == group.term && a.node_state == NodeState::Active))
        })
}

pub(crate) fn overlaps_other(
    source: &ReplicaGroupRecord,
    target: &ReplicaGroupRecord,
    other: &ReplicaGroupRecord,
) -> bool {
    other.group_id != source.group_id
        && other.group_id != target.group_id
        && other
            .members
            .iter()
            .any(|id| source.members.contains(id) || target.members.contains(id))
}

pub(crate) fn live(
    group: &ReplicaGroupRecord,
    agent: impl FnMut(ReplicaId) -> Result<Arc<AgentRecord>>,
    status: impl FnMut(&AgentRecord) -> Result<AgentStatus>,
) -> Result<()> {
    if group.members.len() < 2 {
        return Err(Error::conflict("invalid split quorum group"));
    }
    live_quorum(group, agent, status)
}

pub(crate) fn live_quorum(
    group: &ReplicaGroupRecord,
    mut agent: impl FnMut(ReplicaId) -> Result<Arc<AgentRecord>>,
    mut status: impl FnMut(&AgentRecord) -> Result<AgentStatus>,
) -> Result<()> {
    if !group.is_quorum_group() {
        return Err(Error::conflict("invalid split quorum group"));
    }
    let mut nodes = BTreeSet::new();
    let mut voters = BTreeSet::new();
    let mut reachable = BTreeSet::from([group.leader_replica]);
    for &id in &group.members {
        let a = agent(id)?;
        let leader = id == group.leader_replica;
        let role = if leader {
            ReplicaRole::Primary
        } else {
            ReplicaRole::Follower
        };
        if !registered(group, id, &a) || !nodes.insert(a.node_id.clone()) {
            return Err(Error::conflict("ambiguous split group membership"));
        }
        if a.node_state != NodeState::Active && !leader {
            continue;
        }
        let s = match status(&a) {
            Ok(s) => s,
            Err(_) if !leader => continue,
            Err(e) => return Err(e),
        };
        let r = s
            .replication
            .as_ref()
            .ok_or_else(|| Error::conflict("missing split replication status"))?;
        if s.group_id != Some(group.group_id)
            || s.node_id != a.node_id
            || s.replica_id != id
            || s.role != role
            || r.role != role
            || r.group != group.group_id
            || r.replica != id
            || r.term != s.last_term
            || r.term > group.term
        {
            return Err(Error::conflict("split runtime identity or term mismatch"));
        }
        if r.peers.len() + 1 != group.members.len()
            || !group
                .members
                .iter()
                .filter(|&&m| m != id)
                .all(|m| r.peers.iter().any(|p| p.replica == *m))
        {
            return Err(Error::conflict("split replica peer set mismatch"));
        }
        if leader {
            reachable.extend(r.peers.iter().filter(|p| p.reachable).map(|p| p.replica));
        }
        if a.node_state == NodeState::Active
            && !r.fenced
            && s.node_state == NodeState::Active
            && !s.activity.draining
            && r.term == group.term
        {
            voters.insert(id);
        } else if leader {
            return Err(Error::conflict("split primary is not ready"));
        }
    }
    if voters.intersection(&reachable).count() < quorum_size(group.members.len()) {
        return Err(Error::conflict("no healthy split quorum"));
    }
    Ok(())
}

pub(crate) fn client(
    consensus: &ConsensusEngine,
    group: &ReplicaGroupRecord,
    agent: &AgentRecord,
) -> Result<TableClient> {
    let client = build_table_client(consensus, parse_agent_addr(&agent.rpc_addr)?)?;
    if standalone(group, agent) {
        return Ok(client);
    }
    if !group.is_quorum_group() || !registered(group, group.leader_replica, agent) {
        return Err(Error::conflict("invalid split primary"));
    }
    Ok(client.with_split_primary(group.group_id, group.leader_replica, group.term))
}

pub(super) fn probe(consensus: &ConsensusEngine, group: &ReplicaGroupRecord) -> Result<()> {
    let verify = if group.members.len() == 1 {
        live_quorum
    } else {
        live
    };
    verify(
        group,
        |id| {
            consensus
                .store()
                .find_agent_by_replica_id(id)?
                .ok_or(Error::NotFound)
        },
        |a: &AgentRecord| {
            consensus
                .peer_pool()
                .agent_client(parse_agent_addr(&a.rpc_addr)?, SPLIT_RPC_TIMEOUT)?
                .status()
        },
    )
}

fn choose(
    mut groups: Vec<Arc<ReplicaGroupRecord>>,
    source: &ReplicaGroupRecord,
    dir: &PartitionDirectorySnapshot,
    mut check: impl FnMut(&ReplicaGroupRecord) -> Result<()>,
) -> Result<ReplicaGroupRecord> {
    groups.sort_by_key(|g| g.group_id);
    let mut claimed = BTreeSet::new();
    let mut ambiguous = BTreeSet::new();
    for g in &groups {
        for &id in &g.members {
            if !claimed.insert(id) {
                ambiguous.insert(id);
            }
        }
    }
    if !groups.iter().any(|g| g.as_ref() == source)
        || source.members.iter().any(|id| ambiguous.contains(id))
    {
        return Err(Error::conflict("ambiguous source membership"));
    }
    check(source)?;
    groups
        .into_iter()
        .find(|g| {
            independent(source, g, dir)
                && !g.members.iter().any(|id| ambiguous.contains(id))
                && check(g).is_ok()
        })
        .map(|g| (*g).clone())
        .ok_or_else(|| Error::conflict("no independent live replication group for split"))
}

pub(super) fn select(
    consensus: &ConsensusEngine,
    source: &ReplicaGroupRecord,
    dir: &PartitionDirectorySnapshot,
) -> Result<ReplicaGroupRecord> {
    choose(
        consensus.store().list_replica_groups_arc()?,
        source,
        dir,
        |g| probe(consensus, g),
    )
}

pub(super) struct Binding<'a> {
    pub consensus: &'a ConsensusEngine,
    pub term: AuthorityTerm,
    pub source: Arc<ReplicaGroupRecord>,
    pub target: Arc<ReplicaGroupRecord>,
}

impl Binding<'_> {
    pub fn check(&self, op: &TableSplitOp) -> std::result::Result<(), ProposeError> {
        self.consensus.require_leader_term(self.term)?;
        let store = self.consensus.store();
        if !self.consensus.has_active_quorum() {
            return Err(ProposeError::NoQuorum(
                "split requires controller quorum".into(),
            ));
        }
        let dir = store
            .get_partition_directory(op.table_id)?
            .ok_or(Error::NotFound)?;
        let committed = op.phase == TableSplitPhase::Purging;
        if store.get_table_split_op(op.table_id).as_ref() != Some(op)
            || store
                .get_table_by_id(op.table_id)?
                .is_none_or(|schema| schema.schema_version != op.expected_schema_version)
            || dir.epoch != op.expected_epoch.saturating_add(u64::from(committed))
            || if committed {
                !dir.partitions.iter().any(|p| {
                    p.id == op.new_partition_id
                        && p.group_id == op.target_group.group_id
                        && p.start_key == op.split_key
                        && p.end_key == op.source_partition.end_key
                }) || !dir.partitions.iter().any(|p| {
                    p.id == op.source_partition.id
                        && p.group_id == op.source_group.group_id
                        && p.start_key == op.source_partition.start_key
                        && p.end_key.as_ref() == Some(&op.split_key)
                })
            } else {
                !dir.partitions.contains(&op.source_partition)
                    || !independent(&self.source, &self.target, &dir)
            }
        {
            return Err(Error::conflict("split operation or directory changed").into());
        }
        if store
            .list_replica_groups_arc()?
            .iter()
            .any(|g| overlaps_other(&self.source, &self.target, g))
        {
            return Err(Error::conflict("ambiguous split membership").into());
        }
        for g in [&self.source, &self.target] {
            if store.find_replica_group(g.group_id)?.as_ref() != Some(g) {
                return Err(Error::conflict("split leadership changed").into());
            }
        }
        Ok(())
    }

    pub fn verify(&self, op: &TableSplitOp) -> std::result::Result<(), ProposeError> {
        self.check(op)?;
        probe(self.consensus, &self.source)?;
        probe(self.consensus, &self.target)?;
        self.check(op)
    }
}

pub(super) fn resolve<'a>(
    consensus: &'a ConsensusEngine,
    term: AuthorityTerm,
    op: &TableSplitOp,
    source: Arc<ReplicaGroupRecord>,
) -> std::result::Result<Option<Binding<'a>>, ProposeError> {
    op.validate()?;
    if !successor(&op.source_group, &source) {
        return Err(Error::conflict("split source membership or term changed").into());
    }
    if !replicated(consensus.store(), op)? {
        return Ok(None);
    }
    let target = consensus
        .store()
        .find_replica_group(op.target_group.group_id)?
        .ok_or(Error::NotFound)?;
    // A replacement voter can help retire this exact operation on the
    // original group, never receive a resumed import or authorize publication.
    let cleanup =
        op.phase == TableSplitPhase::Aborting && current_authority(&op.target_group, &target);
    if !(cleanup || successor(&op.target_group, &target))
        || source.members.iter().any(|id| target.members.contains(id))
    {
        return Err(Error::conflict("split group changed membership").into());
    }
    let binding = Binding {
        consensus,
        term,
        source,
        target,
    };
    binding.verify(op)?;
    Ok(Some(binding))
}

pub(super) fn validate_split_key(range: &PartitionRange, split_key: &[u8]) -> Result<()> {
    if split_key.is_empty() || split_key.len() > contracts::table::MAX_BOUNDARY_BYTES {
        return Err(Error::InvalidArgument(
            "split_key must be within 1..=2048 bytes".into(),
        ));
    }
    if split_key <= range.start_key.as_slice() {
        return Err(Error::InvalidArgument(
            "split_key must be strictly greater than partition start_key".into(),
        ));
    }
    if let Some(end) = &range.end_key
        && split_key >= end.as_slice()
    {
        return Err(Error::InvalidArgument(
            "split_key must be strictly less than partition end_key".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
