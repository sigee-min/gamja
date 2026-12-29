use super::PersistentMap;
use contracts::{controller::AgentRecord, replication::ReplicaId};
use std::sync::Arc;

pub(super) type SortedAgentsMap = PersistentMap<(Arc<str>, ReplicaId), Arc<AgentRecord>>;

/// Zero-allocation immutable snapshot view of all registered agents in deterministic
/// `(node_id, replica_id)` ascending order.
///
/// Cloning this handle is `O(1)` (a single root `Arc` refcount bump) and iterating borrows
/// `&Arc<AgentRecord>` directly from the persistent B+tree leaves without allocating an
/// intermediate `Vec`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentsSnapshot {
    agents: SortedAgentsMap,
}

impl AgentsSnapshot {
    pub(in crate::store) fn new(agents: SortedAgentsMap) -> Self {
        Self { agents }
    }

    pub const fn len(&self) -> usize {
        self.agents.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.agents.is_empty()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Arc<AgentRecord>> {
        self.agents.values()
    }

    pub(crate) fn to_vec(&self) -> Vec<Arc<AgentRecord>> {
        let mut out = Vec::with_capacity(self.len());
        out.extend(self.iter().cloned());
        out
    }
}

pub(super) fn remove_agent_from_sorted(sorted: &mut SortedAgentsMap, agent: &AgentRecord) {
    let key = (Arc::from(agent.node_id.as_str()), agent.replica_id);
    sorted.remove(&key);
}

pub(super) fn sync_node_index_after_removal(
    agents_by_node: &mut PersistentMap<Arc<str>, ReplicaId>,
    sorted: &SortedAgentsMap,
    node_id: &str,
    removed_rid: ReplicaId,
) {
    if agents_by_node.get(node_id) != Some(&removed_rid) {
        return;
    }
    agents_by_node.remove(node_id);
    if let Some(((next_node, next_rid), _)) =
        sorted.range_from_by(|k| k.0.as_ref().cmp(node_id)).next()
        && next_node.as_ref() == node_id
    {
        agents_by_node.insert(Arc::clone(next_node), *next_rid);
    }
}

pub(super) fn insert_agent_into_sorted_and_index(
    sorted: &mut SortedAgentsMap,
    agents_by_node: &mut PersistentMap<Arc<str>, ReplicaId>,
    agent: Arc<AgentRecord>,
) {
    let rid = agent.replica_id;
    let node_key: Arc<str> = Arc::from(agent.node_id.as_str());
    let existed = sorted.insert((Arc::clone(&node_key), rid), agent).is_some();
    if !existed {
        let update_index = match agents_by_node.get(node_key.as_ref()) {
            None => true,
            Some(&existing) => rid < existing,
        };
        if update_index {
            agents_by_node.insert(node_key, rid);
        }
    }
}
