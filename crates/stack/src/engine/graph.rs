//! Acyclic resource dependency graph with deterministic topological level decomposition.

use crate::engine::digest::canonical_json_digest;
use crate::engine::error::GraphError;
use crate::engine::state::{InventoryItem, Retirement};
use crate::engine::types::{Digest, Live, PhysicalId, ResourceAddr, ResourceKind, ResourceNode};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) type PhysicalKey = (ResourceKind, PhysicalId);

#[derive(Debug, Clone, PartialEq, Eq)]
struct NodeMeta {
    addr: ResourceAddr,
    dependents: Vec<ResourceAddr>,
    level: usize,
}

/// Validated, acyclic dependency graph of desired [`ResourceNode`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceGraph {
    nodes: BTreeMap<ResourceAddr, ResourceNode>,
    meta: Vec<NodeMeta>,
    levels: Vec<Vec<ResourceAddr>>,
    spec_digest: Digest,
}

impl ResourceGraph {
    /// Builds a [`ResourceGraph`], rejecting duplicate addresses, dangling dependencies, and cycles.
    pub fn new(nodes: Vec<ResourceNode>) -> Result<Self, GraphError> {
        Self::build(nodes, None)
    }

    /// Builds a [`ResourceGraph`] carrying an explicit upstream `spec_digest` (e.g. from lowering).
    pub fn with_spec_digest(
        nodes: Vec<ResourceNode>,
        spec_digest: Digest,
    ) -> Result<Self, GraphError> {
        Self::build(nodes, Some(spec_digest))
    }

    fn build(
        raw_nodes: Vec<ResourceNode>,
        spec_digest: Option<Digest>,
    ) -> Result<Self, GraphError> {
        let mut nodes: BTreeMap<ResourceAddr, ResourceNode> = BTreeMap::new();
        for mut node in raw_nodes {
            match nodes.entry(node.addr.clone()) {
                Entry::Occupied(_) => return Err(GraphError::DuplicateNode(node.addr)),
                Entry::Vacant(slot) => {
                    // Deduplicate and sort dependencies for canonical determinism.
                    node.deps.sort_unstable();
                    node.deps.dedup();
                    slot.insert(node);
                }
            }
        }

        let ordered: Vec<&ResourceNode> = nodes.values().collect();
        let n = ordered.len();

        // Validate dependencies exist and build reverse adjacency + in-degree counts.
        // Iterating `ordered` in ascending address order keeps every reverse list sorted.
        let mut in_degree = Vec::with_capacity(n);
        let mut dependents: Vec<Vec<usize>> = (0..n).map(|_| Vec::new()).collect();
        for (idx, node) in ordered.iter().enumerate() {
            in_degree.push(node.deps.len());
            for dep in &node.deps {
                if dep == &node.addr {
                    return Err(GraphError::Cycle(vec![
                        node.addr.clone(),
                        node.addr.clone(),
                    ]));
                }
                let Ok(dep_idx) = ordered.binary_search_by(|candidate| candidate.addr.cmp(dep))
                else {
                    return Err(GraphError::DanglingDep {
                        from: node.addr.clone(),
                        missing: dep.clone(),
                    });
                };
                dependents[dep_idx].push(idx);
            }
        }

        // Kahn's algorithm grouped by topological level over sorted node indices.
        let mut current: Vec<usize> = (0..n).filter(|&i| in_degree[i] == 0).collect();
        let mut next: Vec<usize> = Vec::new();
        let mut level_of: Vec<usize> = vec![0; n];
        let mut level_sizes: Vec<usize> = Vec::new();
        let mut placed = 0usize;

        while !current.is_empty() {
            let level_idx = level_sizes.len();
            level_sizes.push(current.len());

            for &idx in &current {
                placed += 1;
                level_of[idx] = level_idx;
                for &rev_idx in &dependents[idx] {
                    in_degree[rev_idx] -= 1;
                    if in_degree[rev_idx] == 0 {
                        next.push(rev_idx);
                    }
                }
            }

            next.sort_unstable();
            std::mem::swap(&mut current, &mut next);
            next.clear();
        }

        if placed != n {
            return Err(GraphError::Cycle(extract_cycle(&ordered, &in_degree)));
        }

        let mut levels: Vec<Vec<ResourceAddr>> =
            level_sizes.into_iter().map(Vec::with_capacity).collect();
        for (idx, node) in ordered.iter().enumerate() {
            levels[level_of[idx]].push(node.addr.clone());
        }
        let meta = ordered
            .iter()
            .zip(dependents)
            .zip(level_of)
            .map(|((node, rev), level)| NodeMeta {
                addr: node.addr.clone(),
                dependents: rev
                    .into_iter()
                    .map(|rev_idx| ordered[rev_idx].addr.clone())
                    .collect(),
                level,
            })
            .collect();
        let spec_digest =
            spec_digest.unwrap_or_else(|| canonical_json_digest(&ordered).unwrap_or_default());

        Ok(Self {
            nodes,
            meta,
            levels,
            spec_digest,
        })
    }

    fn meta_of(&self, addr: &ResourceAddr) -> Option<&NodeMeta> {
        let idx = self.meta.binary_search_by(|m| m.addr.cmp(addr)).ok()?;
        self.meta.get(idx)
    }

    /// Returns the topological levels (`levels()[0]` has no dependencies; each subsequent level
    /// depends only on earlier levels).
    pub fn levels(&self) -> &[Vec<ResourceAddr>] {
        &self.levels
    }

    /// Returns a node by address.
    pub fn node(&self, addr: &ResourceAddr) -> Option<&ResourceNode> {
        self.nodes.get(addr)
    }

    /// Returns all nodes in deterministic address order.
    pub fn nodes(&self) -> &BTreeMap<ResourceAddr, ResourceNode> {
        &self.nodes
    }

    /// Returns direct dependents of `addr` in deterministic address order.
    pub fn dependents(&self, addr: &ResourceAddr) -> &[ResourceAddr] {
        self.meta_of(addr)
            .map_or(&[], |meta| meta.dependents.as_slice())
    }

    /// Returns all nodes that transitively depend on `addr`.
    pub fn transitive_dependents(&self, addr: &ResourceAddr) -> BTreeSet<ResourceAddr> {
        reachable([addr], |curr| self.dependents(curr))
            .into_iter()
            .cloned()
            .collect()
    }

    /// Returns the topological level index of `addr`, if present in the graph.
    pub fn level_of(&self, addr: &ResourceAddr) -> Option<usize> {
        self.meta_of(addr).map(|meta| meta.level)
    }

    /// Canonical digest representing the desired graph/spec.
    pub fn spec_digest(&self) -> &Digest {
        &self.spec_digest
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

/// Reverse topological waves for a selected set of live dependency edges. Edges to
/// resources outside the set do not affect the order. Never execute a cycle as a wave.
pub(crate) fn reverse_waves<K: Clone + Ord>(
    edges: &BTreeMap<K, BTreeSet<K>>,
) -> Option<Vec<Vec<K>>> {
    let mut waiting: BTreeMap<K, usize> = edges.keys().cloned().map(|key| (key, 0)).collect();
    for deps in edges.values() {
        for dep in deps {
            if let Some(count) = waiting.get_mut(dep) {
                *count += 1;
            }
        }
    }
    let mut ready: BTreeSet<K> = waiting
        .iter()
        .filter(|&(_, &count)| count == 0)
        .map(|(key, _)| key.clone())
        .collect();
    let mut waves = Vec::new();
    let mut placed = 0;
    while !ready.is_empty() {
        let wave: Vec<_> = ready.into_iter().collect();
        ready = BTreeSet::new();
        placed += wave.len();
        for key in &wave {
            for dep in &edges[key] {
                if let Some(count) = waiting.get_mut(dep) {
                    *count -= 1;
                    if *count == 0 {
                        ready.insert(dep.clone());
                    }
                }
            }
        }
        waves.push(wave);
    }
    (placed == edges.len()).then_some(waves)
}

/// Old physical dependency edges across both current live/unobserved inventory items and
/// retiring physical identities. Observed bindings are keyed directly by `(kind, id)`,
/// while recorded inventory `deps` map to the current non-absent physical identity at that
/// logical address (never to future desired edges of an unowned adoption candidate).
pub(crate) fn old_dependency_edges<'a>(
    existing: &BTreeMap<ResourceAddr, InventoryItem>,
    retiring: impl Iterator<Item = &'a Retirement>,
    observations: &BTreeMap<ResourceAddr, Live>,
) -> BTreeMap<PhysicalKey, BTreeSet<PhysicalKey>> {
    let live_keys: BTreeMap<&ResourceAddr, PhysicalKey> = existing
        .iter()
        .filter(|(addr, _)| !matches!(observations.get(*addr), Some(Live::Absent)))
        .map(|(addr, item)| (addr, (addr.kind, item.id.clone())))
        .collect();
    let mut edges = BTreeMap::<PhysicalKey, BTreeSet<PhysicalKey>>::new();
    for (addr, item) in existing {
        let Some(key) = live_keys.get(addr).cloned() else {
            continue;
        };
        let deps = item
            .deps
            .iter()
            .filter_map(|dep| live_keys.get(dep).cloned())
            .chain(
                item.bindings
                    .iter()
                    .map(|binding| (binding.addr.kind, binding.id.clone())),
            );
        edges.entry(key).or_default().extend(deps);
    }
    for retirement in retiring {
        let key = (retirement.addr.kind, retirement.old.id.clone());
        let deps = retirement
            .old
            .bindings
            .iter()
            .map(|binding| (binding.addr.kind, binding.id.clone()));
        edges.entry(key).or_default().extend(deps);
    }
    edges
}

pub(crate) fn reverse_edges<K: Clone + Ord>(
    edges: &BTreeMap<K, BTreeSet<K>>,
) -> BTreeMap<K, BTreeSet<K>> {
    let mut reverse = BTreeMap::<K, BTreeSet<K>>::new();
    for (addr, deps) in edges {
        for dep in deps {
            reverse.entry(dep.clone()).or_default().insert(addr.clone());
        }
    }
    reverse
}

/// Non-empty paths from any root. A root is itself reachable only if
/// another root leads to it or it participates in a cycle.
pub(crate) fn reachable<'a, K: Ord + 'a, I: IntoIterator<Item = &'a K>>(
    roots: impl IntoIterator<Item = &'a K>,
    adjacent: impl Fn(&K) -> I,
) -> BTreeSet<&'a K> {
    let mut found = BTreeSet::new();
    let mut expanded = BTreeSet::new();
    let mut todo: Vec<_> = roots.into_iter().collect();
    while let Some(key) = todo.pop() {
        if expanded.insert(key) {
            for next in adjacent(key) {
                #[cfg(debug_assertions)]
                super::work::count(|counts| counts.edges += 1);
                if found.insert(next) {
                    todo.push(next);
                }
            }
        }
    }
    found
}

/// Deterministic iterative cycle extraction over nodes unplaced after Kahn's algorithm.
fn extract_cycle(ordered: &[&ResourceNode], in_degree: &[usize]) -> Vec<ResourceAddr> {
    let n = ordered.len();
    // 0 = unvisited, 1 = active on `frames`, 2 = fully explored.
    let mut state = vec![0u8; n];
    let mut active_pos = vec![0usize; n];
    let mut frames: Vec<(usize, usize)> = Vec::new();

    for start in 0..n {
        if in_degree[start] == 0 || state[start] != 0 {
            continue;
        }
        state[start] = 1;
        active_pos[start] = 0;
        frames.push((start, 0));

        while let Some((curr, next_dep)) = frames.last_mut() {
            let curr = *curr;
            let dep_idx = *next_dep;
            let Some(dep) = ordered[curr].deps.get(dep_idx) else {
                state[curr] = 2;
                frames.pop();
                continue;
            };
            *next_dep = dep_idx + 1;

            let Ok(target) = ordered.binary_search_by(|candidate| candidate.addr.cmp(dep)) else {
                continue;
            };
            if in_degree[target] == 0 {
                continue;
            }
            match state[target] {
                1 => {
                    let start_pos = active_pos[target];
                    return frames[start_pos..]
                        .iter()
                        .map(|&(idx, _)| ordered[idx].addr.clone())
                        .chain(std::iter::once(ordered[target].addr.clone()))
                        .collect();
                }
                0 => {
                    state[target] = 1;
                    active_pos[target] = frames.len();
                    frames.push((target, 0));
                }
                _ => {}
            }
        }
    }

    (0..n)
        .filter(|&i| in_degree[i] > 0)
        .map(|i| ordered[i].addr.clone())
        .collect()
}
