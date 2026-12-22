//! Acyclic resource dependency graph with deterministic topological level decomposition.

use crate::engine::digest::canonical_json_digest;
use crate::engine::error::GraphError;
use crate::engine::state::{InventoryItem, Retirement};
use crate::engine::types::{Digest, Live, PhysicalId, ResourceAddr, ResourceKind, ResourceNode};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) type PhysicalKey = (ResourceKind, PhysicalId);
pub(crate) type PhysicalKeyRef<'a> = (ResourceKind, &'a PhysicalId);

/// Validated, acyclic dependency graph of desired [`ResourceNode`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceGraph {
    nodes: BTreeMap<ResourceAddr, ResourceNode>,
    levels: Vec<Vec<ResourceAddr>>,
    dependent_counts: Vec<usize>,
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

        // Validate dependencies exist and build compact reverse adjacency (CSR)
        // plus in-degree counts without per-node Vec headers or repeated searches.
        // Release all construction scratch before computing the spec digest.
        let (levels, dependent_counts) = {
            let edge_count: usize = ordered.iter().map(|node| node.deps.len()).sum();
            if edge_count == 0 {
                let levels = if n == 0 {
                    Vec::new()
                } else {
                    vec![ordered.iter().map(|node| node.addr.clone()).collect()]
                };
                (levels, vec![0; n])
            } else {
                let mut in_degree = Vec::with_capacity(n);
                let mut offsets = vec![0usize; n + 1];
                let mut resolved = Vec::with_capacity(edge_count);
                for node in &ordered {
                    in_degree.push(node.deps.len());
                    for dep in &node.deps {
                        if dep == &node.addr {
                            return Err(GraphError::Cycle(vec![
                                node.addr.clone(),
                                node.addr.clone(),
                            ]));
                        }
                        let Ok(dep_idx) =
                            ordered.binary_search_by(|candidate| candidate.addr.cmp(dep))
                        else {
                            return Err(GraphError::DanglingDep {
                                from: node.addr.clone(),
                                missing: dep.clone(),
                            });
                        };
                        resolved.push(dep_idx);
                        offsets[dep_idx + 1] += 1;
                    }
                }

                for i in 0..n {
                    offsets[i + 1] += offsets[i];
                }
                let mut edges = vec![0usize; edge_count];
                let mut pos = 0;
                for (idx, &deg) in in_degree.iter().enumerate() {
                    for &dep_idx in &resolved[pos..pos + deg] {
                        let slot = offsets[dep_idx];
                        offsets[dep_idx] = slot + 1;
                        edges[slot] = idx;
                    }
                    pos += deg;
                }
                // Release resolved indices before allocating output levels.
                drop(resolved);

                // Kahn's algorithm grouped by topological level over sorted node indices.
                let mut current: Vec<usize> = (0..n).filter(|&i| in_degree[i] == 0).collect();
                let mut next: Vec<usize> = Vec::new();
                let mut levels: Vec<Vec<ResourceAddr>> = Vec::new();
                let mut dependent_counts: Vec<usize> = Vec::with_capacity(n);

                while !current.is_empty() {
                    let mut level = Vec::with_capacity(current.len());
                    for &idx in &current {
                        level.push(ordered[idx].addr.clone());
                        let start = if idx == 0 { 0 } else { offsets[idx - 1] };
                        let rev = &edges[start..offsets[idx]];
                        dependent_counts.push(rev.len());
                        for &rev_idx in rev {
                            in_degree[rev_idx] -= 1;
                            if in_degree[rev_idx] == 0 {
                                next.push(rev_idx);
                            }
                        }
                    }

                    levels.push(level);
                    next.sort_unstable();
                    std::mem::swap(&mut current, &mut next);
                    next.clear();
                }

                if dependent_counts.len() != n {
                    return Err(GraphError::Cycle(extract_cycle(&ordered, &in_degree)));
                }

                (levels, dependent_counts)
            }
        };

        let spec_digest =
            spec_digest.unwrap_or_else(|| canonical_json_digest(&ordered).unwrap_or_default());

        Ok(Self {
            nodes,
            levels,
            dependent_counts,
            spec_digest,
        })
    }

    /// Returns the topological levels (`levels()[0]` has no dependencies; each subsequent level
    /// depends only on earlier levels).
    pub fn levels(&self) -> &[Vec<ResourceAddr>] {
        &self.levels
    }

    /// Returns direct dependent counts in level traversal order (`levels().iter().flatten()`).
    pub(crate) fn dependent_counts(&self) -> &[usize] {
        &self.dependent_counts
    }

    /// Returns a node by address.
    pub fn node(&self, addr: &ResourceAddr) -> Option<&ResourceNode> {
        self.nodes.get(addr)
    }

    /// Returns all nodes in deterministic address order.
    pub fn nodes(&self) -> &BTreeMap<ResourceAddr, ResourceNode> {
        &self.nodes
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

/// Builds deduplicated, sorted compact adjacency lists over sorted, unique `keys`.
/// Edges outside `keys` are ignored.
pub(crate) fn build_deps<K: Ord, I: IntoIterator<Item = K>>(
    keys: &[K],
    mut raw_deps: impl FnMut(usize) -> I,
) -> Vec<Vec<usize>> {
    debug_assert!(keys.windows(2).all(|w| w[0] < w[1]));
    (0..keys.len())
        .map(|i| {
            let mut list: Vec<usize> = raw_deps(i)
                .into_iter()
                .filter_map(|dep| keys.binary_search(&dep).ok())
                .collect();
            list.sort_unstable();
            list.dedup();
            list
        })
        .collect()
}

/// Reverse topological waves over compact indices `0..deps.len()` (in canonical key order),
/// restricted to vertices where `include(idx)` is true. Edges outside the included set do
/// not affect the order. Never execute a cycle as a wave.
///
/// Returns `(order, ends)` where wave `i` is `order[start..ends[i]]` (`start` = `0` for
/// `i == 0`, else `ends[i - 1]`).
pub(crate) fn reverse_waves(
    deps: &[Vec<usize>],
    include: impl Fn(usize) -> bool,
) -> Option<(Vec<usize>, Vec<usize>)> {
    let n = deps.len();
    let active: Vec<bool> = (0..n).map(include).collect();
    let selected = active.iter().filter(|&&on| on).count();
    if selected == 0 {
        return Some((Vec::new(), Vec::new()));
    }
    let mut waiting = vec![0usize; n];
    for (idx, adj) in deps.iter().enumerate() {
        if active[idx] {
            for &dep in adj {
                if active[dep] {
                    waiting[dep] += 1;
                }
            }
        }
    }
    let mut order = Vec::with_capacity(selected);
    order.extend(
        active
            .iter()
            .zip(&waiting)
            .enumerate()
            .filter_map(|(i, (&on, &w))| (on && w == 0).then_some(i)),
    );
    let mut ends = Vec::new();
    let mut start = 0;
    let mut end = order.len();
    while start < end {
        ends.push(end);
        for pos in start..end {
            let idx = order[pos];
            for &dep in &deps[idx] {
                if active[dep] {
                    waiting[dep] -= 1;
                    if waiting[dep] == 0 {
                        order.push(dep);
                    }
                }
            }
        }
        let next_end = order.len();
        if next_end - end > 1 {
            order[end..next_end].sort_unstable();
        }
        start = end;
        end = next_end;
    }
    (end == selected).then_some((order, ends))
}

/// Old physical dependency edges across both current live/unobserved inventory items and
/// retiring physical identities. Observed bindings are keyed directly by `(kind, id)`,
/// while recorded inventory `deps` map to the current non-absent physical identity at that
/// logical address (never to future desired edges of an unowned adoption candidate).
pub(crate) fn old_dependency_edges<'a>(
    existing: &'a BTreeMap<ResourceAddr, InventoryItem>,
    retiring: impl Iterator<Item = &'a Retirement>,
    observations: &BTreeMap<ResourceAddr, Live>,
) -> BTreeMap<PhysicalKeyRef<'a>, Vec<PhysicalKeyRef<'a>>> {
    let live = |addr: &ResourceAddr| !matches!(observations.get(addr), Some(Live::Absent));
    let mut edges = BTreeMap::<PhysicalKeyRef<'a>, Vec<PhysicalKeyRef<'a>>>::new();
    for (addr, item) in existing {
        if !live(addr) {
            continue;
        }
        let deps = item
            .deps
            .iter()
            .filter_map(|dep| {
                let target = existing.get(dep)?;
                live(dep).then_some((dep.kind, &target.id))
            })
            .chain(
                item.bindings
                    .iter()
                    .map(|binding| (binding.addr.kind, &binding.id)),
            );
        edges.entry((addr.kind, &item.id)).or_default().extend(deps);
    }
    for retirement in retiring {
        let deps = retirement
            .old
            .bindings
            .iter()
            .map(|binding| (binding.addr.kind, &binding.id));
        edges
            .entry((retirement.addr.kind, &retirement.old.id))
            .or_default()
            .extend(deps);
    }
    for list in edges.values_mut() {
        list.sort_unstable();
        list.dedup();
        #[cfg(debug_assertions)]
        super::work::count(|counts| counts.edges += list.len());
    }
    edges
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

/// Calls `on_pair(source_idx, target_idx)` for every `(sources[source_idx], targets[target_idx])`
/// pair where the target transitively depends on the source along `deps` (acyclic, ordered by
/// `reverse_waves`). `sources` and `targets` must contain unique indices in `0..deps.len()`.
///
/// Only nodes upstream of `targets` participate, and each node's ancestor set is freed
/// once its last relevant dependent has consumed it.
pub(crate) fn for_each_upstream_pair(
    deps: &[Vec<usize>],
    ordered: &[usize],
    sources: &[usize],
    targets: &[usize],
    mut on_pair: impl FnMut(usize, usize),
) {
    if sources.is_empty() || targets.is_empty() {
        return;
    }
    const UPSTREAM: u8 = 1;
    const EXPANDED: u8 = 2;
    let n = deps.len();
    let mut flags = vec![0u8; n];
    let mut todo = Vec::with_capacity(targets.len());
    for &t in targets {
        flags[t] |= EXPANDED;
        todo.push(t);
    }
    while let Some(idx) = todo.pop() {
        for &dep in &deps[idx] {
            #[cfg(debug_assertions)]
            super::work::count(|counts| counts.edges += 1);
            if flags[dep] & UPSTREAM == 0 {
                flags[dep] |= UPSTREAM;
                if flags[dep] & EXPANDED == 0 {
                    flags[dep] |= EXPANDED;
                    todo.push(dep);
                }
            }
        }
    }
    if sources.iter().all(|&s| flags[s] & UPSTREAM == 0) {
        return;
    }

    let mut source_of = vec![None; n];
    for (si, &s) in sources.iter().enumerate() {
        if flags[s] & UPSTREAM != 0 {
            source_of[s] = Some(si);
        }
    }
    let mut target_of = vec![None; n];
    let mut leaf_targets = Vec::new();
    for (ti, &t) in targets.iter().enumerate() {
        if flags[t] & UPSTREAM != 0 {
            target_of[t] = Some(ti);
        } else {
            leaf_targets.push((ti, t));
        }
    }
    let mut remaining = vec![0usize; n];
    let mut pending = 0usize;
    for (idx, adj) in deps.iter().enumerate() {
        if flags[idx] & UPSTREAM != 0 {
            pending += 1;
            for &dep in adj {
                remaining[dep] += 1;
            }
        }
    }
    for &(_, t) in &leaf_targets {
        for &dep in &deps[t] {
            remaining[dep] += 1;
        }
    }
    let mut anc: Vec<SourceSet> = (0..n).map(|_| SourceSet::Empty).collect();
    for &idx in ordered.iter().rev() {
        if pending == 0 {
            break;
        }
        if flags[idx] & UPSTREAM == 0 {
            continue;
        }
        pending -= 1;
        let remove_now = remaining[idx] == 0;
        if deps[idx].is_empty() {
            if !remove_now && let Some(si) = source_of[idx] {
                anc[idx] = SourceSet::One(si);
            }
            continue;
        }
        let mut node_anc = consume_deps(&deps[idx], &mut remaining, &mut anc);
        if let Some(ti) = target_of[idx] {
            node_anc.for_each(|si| on_pair(si, ti));
        }
        if !remove_now {
            if let Some(si) = source_of[idx] {
                node_anc.insert(si);
            }
            anc[idx] = node_anc;
        }
    }
    for (ti, idx) in leaf_targets {
        consume_deps(&deps[idx], &mut remaining, &mut anc).for_each(|si| on_pair(si, ti));
    }
}

fn consume_deps(deps: &[usize], remaining: &mut [usize], anc: &mut [SourceSet]) -> SourceSet {
    let mut merged = SourceSet::Empty;
    for &dep in deps {
        #[cfg(debug_assertions)]
        super::work::count(|counts| counts.edges += 1);
        remaining[dep] -= 1;
        if remaining[dep] == 0 {
            merged.merge_owned(std::mem::take(&mut anc[dep]));
        } else {
            merged.merge_ref(&anc[dep]);
        }
    }
    merged
}

/// Compact sorted set of source indices: inline for a single source or `<= 64` sources,
/// falling back to strictly ascending `(word_index, non_zero_mask)` chunks otherwise.
#[derive(Default)]
enum SourceSet {
    #[default]
    Empty,
    One(usize),
    Mask(u64),
    Words(Vec<(usize, u64)>),
}

impl SourceSet {
    fn insert(&mut self, idx: usize) {
        self.merge_word(idx / 64, 1u64 << (idx % 64), idx);
    }

    fn merge_word(&mut self, word: usize, bit: u64, raw: usize) {
        match self {
            Self::Empty => *self = Self::One(raw),
            Self::One(prev) if *prev == raw => {}
            Self::One(prev) if *prev < 64 && word == 0 => {
                *self = Self::Mask((1u64 << *prev) | bit);
            }
            Self::One(prev) => {
                let (pw, pb) = (*prev / 64, 1u64 << (*prev % 64));
                let words = match pw.cmp(&word) {
                    std::cmp::Ordering::Less => vec![(pw, pb), (word, bit)],
                    std::cmp::Ordering::Equal => vec![(word, pb | bit)],
                    std::cmp::Ordering::Greater => vec![(word, bit), (pw, pb)],
                };
                *self = Self::Words(words);
            }
            Self::Mask(m) if word == 0 => *m |= bit,
            Self::Mask(m) => *self = Self::Words(vec![(0, *m), (word, bit)]),
            Self::Words(ws) => match ws.binary_search_by_key(&word, |&(w, _)| w) {
                Ok(pos) => ws[pos].1 |= bit,
                Err(pos) => ws.insert(pos, (word, bit)),
            },
        }
    }

    fn merge_owned(&mut self, other: Self) {
        let swap = match (&*self, &other) {
            (Self::Empty, _) => {
                *self = other;
                return;
            }
            (_, Self::Empty) => return,
            (Self::One(_), _) | (Self::Mask(_), Self::Words(_)) => true,
            (Self::Words(a), Self::Words(b)) => b.len() > a.len(),
            _ => false,
        };
        if swap {
            let prev = std::mem::replace(self, other);
            self.merge_ref(&prev);
        } else {
            self.merge_ref(&other);
        }
    }

    fn merge_ref(&mut self, other: &Self) {
        match other {
            Self::Empty => {}
            Self::One(idx) => self.insert(*idx),
            Self::Mask(m) => match self {
                Self::Empty => *self = Self::Mask(*m),
                Self::One(idx) if *idx < 64 => *self = Self::Mask((1u64 << *idx) | *m),
                Self::Mask(dst) => *dst |= *m,
                _ => self.merge_word(0, *m, 0),
            },
            Self::Words(src) => match self {
                Self::Words(dst) => merge_sorted_words(dst, src),
                _ => {
                    let mut next = Self::Words(src.clone());
                    next.merge_ref(self);
                    *self = next;
                }
            },
        }
    }

    fn for_each(&self, mut f: impl FnMut(usize)) {
        let mut emit = |word: usize, mut mask: u64| {
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                f(word * 64 + bit);
            }
        };
        match self {
            Self::Empty => {}
            Self::One(idx) => f(*idx),
            Self::Mask(m) => emit(0, *m),
            Self::Words(ws) => ws.iter().for_each(|&(w, m)| emit(w, m)),
        }
    }
}

fn merge_sorted_words(dst: &mut Vec<(usize, u64)>, src: &[(usize, u64)]) {
    let (mut i, mut j) = (0, 0);
    while i < dst.len() && j < src.len() {
        match dst[i].0.cmp(&src[j].0) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Equal => {
                dst[i].1 |= src[j].1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Greater => {
                let mut merged = Vec::with_capacity(dst.len() + src.len() - j);
                merged.extend_from_slice(&dst[..i]);
                while i < dst.len() && j < src.len() {
                    match dst[i].0.cmp(&src[j].0) {
                        std::cmp::Ordering::Less => {
                            merged.push(dst[i]);
                            i += 1;
                        }
                        std::cmp::Ordering::Equal => {
                            merged.push((dst[i].0, dst[i].1 | src[j].1));
                            i += 1;
                            j += 1;
                        }
                        std::cmp::Ordering::Greater => {
                            merged.push(src[j]);
                            j += 1;
                        }
                    }
                }
                merged.extend_from_slice(&dst[i..]);
                merged.extend_from_slice(&src[j..]);
                *dst = merged;
                return;
            }
        }
    }
    dst.extend_from_slice(&src[j..]);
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
