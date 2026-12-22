//! Detach dependency-closure validation and reverse-ordered cleanup wave scheduling.

use super::classify::Changes;
use crate::engine::driver::DriverRegistry;
use crate::engine::error::{EngineError, GraphError, PlanError};
use crate::engine::graph::{
    PhysicalKey, PhysicalKeyRef, ResourceGraph, build_deps, for_each_upstream_pair, reachable,
    reverse_waves,
};
use crate::engine::state::{DeploymentRecord, InventoryItem};
use crate::engine::types::{
    ChangeAction, ChangeReason, DeletionPolicy, ReplaceStrategy, ResourceAddr,
};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) struct Cleanup {
    pub(crate) addr: ResourceAddr,
    pub(crate) item: InventoryItem,
    /// None denotes an old physical identity, not the current logical inventory item.
    pub(crate) prune: Option<ChangeAction>,
}

#[derive(Clone, Copy)]
struct TaskRef<'a> {
    addr: &'a ResourceAddr,
    item: &'a InventoryItem,
    prune: Option<ChangeAction>,
}

impl TaskRef<'_> {
    fn to_cleanup(self) -> Cleanup {
        Cleanup {
            addr: self.addr.clone(),
            item: self.item.clone(),
            prune: self.prune,
        }
    }
}

/// Validates and schedules the reverse-dependency detach waves required before any
/// `DeleteBeforeCreate` replacement begins.
pub(super) fn validate_detach(
    graph: &ResourceGraph,
    record: &DeploymentRecord,
    existing: &BTreeMap<ResourceAddr, InventoryItem>,
    old_edges: &BTreeMap<PhysicalKey, BTreeSet<PhysicalKey>>,
    changes: &mut Changes,
    drivers: &DriverRegistry,
    errors: &mut Vec<PlanError>,
) -> Result<Vec<Vec<Cleanup>>, EngineError> {
    let mut roots = BTreeMap::<&PhysicalKey, Vec<&ResourceAddr>>::new();
    let mut old_keys = None;
    for change in changes
        .values()
        .filter(|c| c.action == ChangeAction::Replace)
    {
        let root = &change.addr;
        if drivers.get(root.kind)?.replace_strategy() != ReplaceStrategy::DeleteBeforeCreate {
            continue;
        }
        let Some(root_item) = existing.get(root) else {
            continue;
        };
        let keys = old_keys.get_or_insert_with(|| {
            old_edges
                .keys()
                .map(|key| ((key.0, &key.1), key))
                .collect::<BTreeMap<_, _>>()
        });
        // Every Replace root is Live::Present with its live id in existing, so old_edges holds its key.
        if let Some(&key) = keys.get(&(root.kind, &root_item.id)) {
            // Even a conflicting live observation can have multiple logical
            // roots. Preserve diagnostics for every address in that case.
            roots.entry(key).or_default().push(root);
        }
    }
    let Some(old_keys) = old_keys else {
        return Ok(Vec::new());
    };
    if roots.is_empty() {
        return Ok(Vec::new());
    }

    let mut owners = BTreeMap::<&PhysicalKey, TaskRef<'_>>::new();
    for retirement in record.retiring().values() {
        if let Some(&key) = old_keys.get(&(retirement.addr.kind, &retirement.old.id)) {
            owners.insert(
                key,
                TaskRef {
                    addr: &retirement.addr,
                    item: &retirement.old,
                    prune: None,
                },
            );
        }
    }
    for (addr, item) in existing {
        if let Some(&key) = old_keys.get(&(addr.kind, &item.id)) {
            owners.insert(
                key,
                TaskRef {
                    addr,
                    item,
                    prune: Some(ChangeAction::Delete),
                },
            );
        }
    }
    drop(old_keys);

    let mut reverse = BTreeMap::<&PhysicalKey, Vec<&PhysicalKey>>::new();
    for (key, deps) in old_edges {
        for dep in deps {
            reverse.entry(dep).or_default().push(key);
        }
    }
    let mut to_detach = BTreeSet::new();
    for &key in reachable(roots.keys(), |key| reverse.get(key).into_iter().flatten()) {
        let Some(task) = owners.get(key) else {
            continue;
        };
        let data = task.addr.kind.is_data_kind();
        let retained = task.prune.is_some()
            && (task.item.deletion == DeletionPolicy::Retain
                || graph
                    .node(task.addr)
                    .is_some_and(|node| node.deletion == DeletionPolicy::Retain));
        if !data && !retained {
            to_detach.insert(key);
            continue;
        }

        // Walk back only from actual blockers to enumerate every affected root.
        for ancestor in reachable([key], |id| old_edges.get(id).into_iter().flatten()) {
            for &root in roots.get(ancestor).into_iter().flatten() {
                errors.push(if data {
                    PlanError::DataDependentDetach {
                        addr: root.clone(),
                        dependent: task.addr.clone(),
                    }
                } else {
                    PlanError::RetainedDependentDetach {
                        addr: root.clone(),
                        dependent: task.addr.clone(),
                    }
                });
            }
        }
    }
    drop(reverse);

    if to_detach.is_empty() {
        return Ok(Vec::new());
    }

    for &key in &to_detach {
        if let Some(task) = owners.get(key)
            && task.prune.is_some()
            && graph.nodes().contains_key(task.addr)
            && let Some(change) = changes.get_mut(task.addr)
        {
            change.action = ChangeAction::Replace;
            change.reason = ChangeReason::DependencyChanged;
        }
    }

    // Validate both old detach (including eligible retiring identities) and cleanup ordering
    // before any writes.
    let (keys, entries): (Vec<_>, Vec<_>) = to_detach
        .into_iter()
        .filter_map(|key| owners.get(key).copied().map(|task| (key, task)))
        .unzip();
    let deps = build_deps(&keys, |i| old_edges.get(keys[i]).into_iter().flatten());
    let waves = reverse_waves(&deps, |_| true).ok_or_else(|| {
        EngineError::Graph(GraphError::Cycle(
            entries.iter().map(|task| task.addr.clone()).collect(),
        ))
    })?;
    Ok(waves
        .into_iter()
        .map(|wave| {
            wave.into_iter()
                .map(|idx| entries[idx].to_cleanup())
                .collect()
        })
        .collect())
}

/// Validates and schedules post-apply cleanup waves (retirements, pruned deletes,
/// `CreateBeforeDelete` old identities, and trailing `Orphan` inventory removals).
pub(super) fn cleanup_waves(
    record: &DeploymentRecord,
    existing: &BTreeMap<ResourceAddr, InventoryItem>,
    changes: &Changes,
    detach: &[Vec<Cleanup>],
    drivers: &DriverRegistry,
    errors: &mut Vec<PlanError>,
) -> Result<Vec<Vec<Cleanup>>, EngineError> {
    let detached_keys: BTreeSet<PhysicalKeyRef<'_>> = detach
        .iter()
        .flatten()
        .map(|task| (task.addr.kind, &task.item.id))
        .collect();
    // Physical (kind, ID) keys allow a current pruned resource and one or more old
    // replaced resources at the same logical address to participate in one ordering.
    let mut tasks = BTreeMap::<PhysicalKeyRef<'_>, TaskRef<'_>>::new();
    for retirement in record.retiring().values() {
        let key = (retirement.addr.kind, &retirement.old.id);
        if !detached_keys.contains(&key) {
            tasks.insert(
                key,
                TaskRef {
                    addr: &retirement.addr,
                    item: &retirement.old,
                    prune: None,
                },
            );
        }
    }
    for change in changes.values() {
        let prune = match change.action {
            ChangeAction::Delete | ChangeAction::Orphan => Some(change.action),
            ChangeAction::Replace
                if drivers.get(change.addr.kind)?.replace_strategy()
                    == ReplaceStrategy::CreateBeforeDelete =>
            {
                None
            }
            _ => continue,
        };
        if let Some((addr, item)) = existing.get_key_value(&change.addr) {
            let key = (addr.kind, &item.id);
            if !detached_keys.contains(&key) {
                tasks.insert(key, TaskRef { addr, item, prune });
            }
        }
    }
    drop(detached_keys);
    if tasks.is_empty() {
        return Ok(Vec::new());
    }
    let (keys, entries): (Vec<_>, Vec<_>) = tasks.into_iter().unzip();
    let deps = build_deps(&keys, |i| {
        entries[i]
            .item
            .bindings
            .iter()
            .map(|b| (b.addr.kind, &b.id))
    });
    let cycle = || {
        EngineError::Graph(GraphError::Cycle(
            entries.iter().map(|t| t.addr.clone()).collect(),
        ))
    };
    let mut ordered = reverse_waves(&deps, |_| true).ok_or_else(cycle)?;
    let (mut retiring, mut orphans) = (Vec::new(), Vec::new());
    for (idx, task) in entries.iter().enumerate() {
        match task.prune {
            None => retiring.push(idx),
            Some(ChangeAction::Orphan) => orphans.push(idx),
            _ => {}
        }
    }
    if !orphans.is_empty() {
        if !retiring.is_empty() {
            for_each_upstream_pair(&deps, &ordered, &retiring, &orphans, |si, ti| {
                errors.push(PlanError::RetainedDependentDetach {
                    addr: entries[retiring[si]].addr.clone(),
                    dependent: entries[orphans[ti]].addr.clone(),
                });
            });
        }
        // Keep retained inventory until every delete has succeeded. Removing
        // orphan vertices can change the grouping of the remaining waves.
        ordered = reverse_waves(&deps, |idx| {
            entries[idx].prune != Some(ChangeAction::Orphan)
        })
        .ok_or_else(cycle)?;
    }
    let mut waves: Vec<Vec<Cleanup>> = ordered
        .into_iter()
        .map(|wave| {
            wave.into_iter()
                .map(|idx| entries[idx].to_cleanup())
                .collect()
        })
        .collect();
    if !orphans.is_empty() {
        waves.push(
            orphans
                .into_iter()
                .map(|idx| entries[idx].to_cleanup())
                .collect(),
        );
    }
    Ok(waves)
}
