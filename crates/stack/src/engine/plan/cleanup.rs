//! Detach dependency-closure validation and reverse-ordered cleanup wave scheduling.

use super::classify::Changes;
use crate::engine::driver::DriverRegistry;
use crate::engine::error::{EngineError, GraphError, PlanError};
use crate::engine::graph::{
    Deps, PhysicalKeyRef, ResourceGraph, build_deps, for_each_upstream_pair, old_dependency_edges,
    reachable, reverse_waves,
};
use crate::engine::state::{DeploymentRecord, InventoryItem};
use crate::engine::types::{
    ChangeAction, ChangeReason, DeletionPolicy, Live, ReplaceStrategy, ResourceAddr,
};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) struct Cleanup {
    pub(crate) addr: ResourceAddr,
    pub(crate) item: InventoryItem,
    /// None denotes an old physical identity, not the current logical inventory item.
    pub(crate) prune: Option<ChangeAction>,
    pub(crate) pending: Option<crate::engine::Pending>,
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
            pending: None,
        }
    }
}

fn retirement_tasks(
    record: &DeploymentRecord,
) -> impl Iterator<Item = (PhysicalKeyRef<'_>, TaskRef<'_>)> {
    record.retiring().values().map(|row| {
        (
            (row.addr.kind, &row.old.id),
            TaskRef {
                addr: &row.addr,
                item: &row.old,
                prune: None,
            },
        )
    })
}

/// Validates and schedules the reverse-dependency detach waves required before any
/// `DeleteBeforeCreate` replacement begins.
pub(super) fn validate_detach(
    graph: &ResourceGraph,
    record: &DeploymentRecord,
    existing: &BTreeMap<ResourceAddr, InventoryItem>,
    observations: &BTreeMap<ResourceAddr, Live>,
    changes: &mut Changes,
    drivers: &DriverRegistry,
    errors: &mut Vec<PlanError>,
) -> Result<Vec<Vec<Cleanup>>, EngineError> {
    let mut roots = BTreeMap::<PhysicalKeyRef<'_>, Vec<&ResourceAddr>>::new();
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
        if matches!(observations.get(root), Some(Live::Absent)) {
            continue;
        }
        // Even a conflicting live observation can have multiple logical
        // roots. Preserve diagnostics for every address in that case.
        roots
            .entry((root.kind, &root_item.id))
            .or_default()
            .push(root);
    }
    if roots.is_empty() {
        return Ok(Vec::new());
    }

    let old_edges = old_dependency_edges(existing, record.retiring().values(), observations);
    let mut owners: BTreeMap<_, _> = retirement_tasks(record).collect();
    for (addr, item) in existing {
        let key = (addr.kind, &item.id);
        if old_edges.contains_key(&key) {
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

    let mut reverse = BTreeMap::<PhysicalKeyRef<'_>, Vec<PhysicalKeyRef<'_>>>::new();
    for (&key, deps) in &old_edges {
        for &dep in deps {
            reverse.entry(dep).or_default().push(key);
        }
    }
    let mut keys = Vec::new();
    let mut entries = Vec::new();
    for key in reachable(
        roots.keys(),
        |key| roots.contains_key(key),
        |key| reverse.get(key).into_iter().flatten(),
    ) {
        let Some(task) = owners.get(key) else {
            continue;
        };
        let data = task.addr.kind.is_data_kind();
        let retained = task.addr.kind == crate::engine::ResourceKind::AutoIndex
            || task.prune.is_some()
                && (task.item.deletion == DeletionPolicy::Retain
                    || graph
                        .node(task.addr)
                        .is_some_and(|node| node.deletion == DeletionPolicy::Retain));
        if !data && !retained {
            keys.push(*key);
            entries.push(*task);
            continue;
        }

        // Walk back only from actual blockers to enumerate every affected root.
        for ancestor in reachable(
            [key],
            |id| id == key,
            |id| old_edges.get(id).into_iter().flatten(),
        ) {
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
    drop(roots);

    if entries.is_empty() {
        return Ok(Vec::new());
    }

    drop(owners);
    for task in &entries {
        if task.prune.is_some()
            && graph.nodes().contains_key(task.addr)
            && let Some(change) = changes.get_mut(task.addr)
        {
            change.action = ChangeAction::Replace;
            change.reason = ChangeReason::DependencyChanged;
        }
    }

    let deps = build_deps(&keys, |i| {
        old_edges.get(&keys[i]).into_iter().flatten().copied()
    });
    drop(old_edges);
    schedule_cleanup(&entries, deps, errors)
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
    let mut tasks: BTreeMap<_, _> = retirement_tasks(record)
        .filter(|(key, _)| !detached_keys.contains(key))
        .collect();
    for change in changes.values() {
        let prune = match change.action {
            ChangeAction::Delete | ChangeAction::DisableRetain | ChangeAction::Orphan => {
                Some(change.action)
            }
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
    schedule_cleanup(&entries, deps, errors)
}

fn schedule_cleanup(
    entries: &[TaskRef<'_>],
    deps: Deps,
    errors: &mut Vec<PlanError>,
) -> Result<Vec<Vec<Cleanup>>, EngineError> {
    let cycle = || {
        EngineError::Graph(GraphError::Cycle(
            entries.iter().map(|t| t.addr.clone()).collect(),
        ))
    };
    let mut ordered = reverse_waves(&deps, |_| true).ok_or_else(cycle)?;
    let indices = |prune| {
        entries
            .iter()
            .enumerate()
            .filter_map(move |(i, task)| (task.prune == prune).then_some(i))
    };
    let orphans: Vec<_> = indices(Some(ChangeAction::Orphan)).collect();
    if !orphans.is_empty() {
        let retiring: Vec<_> = indices(None).collect();
        if !retiring.is_empty() {
            for_each_upstream_pair(&deps, &ordered.0, &retiring, &orphans, |si, ti| {
                errors.push(PlanError::RetainedDependentDetach {
                    addr: entries[retiring[si]].addr.clone(),
                    dependent: entries[orphans[ti]].addr.clone(),
                });
            });
        }
        // Release the full order and retiring list before allocating the filtered pass.
        drop(ordered);
        drop(retiring);
        // Keep retained inventory until every delete has succeeded. Removing
        // orphan vertices can change the grouping of the remaining waves.
        ordered = reverse_waves(&deps, |idx| {
            entries[idx].prune != Some(ChangeAction::Orphan)
        })
        .ok_or_else(cycle)?;
    }
    // Release adjacency lists before materializing owned cleanup tasks.
    drop(deps);
    let (order, ends) = ordered;
    let materialize = |indices: &[usize]| {
        indices
            .iter()
            .map(|&idx| entries[idx].to_cleanup())
            .collect()
    };
    let mut waves = Vec::with_capacity(ends.len() + usize::from(!orphans.is_empty()));
    let mut start = 0;
    for end in ends {
        waves.push(materialize(&order[start..end]));
        start = end;
    }
    if !orphans.is_empty() {
        waves.push(materialize(&orphans));
    }
    Ok(waves)
}
