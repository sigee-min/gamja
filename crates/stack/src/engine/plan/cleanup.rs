//! Detach dependency-closure validation and reverse-ordered cleanup wave scheduling.

use super::classify::Changes;
use crate::engine::driver::DriverRegistry;
use crate::engine::error::{EngineError, GraphError, PlanError};
use crate::engine::graph::{
    PhysicalKey, ResourceGraph, for_each_upstream_pair, reachable, reverse_edges, reverse_waves,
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

struct DetachCandidate<'a> {
    addr: &'a ResourceAddr,
    item: &'a InventoryItem,
    prune: Option<ChangeAction>,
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

    let mut owners = BTreeMap::<&PhysicalKey, DetachCandidate<'_>>::new();
    for retirement in record.retiring().values() {
        if let Some(&key) = old_keys.get(&(retirement.addr.kind, &retirement.old.id)) {
            owners.insert(
                key,
                DetachCandidate {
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
                DetachCandidate {
                    addr,
                    item,
                    prune: Some(ChangeAction::Delete),
                },
            );
        }
    }
    drop(old_keys);

    let mut ref_edges: BTreeMap<&PhysicalKey, BTreeSet<&PhysicalKey>> = old_edges
        .iter()
        .map(|(key, deps)| (key, deps.iter().collect()))
        .collect();
    let reverse = reverse_edges(&ref_edges);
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
    ref_edges.retain(|key, _| to_detach.contains(key));
    let waves = reverse_waves(&ref_edges).ok_or_else(|| {
        let cycle_addrs = ref_edges
            .keys()
            .filter_map(|key| owners.get(key).map(|task| task.addr.clone()))
            .collect();
        EngineError::Graph(GraphError::Cycle(cycle_addrs))
    })?;
    Ok(waves
        .into_iter()
        .map(|wave| {
            wave.into_iter()
                .filter_map(|key| {
                    owners.get(key).map(|task| Cleanup {
                        addr: task.addr.clone(),
                        item: task.item.clone(),
                        prune: task.prune,
                    })
                })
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
    let detached_keys: BTreeSet<PhysicalKey> = detach
        .iter()
        .flatten()
        .map(|task| (task.addr.kind, task.item.id.clone()))
        .collect();
    // Physical (kind, ID) keys allow a current pruned resource and one or more old
    // replaced resources at the same logical address to participate in one ordering.
    let mut tasks = BTreeMap::new();
    for retirement in record.retiring().values() {
        let key = (retirement.addr.kind, retirement.old.id.clone());
        if detached_keys.contains(&key) {
            continue;
        }
        tasks.insert(
            key,
            Cleanup {
                addr: retirement.addr.clone(),
                item: retirement.old.clone(),
                prune: None,
            },
        );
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
        if let Some(item) = existing.get(&change.addr) {
            let key = (change.addr.kind, item.id.clone());
            if detached_keys.contains(&key) {
                continue;
            }
            tasks.insert(
                key,
                Cleanup {
                    addr: change.addr.clone(),
                    item: item.clone(),
                    prune,
                },
            );
        }
    }
    let edges: BTreeMap<_, BTreeSet<_>> = tasks
        .iter()
        .map(|(key, task)| {
            let deps = task
                .item
                .bindings
                .iter()
                .map(|b| (b.addr.kind, b.id.clone()))
                .collect();
            (key.clone(), deps)
        })
        .collect();
    let cycle = || {
        EngineError::Graph(GraphError::Cycle(
            tasks.values().map(|t| t.addr.clone()).collect(),
        ))
    };
    let mut ordered = reverse_waves(&edges).ok_or_else(cycle)?;
    let (mut retiring, mut orphans) = (Vec::new(), Vec::new());
    for (key, task) in &tasks {
        match task.prune {
            None => retiring.push((key, &task.addr)),
            Some(ChangeAction::Orphan) => orphans.push((key, &task.addr)),
            _ => {}
        }
    }
    if !orphans.is_empty() {
        if !retiring.is_empty() {
            let src_keys: Vec<_> = retiring.iter().map(|&(k, _)| k).collect();
            let tgt_keys: Vec<_> = orphans.iter().map(|&(k, _)| k).collect();
            for_each_upstream_pair(&edges, &ordered, &src_keys, &tgt_keys, |si, ti| {
                errors.push(PlanError::RetainedDependentDetach {
                    addr: retiring[si].1.clone(),
                    dependent: orphans[ti].1.clone(),
                });
            });
        }
        // Keep retained inventory until every delete has succeeded. Removing
        // orphan vertices can change the grouping of the remaining waves.
        let delete_edges = edges
            .into_iter()
            .filter(|(key, _)| tasks[key].prune != Some(ChangeAction::Orphan))
            .collect();
        ordered = reverse_waves(&delete_edges).ok_or_else(cycle)?;
    }
    let mut waves: Vec<Vec<Cleanup>> = ordered
        .into_iter()
        .map(|wave| {
            wave.into_iter()
                .filter_map(|key| tasks.remove(&key))
                .collect()
        })
        .collect();
    let orphans: Vec<Cleanup> = tasks.into_values().collect();
    if !orphans.is_empty() {
        waves.push(orphans);
    }
    Ok(waves)
}
