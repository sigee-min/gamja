//! Unique physical ownership validation and desired/pruned change classification.

use crate::engine::driver::DriverRegistry;
use crate::engine::error::{EngineError, PlanError};
use crate::engine::graph::ResourceGraph;
use crate::engine::state::{DeploymentRecord, InventoryItem};
use crate::engine::types::{
    Change, ChangeAction, ChangeReason, DeletionPolicy, DependencyBinding, FieldDiff, Live,
    ResourceAddr,
};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

pub(super) type Changes = BTreeMap<ResourceAddr, Change>;

/// Ensures no two distinct logical addresses claim the same `(kind, physical_id)` or
/// `(kind, physical_name)` across inventory, observed live items, retiring items, and desired nodes.
pub(super) fn validate_unique_ownership(
    graph: &ResourceGraph,
    record: &DeploymentRecord,
    existing: &BTreeMap<ResourceAddr, InventoryItem>,
    errors: &mut Vec<PlanError>,
) {
    fn claim<'a, K: Ord>(
        claims: &mut BTreeMap<K, &'a ResourceAddr>,
        key: K,
        addr: &'a ResourceAddr,
        errors: &mut Vec<PlanError>,
    ) {
        match claims.entry(key) {
            Entry::Occupied(entry) => {
                let other = *entry.get();
                if other != addr {
                    errors.push(PlanError::PhysicalConflict {
                        addr: addr.clone(),
                        other: other.clone(),
                    });
                }
            }
            Entry::Vacant(entry) => {
                entry.insert(addr);
            }
        }
    }
    let mut ids = BTreeMap::new();
    let mut names = BTreeMap::new();
    for (addr, item) in record
        .inventory()
        .iter()
        .chain(existing)
        .chain(record.retiring().values().map(|r| (&r.addr, &r.old)))
    {
        claim(&mut ids, (addr.kind, &item.id), addr, errors);
        claim(&mut names, (addr.kind, &item.physical), addr, errors);
    }
    for node in graph.nodes().values() {
        claim(
            &mut names,
            (node.addr.kind, &node.physical),
            &node.addr,
            errors,
        );
    }
}

/// Classifies all desired graph nodes in topological order and removed inventory items
/// into [`Change`] entries.
pub(super) fn classify(
    graph: &ResourceGraph,
    record: &DeploymentRecord,
    existing: &BTreeMap<ResourceAddr, InventoryItem>,
    observations: &BTreeMap<ResourceAddr, Live>,
    drivers: &DriverRegistry,
    errors: &mut Vec<PlanError>,
) -> Result<Changes, EngineError> {
    let mut changes = Changes::new();

    let mut changing_ids = BTreeSet::new();
    for level in graph.levels() {
        for addr in level {
            let node = &graph.nodes()[addr];
            let driver = drivers.get(addr.kind)?;
            let inv = record.inventory().get(addr);
            let (action, reason, diff) = match &observations[addr] {
                Live::Absent => (
                    ChangeAction::Create,
                    if inv.is_some() {
                        ChangeReason::DriftedDeleted
                    } else {
                        ChangeReason::Missing
                    },
                    FieldDiff::empty(),
                ),
                Live::Present {
                    id,
                    observed,
                    bindings,
                    ..
                } => {
                    let diff = FieldDiff::from_changes(driver.diff(node, observed).changes);
                    let owned = inv.is_some_and(|i| i.id == *id);
                    let physical_changed = owned && existing[addr].physical != node.physical;
                    let expected_bindings: Vec<_> = node
                        .deps
                        .iter()
                        .filter_map(|dep| {
                            existing.get(dep).map(|item| DependencyBinding {
                                addr: dep.clone(),
                                id: item.id.clone(),
                            })
                        })
                        .collect();
                    let binding_changed = *bindings != expected_bindings
                        || node.deps.iter().any(|d| changing_ids.contains(d));
                    let immutable_binding =
                        binding_changed && driver.binding_change_requires_replacement(node);
                    if diff.has_immutable() || physical_changed || immutable_binding {
                        if addr.kind.is_data_kind() {
                            let mut fields = diff.immutable_paths();
                            if physical_changed {
                                fields.push("/physical".to_owned());
                            }
                            if immutable_binding {
                                fields.push("/dependencies".to_owned());
                            }
                            errors.push(PlanError::ImmutableChange {
                                addr: addr.clone(),
                                fields,
                            });
                        }
                        (
                            ChangeAction::Replace,
                            ChangeReason::ImmutableFieldChanged,
                            diff,
                        )
                    } else if !owned {
                        (ChangeAction::Adopt, ChangeReason::Adopted, diff)
                    } else if binding_changed {
                        (ChangeAction::Update, ChangeReason::DependencyChanged, diff)
                    } else if diff.is_empty() {
                        (ChangeAction::NoOp, ChangeReason::InSync, diff)
                    } else {
                        (ChangeAction::Update, ChangeReason::FieldChanged, diff)
                    }
                }
            };
            if matches!(action, ChangeAction::Create | ChangeAction::Replace) {
                changing_ids.insert(addr.clone());
            }
            changes.insert(
                addr.clone(),
                Change {
                    addr: addr.clone(),
                    physical: node.physical.clone(),
                    action,
                    reason,
                    fields: diff.changes.into(),
                },
            );
        }
    }

    for (addr, item) in record.inventory() {
        if !graph.nodes().contains_key(addr) {
            let (action, reason) = match item.deletion {
                // A confirmed absence needs only an inventory removal. There
                // is no live revision against which to issue a delete.
                DeletionPolicy::Delete if matches!(observations.get(addr), Some(Live::Absent)) => {
                    (ChangeAction::Orphan, ChangeReason::DriftedDeleted)
                }
                DeletionPolicy::Delete => (ChangeAction::Delete, ChangeReason::Pruned),
                DeletionPolicy::Retain => (ChangeAction::Orphan, ChangeReason::Retained),
            };
            changes.insert(
                addr.clone(),
                Change {
                    addr: addr.clone(),
                    physical: item.physical.clone(),
                    action,
                    reason,
                    fields: Default::default(),
                },
            );
        }
    }

    Ok(changes)
}
