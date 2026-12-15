//! Read-only live resource observation, ownership checks, and retained-binding verification.

use crate::engine::driver::DriverRegistry;
use crate::engine::error::{DriverError, EngineError, PlanError};
use crate::engine::graph::ResourceGraph;
use crate::engine::state::{DeploymentRecord, InventoryItem, binding_names};
use crate::engine::types::{DeletionPolicy, Digest, Live, ResourceAddr, ResourceNode};
use futures_util::stream::{self, StreamExt};
use std::borrow::Cow;
use std::collections::BTreeMap;

/// Observed live resource state reconciled against prior deployment inventory.
pub(super) struct ObservedState {
    pub(super) prepared: BTreeMap<ResourceAddr, ResourceNode>,
    pub(super) existing: BTreeMap<ResourceAddr, InventoryItem>,
    pub(super) observations: BTreeMap<ResourceAddr, Live>,
}

/// Probes desired graph nodes and deleted-policy pruned inventory items concurrently.
///
/// Retained inventory-only nodes require no driver here; their recorded dependencies are
/// conservatively preserved until [`verify_retained_bindings`] confirms them when needed.
pub(super) async fn observe_initial(
    graph: &ResourceGraph,
    record: &DeploymentRecord,
    drivers: &DriverRegistry,
    fence: Option<&dyn crate::engine::MutationFence>,
    concurrency: usize,
    errors: &mut Vec<PlanError>,
) -> Result<ObservedState, EngineError> {
    let mut prepared = BTreeMap::new();
    let mut observations = BTreeMap::new();
    // Keep unobserved retained candidates. Desired entries are
    // materialized once, only when the driver confirms their presence.
    let mut existing: BTreeMap<_, _> = record
        .inventory()
        .iter()
        .filter(|(addr, item)| {
            item.deletion == DeletionPolicy::Retain && !graph.nodes().contains_key(*addr)
        })
        .map(|(addr, item)| (addr.clone(), item.clone()))
        .collect();

    let mut described = probes(
        graph,
        record,
        drivers,
        fence,
        concurrency,
        DeletionPolicy::Delete,
    );

    while let Some(result) = described.next().await {
        let (node, item, live, desired, reviewed) = result?;
        if let Live::Present { id, .. } = &live {
            let owned = item.filter(|i| i.id == *id);
            let metadata = owned.cloned().unwrap_or_else(|| InventoryItem {
                context: Default::default(),
                adopted: true,
                id: id.clone(),
                digest: Digest::default(),
                physical: node.physical.clone(),
                deletion: node.deletion,
                // Unowned live candidates must derive old detach edges strictly from observed
                // live bindings, never from future desired dependencies.
                deps: Vec::new(),
                bindings: Vec::new(),
            });
            if desired && owned.is_none() && !node.adopt {
                errors.push(PlanError::NotOwned {
                    addr: node.addr.clone(),
                    physical: node.physical.clone(),
                    existing_id: id.clone(),
                });
            } else if desired
                && metadata.adopted
                && let Err(error) = drivers.get(node.addr.kind)?.validate_adoption(&node)
            {
                errors.push(error);
            }
            existing.insert(node.addr.clone(), metadata);
            // A rename must not overwrite a separately existing resource at the incoming name.
            if desired
                && let Some(old) = owned
                && old.physical != node.physical
                && let Live::Present { id: other, .. } = drivers
                    .get(node.addr.kind)?
                    .describe(
                        &node,
                        None,
                        &mut crate::engine::Review {
                            fence,
                            ..Default::default()
                        },
                    )
                    .await
                    .map_err(|source| EngineError::Driver {
                        addr: node.addr.clone(),
                        source,
                    })?
                && other != *id
            {
                errors.push(PlanError::NotOwned {
                    addr: node.addr.clone(),
                    physical: node.physical.clone(),
                    existing_id: other,
                });
            }
        } else if !desired && let Some(item) = item {
            // An absent prune still needs an inventory removal.
            existing.insert(node.addr.clone(), item.clone());
        }
        if let Some(reviewed) = reviewed {
            if !desired && let Some(item) = existing.get_mut(&node.addr) {
                item.context = reviewed.desired["publication"].clone();
            }
            prepared.insert(node.addr.clone(), reviewed);
        }
        observations.insert(node.addr.clone(), live);
    }

    let mut observed = ObservedState {
        prepared,
        existing,
        observations,
    };
    observed.resolve_bindings();
    Ok(observed)
}

impl ObservedState {
    fn resolve_bindings(&mut self) {
        let names = binding_names(&self.existing);
        for live in self.observations.values_mut() {
            live.normalize_bindings(&names);
        }
        for (addr, live) in &self.observations {
            if let Some(item) = self.existing.get_mut(addr) {
                match live {
                    Live::Present { bindings, .. } => item.bindings.clone_from(bindings),
                    Live::Absent if item.deletion == DeletionPolicy::Retain => {
                        item.bindings.clear()
                    }
                    Live::Absent => {}
                }
            }
        }
    }
}

/// Probes removed `Retain`-policy inventory items live before detach/cleanup safety checks.
///
/// Retained inventory-only nodes can affect replacement or retirement safety if their live
/// bindings drifted back to a retiring or replaced physical ID. Fails closed if live state
/// cannot be established.
pub(super) async fn verify_retained_bindings(
    graph: &ResourceGraph,
    record: &DeploymentRecord,
    drivers: &DriverRegistry,
    fence: Option<&dyn crate::engine::MutationFence>,
    concurrency: usize,
    observed: &mut ObservedState,
) -> Result<(), EngineError> {
    let mut retained_described = probes(
        graph,
        record,
        drivers,
        fence,
        concurrency,
        DeletionPolicy::Retain,
    );
    while let Some(result) = retained_described.next().await {
        let (node, _, live, _, _) = result?;
        observed.observations.insert(node.into_owned().addr, live);
    }
    observed.resolve_bindings();
    Ok(())
}

type Observation<'a> = (
    Cow<'a, ResourceNode>,
    Option<&'a InventoryItem>,
    Live,
    bool,
    Option<ResourceNode>,
);

fn probes<'a>(
    graph: &'a ResourceGraph,
    record: &'a DeploymentRecord,
    drivers: &'a DriverRegistry,
    fence: Option<&'a dyn crate::engine::MutationFence>,
    concurrency: usize,
    policy: DeletionPolicy,
) -> impl futures_util::Stream<Item = Result<Observation<'a>, EngineError>> + Send + Unpin + 'a {
    // Desired nodes participate only in initial observation. The second
    // pass verifies retained inventory that may block physical cleanup.
    let desired = (policy == DeletionPolicy::Delete)
        .then(|| graph.nodes().values())
        .into_iter()
        .flatten()
        .map(move |node| {
            (
                Cow::Borrowed(node),
                record.inventory().get(&node.addr),
                true,
            )
        });
    let pruned = record
        .inventory()
        .iter()
        .filter(move |(addr, item)| !graph.nodes().contains_key(*addr) && item.deletion == policy)
        .map(|(addr, item)| (Cow::Owned(item.probe(addr.clone())), Some(item), false));
    stream::iter(
        desired
            .chain(pruned)
            .map(move |(node, item, desired)| async move {
                let mut review = crate::engine::Review {
                    fence,
                    record: Some(record),
                    prepared: None,
                };
                let live = observe(&node, item, desired, drivers, &mut review).await?;
                Ok((node, item, live, desired, review.prepared))
            }),
    )
    .buffer_unordered(concurrency.max(1))
}

async fn observe(
    node: &ResourceNode,
    item: Option<&InventoryItem>,
    desired: bool,
    drivers: &DriverRegistry,
    review: &mut crate::engine::Review<'_>,
) -> Result<Live, EngineError> {
    let driver = drivers.get(node.addr.kind)?;
    // Exact probes address the stored physical name even across a rename.
    let mut describe = async |node: &ResourceNode, id: Option<&crate::engine::PhysicalId>| {
        driver
            .describe(node, id, review)
            .await
            .map_err(|source| EngineError::Driver {
                addr: node.addr.clone(),
                source,
            })
    };
    if let Some(item) = item {
        let previous;
        let exact = if node.physical == item.physical {
            node
        } else {
            previous = item.probe(node.addr.clone());
            &previous
        };
        match describe(exact, Some(&item.id)).await? {
            Live::Present { id, .. } if id != item.id => {
                return Err(EngineError::Driver {
                    addr: node.addr.clone(),
                    source: DriverError::failed("exact identity lookup returned a different ID"),
                });
            }
            live @ Live::Present { .. } => return Ok(live),
            Live::Absent if !desired => return Ok(Live::Absent),
            Live::Absent => {}
        }
    }
    describe(node, None).await
}
