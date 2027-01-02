//! Resolve administrative selectors and retain in-flight stripe reservations.
use super::Target;
use model::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn stores(
    pools: &[Target],
    by_pool: &BTreeMap<&str, usize>,
    by_node: &BTreeMap<&str, usize>,
    nodes: &BTreeSet<String>,
    stores: &BTreeSet<String>,
) -> Result<Vec<bool>> {
    if nodes.len() > super::MAX_POOLS
        || stores.len() > super::MAX_POOLS
        || nodes
            .iter()
            .any(|node| !by_node.contains_key(node.as_str()))
        || stores
            .iter()
            .any(|store| !by_pool.contains_key(store.as_str()))
    {
        return Err(Error::InvalidArgument(
            "placement selector names a node or Store outside the inventory".into(),
        ));
    }
    Ok(pools
        .iter()
        .map(|pool| nodes.contains(&pool.node) || stores.contains(&pool.pool))
        .collect())
}

pub(super) fn allows_store_move(source: &Target, target: &Target) -> bool {
    let source_devices = &source.backing_devices;
    let target_devices = &target.backing_devices;
    !source_devices.is_empty()
        && !target_devices.is_empty()
        && !source_devices
            .iter()
            .any(|device| target_devices.contains(device))
}

#[derive(Default)]
pub(super) struct StripeReservations<'a> {
    nodes: BTreeMap<&'a str, usize>,
    devices: BTreeMap<&'a str, usize>,
}

impl<'a> StripeReservations<'a> {
    pub(super) fn reserve(&mut self, owner: &'a Target) {
        *self.nodes.entry(&owner.node).or_default() += 1;
        for device in &owner.backing_devices {
            *self.devices.entry(device).or_default() += 1;
        }
    }

    pub(super) fn allows(
        &self,
        target: &Target,
        source: Option<&Target>,
        store_scoped: bool,
    ) -> bool {
        // Keep the node constraint for node-scoped moves. The Store-scoped
        // candidate has already been checked against the source device declaration.
        let same_node = source.is_some_and(|source| source.node == target.node);
        if same_node && !store_scoped {
            return false;
        }
        self.nodes.get(target.node.as_str()).copied().unwrap_or(0) <= usize::from(same_node)
            && target.backing_devices.iter().all(|device| {
                let same_device = !store_scoped
                    && source.is_some_and(|source| source.backing_devices.contains(device));
                self.devices.get(device.as_str()).copied().unwrap_or(0) <= usize::from(same_device)
            })
    }
}
