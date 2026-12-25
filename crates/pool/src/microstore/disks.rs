//! Disk validation and live micro-store topology expansion.

use super::{
    DiskSpec, MicroStoreRouter, MicroStoreShard, claim_disks, provision::open_disk_shards, routing,
};
use model::{Error, Result};
use std::{
    collections::BTreeSet,
    sync::{Arc, MutexGuard, atomic::Ordering},
};

const MAX_DISK_ID_BYTES: usize = 128;
pub(super) const DUPLICATE_DISK_ID: &str = "duplicate disk_id in storage configuration";

impl MicroStoreRouter {
    fn lock_disks(&self) -> Result<MutexGuard<'_, BTreeSet<String>>> {
        self.registered_disks
            .lock()
            .map_err(|_| Error::OutcomeUnknown("micro-store disk registry lock poisoned".into()))
    }

    /// Dynamically attach a new physical disk live without shutting down or blocking existing shards.
    pub fn add_disk(&self, disk: DiskSpec) -> Result<Vec<u32>> {
        self.add_disk_prepared(disk, |_| Ok(()))
    }

    /// Prepare node services for the new shard indices before making those shards routable.
    pub fn add_disk_prepared(
        &self,
        disk: DiskSpec,
        prepare: impl FnOnce(std::ops::Range<usize>) -> Result<()>,
    ) -> Result<Vec<u32>> {
        validate_disks(std::slice::from_ref(&disk))?;
        let _add_guard = self
            .add_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("micro-store add_disk lock poisoned".into()))?;

        if self.lock_disks()?.contains(&disk.disk_id) {
            return Err(Error::Conflict(
                format!(
                    "disk '{}' is already registered in MicroStoreRouter",
                    disk.disk_id
                )
                .into(),
            ));
        }

        let mut candidate_next_id = self.next_shard_id.load(Ordering::Acquire);
        let disk_id = disk.disk_id.clone();
        let mut new_shards = Vec::new();
        for claimed in claim_disks(&self.config, std::slice::from_ref(&disk), None)? {
            new_shards.extend(open_disk_shards(
                &self.config,
                claimed,
                self.shared_fabric.as_ref(),
                &self.memory_budget,
                &mut candidate_next_id,
            )?);
        }
        let new_shards: Vec<Arc<MicroStoreShard>> = new_shards.into_iter().map(Arc::new).collect();
        if let Some(writer) = self.primary_shard().runtime().branch_writer.get() {
            for shard in &new_shards {
                shard
                    .runtime()
                    .branch_writer
                    .set(writer.clone())
                    .map_err(|_| Error::conflict("branch writer already mounted"))?;
            }
        }
        if let Some(lookup) = self.s3_event_subscribers.get() {
            for shard in &new_shards {
                shard.attach_s3_event_subscribers(Arc::clone(lookup));
            }
        }
        let added_ids: Vec<u32> = new_shards.iter().map(|s| s.shard_id).collect();
        let primary_rt = self.primary_shard().owner.runtime().clone();
        if let Some(coord) = primary_rt.quorum() {
            for shard in &new_shards {
                shard.owner.runtime().attach_quorum(Arc::clone(&coord))?;
            }
        } else if primary_rt.is_follower() {
            for shard in &new_shards {
                shard.owner.runtime().set_follower_mode();
            }
        }

        // Publishing a shard opened from an existing store exposes its durable WORM locks: order it
        // against retention-gated deletes like a seal (`add_lock -> retention fence -> route_lock`)
        // so no delete approves on a lock view read before the shard became mounted.
        let _retention = crate::backup::worm::retention_change();
        // Serialize topology expansion with concurrent route pinning (`add_lock -> route_lock`),
        // backfill-pinning any pre-existing shard data durably on each owning shard before exposing
        // new shards.
        let _route_guard = self.lock_routes()?;
        let current = self.topology.load();
        let discovered = routing::discover_unpinned_routes(&current)?;
        routing::persist_shard_identities(&new_shards)?;
        routing::persist_discovered_routes(&current, &discovered)?;

        let mut updated = (**current).clone();
        updated.dataset_routes.extend(discovered.datasets);
        updated.key_routes.extend(discovered.keys);
        let first = updated.shards.len();
        updated.shards.extend(new_shards);
        // Rebuild the sorted ID index so every new routing candidate is also
        // resolvable by its durable pin in the same published snapshot.
        let updated = routing::RouterTopology::new(
            updated.shards,
            updated.dataset_routes,
            updated.key_routes,
        );
        let mut disks = self.lock_disks()?;
        prepare(first..updated.shards.len())?;

        disks.insert(disk_id);
        self.topology.store(Arc::new(updated));
        self.next_shard_id
            .store(candidate_next_id, Ordering::Release);

        Ok(added_ids)
    }
}

fn validate_disk_id(disk_id: &str) -> Result<()> {
    if disk_id.is_empty()
        || disk_id.len() > MAX_DISK_ID_BYTES
        || disk_id == "."
        || disk_id == ".."
        || !disk_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument(
            "invalid MicroStore DiskSpec disk_id".into(),
        ));
    }
    Ok(())
}

/// Every spec is well formed and no disk ID is configured twice.
pub(super) fn validate_disks(disks: &[DiskSpec]) -> Result<()> {
    let mut seen = BTreeSet::new();
    for disk in disks {
        validate_disk_id(&disk.disk_id)?;
        if disk.control_path.as_os_str().is_empty() {
            return Err(Error::InvalidArgument(
                "MicroStore DiskSpec control_path must not be empty".into(),
            ));
        }
        if !seen.insert(disk.disk_id.as_str()) {
            return Err(Error::InvalidArgument(DUPLICATE_DISK_ID.into()));
        }
    }
    Ok(())
}
