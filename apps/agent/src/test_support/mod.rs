//! Shared live Agent fixtures for lifecycle, replication and gateway tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

pub mod outbox_fixture;
pub mod replicated_pair;

/// Initialize the storage images `cfg` names, as an operator does before a start.
pub fn create_storage_images(cfg: &crate::AgentConfig, capacity: u64) -> model::Result<()> {
    let profile = volume::StoreRuntimeProfile::from_limits(&Default::default());
    let config = cfg
        .storage
        .build_microstore_config(Default::default(), profile);
    let disks = cfg.storage.resolve_microstore_disks(&cfg.datasets.devices);
    pool::microstore::create_missing_images(&config, &disks, capacity)
}
