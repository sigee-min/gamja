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

use crate::{lifecycle::ApprovalWorkers, runtime::microstore_routing::MicroStoreTableRouter};
use pool::MicroStoreRouter;
use std::sync::Arc;

pub fn open_k4_tables(
    root: &std::path::Path,
) -> model::Result<(
    ApprovalWorkers,
    Arc<MicroStoreRouter>,
    Arc<MicroStoreTableRouter>,
)> {
    use placement::MediaClass;
    use pool::{DiskSpec, MicroStoreConfig};
    let fabric = Arc::new(replication::slab::SlabFabric::open_embedded_image(
        root.join("slabs.img"),
        volume::block_container::MIN_CONTAINER_CAPACITY,
        None,
    )?);
    let disks: Vec<DiskSpec> = (0..4)
        .map(|i| DiskSpec {
            disk_id: format!("disk-{i}"),
            control_path: root.join(format!("disk-{i}")),
            devices: Vec::new(),
            media_class: MediaClass::Nvme,
            shards_override: Some(1),
        })
        .collect();
    pool::microstore::create_missing_images(&Default::default(), &disks, 16 << 20)?;
    let router = Arc::new(MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        disks,
        Some(fabric.clone()),
    )?);
    assert_eq!(router.shards().len(), 4);
    let workers = ApprovalWorkers::start(
        &router
            .shards()
            .iter()
            .map(|s| (s.owner.as_ref(), 1))
            .collect::<Vec<_>>(),
    )?;
    let table_router = Arc::new(MicroStoreTableRouter::new(
        Arc::clone(&router),
        Default::default(),
        fabric,
        None,
    ));
    Ok((workers, router, table_router))
}
