mod failover;

use super::{SagaFaultAction, SagaFaultPoint, StackBranchDeps, StackBranchService};
use crate::{
    catalog::{Catalog, MicroStoreBranchRouter},
    runtime::microstore_routing::MicroStoreTableRouter,
    table_runtime::TableRuntimeConfig,
};
use contracts::{
    branch::AsOfPoint,
    branch_cow::{
        BRANCH_ANCHOR_PREFIX, BRANCH_HIST_PREFIX, BRANCH_META_PREFIX, BRANCH_OVERLAY_PREFIX,
        BRANCH_STATE_PREFIX,
    },
    branch_stack::{
        CreateStackReq, MemberService, MemberSpec, STACK_SAGA_LEASE_MS, StackAuthContext,
        StackBranchError, StackBranchPort, StackState,
    },
    containers::{Create as CreateContainer, Directory, Kind as ContainerKind, UploadActivity},
    slab::SlabPort,
};
use model::{DatasetId, Result, time::Clock};
use placement::MediaClass;
use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter};
use std::{
    collections::BTreeSet,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

struct NoUploads;
impl UploadActivity for NoUploads {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

struct FakeClock(AtomicU64);
impl FakeClock {
    fn new(start_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(start_ms)))
    }
    fn advance(&self, delta_ms: u64) -> u64 {
        self.0.fetch_add(delta_ms, Ordering::SeqCst) + delta_ms
    }
}
impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn now_secs(&self) -> u64 {
        self.now_ms() / 1000
    }
}

pub(in crate::catalog) struct K4Fixture {
    _workers: crate::lifecycle::ApprovalWorkers,
    table_router: Arc<MicroStoreTableRouter>,
    _dir: tempfile::TempDir,
}

impl K4Fixture {
    pub(in crate::catalog) fn tables(&self) -> Arc<MicroStoreTableRouter> {
        self.table_router.clone()
    }

    pub(in crate::catalog) fn open_new(_start_ms: u64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root: &Path = dir.path();
        let fabric = Arc::new(
            replication::slab::SlabFabric::open_embedded_image(
                root.join("slabs.img"),
                volume::block_container::MIN_CONTAINER_CAPACITY,
                None,
            )
            .unwrap(),
        );
        let slab: Arc<dyn SlabPort> = Arc::clone(&fabric) as Arc<dyn SlabPort>;
        let disks: Vec<DiskSpec> = (0..4)
            .map(|i| DiskSpec {
                disk_id: format!("disk-{i}"),
                control_path: root.join(format!("disk-{i}")),
                devices: Vec::new(),
                media_class: MediaClass::Nvme,
                shards_override: Some(1),
            })
            .collect();
        pool::microstore::create_missing_images(&Default::default(), &disks, 16 << 20).unwrap();
        let router = Arc::new(
            MicroStoreRouter::open_with_fabric(MicroStoreConfig::default(), disks, Some(fabric))
                .unwrap(),
        );
        let workers = {
            let shards_guard = router.shards();
            let owner_specs: Vec<(&pool::approval::Owner, usize)> = shards_guard
                .iter()
                .map(|shard| (shard.owner.as_ref(), 1))
                .collect();
            crate::lifecycle::ApprovalWorkers::start(&owner_specs).unwrap()
        };
        let config = toml::from_str("devices = []").unwrap();
        let _catalog = Catalog::open(
            Arc::clone(&router.primary_shard().owner),
            Arc::clone(&router),
            &config,
            None,
            Arc::new(NoUploads),
        )
        .unwrap();
        let table_router = Arc::new(MicroStoreTableRouter::new(
            Arc::clone(&router),
            TableRuntimeConfig::default(),
            slab,
            None,
        ));
        Self {
            _workers: workers,
            table_router,
            _dir: dir,
        }
    }
}

fn alice_ctx() -> StackAuthContext {
    StackAuthContext::new(
        "alice",
        contracts::branch::BranchOwner::parse("v1 https://issuer.test root sub alice").unwrap(),
        "us-east-1",
    )
}
