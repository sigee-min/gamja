//! Shared by table and downstream tests without linking replication into table.
use super::TableEngine;
use contracts::branch::BranchFrameFormatSource;
use model::Result;
use std::{path::Path, sync::Arc, time::Duration};
use volume::{Limits, Store, device::Group};

pub fn open_store(path: &Path) -> Arc<Store> {
    let group = if path.exists() {
        Group::open(&[path.to_path_buf()]).expect("reopen image")
    } else {
        Group::create_image(path, 32 << 20).expect("create image")
    };
    Arc::new(Store::new(group, Limits::default()).expect("open store"))
}

// ---------------------------------------------------------------------------
// Wave 18C — Reusable K=4 Multi-Shard + Failover + Zero-Residual Test Harness
// ---------------------------------------------------------------------------

/// Constitutional default multi-shard count (`Law 4`: `K >= 4`).
pub const DEFAULT_TEST_SHARD_COUNT: usize = 4;

/// Open a real embedded `BlockTransport` + `SlabFabric` (zero sidecars) with inspectable `CasIndex`.
pub fn open_test_slab_fabric(root: &Path, tag: &str) -> Result<Arc<replication::slab::SlabFabric>> {
    let tx = Arc::new(replication::slab::BlockTransport::new());
    for i in 1..=3u8 {
        tx.open_or_format_disk(
            contracts::replication::ReplicaId([i; 16]),
            root.join(format!("{tag}-disk-{i}.img")),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            format!("{tag}-disk-{i}"),
        )?;
    }
    let make_target = |id: u8| placement::replication::ReplicaTarget {
        replica: contracts::replication::ReplicaId([id; 16]),
        pool: format!("{id:032x}"),
        node: format!("node-{id}"),
        zone: Some(format!("z-{id}")),
        rack: Some(format!("r-{id}")),
        backing_devices: vec![format!("nvme-{id}")],
        capacity_bytes: 10 << 30,
        unavailable_bytes: 0,
        weight: 1,
        media_class: placement::MediaClass::Nvme,
        tier_role: placement::TierRole::Hot,
        labels: Default::default(),
        primary_affinity: 1,
        draining: false,
        unhealthy: false,
    };
    let meta_container = volume::block_container::BlockContainer::format_file(
        root.join(format!("{tag}-meta.img")),
        volume::block_container::MIN_CONTAINER_CAPACITY,
        volume::block_container::BlockContainerFormat {
            pool_id: [1; 16],
            replica_id: [1; 16],
            disk_id: format!("{tag}-meta"),
            slab_slot_bytes: None,
        },
    )?;
    let mut cfg =
        replication::slab::SlabConfig::new(vec![make_target(1), make_target(2), make_target(3)]);
    cfg.meta_ring = Some(Arc::clone(
        meta_container.ring_wal(volume::block_container::RingLane::MetaWal),
    ));
    cfg.cache_budget_bytes = 0;
    Ok(Arc::new(replication::slab::SlabFabric::new(
        cfg,
        tx as Arc<dyn replication::slab::ShardTransport>,
    )?))
}

/// Shard-scoped Primary/Follower `KvDurabilityPort` for multi-shard failover parity tests.
pub struct ReplicatedTableKvBridge {
    is_primary: std::sync::atomic::AtomicBool,
    primary_store: Arc<Store>,
    follower_store: Arc<Store>,
}

impl ReplicatedTableKvBridge {
    pub fn primary(primary_store: Arc<Store>, follower_store: Arc<Store>) -> Arc<Self> {
        Arc::new(Self {
            is_primary: std::sync::atomic::AtomicBool::new(true),
            primary_store,
            follower_store,
        })
    }

    pub fn follower(primary_store: Arc<Store>, follower_store: Arc<Store>) -> Arc<Self> {
        Arc::new(Self {
            is_primary: std::sync::atomic::AtomicBool::new(false),
            primary_store,
            follower_store,
        })
    }

    fn apply_encoded(store: &Store, encoded_ops: &[u8]) -> Result<Option<u64>> {
        let decoded = contracts::storage::decode_tkv1_ops(
            encoded_ops,
            &contracts::storage::Tkv1Limits::default(),
            |_| true,
        )?;
        let mut guards = Vec::new();
        let mut ops = Vec::with_capacity(decoded.len());
        for op in &decoded {
            match op {
                contracts::storage::KvBatchOp::Put(k, v) => ops.push(volume::KvOp::Put(k, v)),
                contracts::storage::KvBatchOp::Delete(k) => ops.push(volume::KvOp::Delete(k)),
                contracts::storage::KvBatchOp::AssertAbsent(k) => {
                    guards.push(volume::KvGuard::Absent(k));
                }
                contracts::storage::KvBatchOp::AssertEq(k, v) => {
                    guards.push(volume::KvGuard::Equal(k, v));
                }
            }
        }
        store.commit_kv_ops_checked_with_generation(&guards, &ops, Duration::from_secs(5))
    }
}

impl contracts::storage::KvDurabilityPort for ReplicatedTableKvBridge {
    fn before_write(&self, _scope_id: u64) -> Result<()> {
        if !self.is_primary.load(std::sync::atomic::Ordering::Acquire) {
            return Err(model::Error::Conflict(
                "follower shard is write-fenced".into(),
            ));
        }
        Ok(())
    }

    fn commit_kv_ops(&self, scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
        self.commit_kv_ops_with_generation(scope_id, encoded_ops)
            .map(|_| true)
    }

    fn commit_kv_ops_with_generation(
        &self,
        _scope_id: u64,
        encoded_ops: &[u8],
    ) -> Result<Option<u64>> {
        if !self.is_primary.load(std::sync::atomic::Ordering::Acquire) {
            return Err(model::Error::Conflict(
                "follower shard is write-fenced".into(),
            ));
        }
        let generation = Self::apply_encoded(&self.primary_store, encoded_ops)?;
        Self::apply_encoded(&self.follower_store, encoded_ops)?;
        generation
            .map(Some)
            .ok_or_else(|| model::Error::Conflict("failed replicated KV precondition".into()))
    }
}

/// Reusable `K = DEFAULT_TEST_SHARD_COUNT` (`4`) multi-shard `TableEngine` cluster fixture
/// with Primary/Follower replication, process restart, and real `SlabFabric` / `CasIndex`.
pub struct K4TableCluster {
    _dir: tempfile::TempDir,
    pub primary_paths: Vec<std::path::PathBuf>,
    pub follower_paths: Vec<std::path::PathBuf>,
    pub primary_stores: Vec<Arc<Store>>,
    pub follower_stores: Vec<Arc<Store>>,
    pub primary_engines: Vec<TableEngine>,
    pub follower_engines: Vec<TableEngine>,
    pub slab: Arc<replication::slab::SlabFabric>,
}

struct OpenedK4Shards {
    primary_stores: Vec<Arc<Store>>,
    follower_stores: Vec<Arc<Store>>,
    primary_engines: Vec<TableEngine>,
    follower_engines: Vec<TableEngine>,
}

impl K4TableCluster {
    pub fn new(tag: &str) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let slab = open_test_slab_fabric(dir.path(), tag)?;
        let mut primary_paths = Vec::with_capacity(DEFAULT_TEST_SHARD_COUNT);
        let mut follower_paths = Vec::with_capacity(DEFAULT_TEST_SHARD_COUNT);
        for s in 0..DEFAULT_TEST_SHARD_COUNT {
            primary_paths.push(dir.path().join(format!("{tag}-primary-s{s}.img")));
            follower_paths.push(dir.path().join(format!("{tag}-follower-s{s}.img")));
        }
        let opened = Self::open_shards(&primary_paths, &follower_paths, &slab);
        Ok(Self {
            _dir: dir,
            primary_paths,
            follower_paths,
            primary_stores: opened.primary_stores,
            follower_stores: opened.follower_stores,
            primary_engines: opened.primary_engines,
            follower_engines: opened.follower_engines,
            slab,
        })
    }

    fn open_shards(
        primary_paths: &[std::path::PathBuf],
        follower_paths: &[std::path::PathBuf],
        slab: &Arc<replication::slab::SlabFabric>,
    ) -> OpenedK4Shards {
        let mut p_stores = Vec::with_capacity(primary_paths.len());
        let mut f_stores = Vec::with_capacity(follower_paths.len());
        let mut p_engines = Vec::with_capacity(primary_paths.len());
        let mut f_engines = Vec::with_capacity(follower_paths.len());
        for (p_path, f_path) in primary_paths.iter().zip(follower_paths.iter()) {
            let p_store = open_store(p_path);
            let f_store = open_store(f_path);
            let p_bridge =
                ReplicatedTableKvBridge::primary(Arc::clone(&p_store), Arc::clone(&f_store));
            let f_bridge =
                ReplicatedTableKvBridge::follower(Arc::clone(&p_store), Arc::clone(&f_store));
            let slab_port = Arc::clone(slab) as Arc<dyn contracts::slab::SlabPort>;
            let fmt = BranchFrameFormatSource::new_gjbr02();
            p_engines.push(TableEngine::with_bridge(
                Arc::clone(&p_store),
                p_bridge,
                Arc::clone(&slab_port),
                fmt.clone(),
            ));
            f_engines.push(TableEngine::with_bridge(
                Arc::clone(&f_store),
                f_bridge,
                slab_port,
                fmt,
            ));
            p_stores.push(p_store);
            f_stores.push(f_store);
        }
        OpenedK4Shards {
            primary_stores: p_stores,
            follower_stores: f_stores,
            primary_engines: p_engines,
            follower_engines: f_engines,
        }
    }

    pub fn shard_count(&self) -> usize {
        self.primary_engines.len()
    }

    pub fn shard_for_pk(&self, pk: &str) -> usize {
        let h = blake3::hash(pk.as_bytes());
        (h.as_bytes()[0] as usize) % self.shard_count()
    }

    /// Reopen all Primary and Follower `Store`s & `TableEngine`s from persisted disk images.
    pub fn restart(&mut self) {
        self.primary_engines.clear();
        self.follower_engines.clear();
        self.primary_stores.clear();
        self.follower_stores.clear();
        let opened = Self::open_shards(&self.primary_paths, &self.follower_paths, &self.slab);
        self.primary_stores = opened.primary_stores;
        self.follower_stores = opened.follower_stores;
        self.primary_engines = opened.primary_engines;
        self.follower_engines = opened.follower_engines;
    }
}

/// Count live extents across all tracked slabs in `SlabFabric::cas_index()`.
pub fn slab_live_extent_count(slab: &replication::slab::SlabFabric) -> u64 {
    let cas = slab.cas_index();
    slab.directory()
        .list_slab_ids(None, usize::MAX)
        .into_iter()
        .filter_map(|id| cas.slab_live_extents(id))
        .sum()
}
