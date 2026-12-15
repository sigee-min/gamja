//! Shared by table and downstream tests without linking replication into table.
use super::TableEngine;
use contracts::{
    branch::BranchFrameFormatSource,
    storage::{KvCommitStatus, KvDurabilityPort},
};
use model::Result;
use std::{path::Path, sync::Arc, time::Duration};
use volume::{
    Limits, Store,
    block_container::{BlockContainer, BlockContainerFormat, MIN_CONTAINER_CAPACITY, RingLane},
    device::Group,
};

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
pub use contracts::test_support::k4::SHARDS as DEFAULT_TEST_SHARD_COUNT;
use contracts::test_support::k4::{Fixture, K4};

pub(crate) fn split_target(id: u8) -> placement::replication::ReplicaTarget {
    placement::replication::ReplicaTarget {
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
    }
}

/// Open a real embedded `BlockTransport` + `SlabFabric` (zero sidecars) with inspectable `CasIndex`.
fn open_test_slab_fabric(
    root: &Path,
    tag: &str,
    create: bool,
) -> Result<Arc<replication::slab::SlabFabric>> {
    let container = |disk_id: String, replica: u8| {
        let path = root.join(format!("{disk_id}.img"));
        if !create {
            return BlockContainer::open(path);
        }
        BlockContainer::format_file(
            path,
            MIN_CONTAINER_CAPACITY,
            BlockContainerFormat {
                pool_id: [replica; 16],
                replica_id: [replica; 16],
                disk_id,
                slab_slot_bytes: None,
            },
        )
    };
    let tx = Arc::new(replication::slab::BlockTransport::new());
    for i in 1..=3u8 {
        tx.register_container(
            contracts::replication::ReplicaId([i; 16]),
            &container(format!("{tag}-disk-{i}"), i)?,
        );
    }
    // Reopen the existing metadata WAL so SlabFabric::new replays it into a fresh CasIndex.
    let meta_container = container(format!("{tag}-meta"), 1)?;
    let mut cfg = replication::slab::SlabConfig::new((1..=3).map(split_target).collect());
    cfg.meta_ring = Some(Arc::clone(meta_container.ring_wal(RingLane::MetaWal)));
    cfg.cache_budget_bytes = 0;
    Ok(Arc::new(replication::slab::SlabFabric::new(
        cfg,
        tx as Arc<dyn replication::slab::ShardTransport>,
    )?))
}

/// Shard-scoped Primary/Follower `KvDurabilityPort` for multi-shard failover parity tests.
pub struct ReplicatedTableKvBridge {
    is_primary: bool,
    order: parking_lot::Mutex<()>,
    primary_store: Arc<Store>,
    follower_store: Arc<Store>,
}

impl ReplicatedTableKvBridge {
    pub fn primary(primary_store: Arc<Store>, follower_store: Arc<Store>) -> Arc<Self> {
        Arc::new(Self {
            is_primary: true,
            order: parking_lot::Mutex::new(()),
            primary_store,
            follower_store,
        })
    }

    pub fn follower(primary_store: Arc<Store>, follower_store: Arc<Store>) -> Arc<Self> {
        Arc::new(Self {
            is_primary: false,
            order: parking_lot::Mutex::new(()),
            primary_store,
            follower_store,
        })
    }

    fn project_checked(&self, scope_id: u64, encoded_ops: &[u8]) -> Result<Option<u64>> {
        self.before_write(scope_id)?;
        let (guards, ops) = Self::decode(encoded_ops)?;
        let _order = self.order.lock();
        let timeout = Duration::from_secs(5);
        let generation = self
            .primary_store
            .commit_kv_ops_checked_with_generation(&guards, &ops, timeout)?;
        if generation.is_some()
            && !self
                .follower_store
                .commit_kv_ops_checked(&guards, &ops, timeout)?
        {
            return Err(model::Error::Conflict(
                "follower precondition failed".into(),
            ));
        }
        Ok(generation)
    }

    fn decode(encoded_ops: &[u8]) -> Result<(Vec<volume::KvGuard<'_>>, Vec<volume::KvOp<'_>>)> {
        let decoded = contracts::storage::decode_tkv1_ops(
            encoded_ops,
            &contracts::storage::Tkv1Limits::default(),
            |_| true,
        )?;
        let mut guards = Vec::new();
        let mut ops = Vec::with_capacity(decoded.len());
        for op in decoded {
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
        Ok((guards, ops))
    }
}

impl KvDurabilityPort for ReplicatedTableKvBridge {
    fn acquisition_epoch(&self) -> Result<contracts::slab::publication::Epoch> {
        self.before_write(0)?;
        Ok(Default::default())
    }
    fn approve_acquisition(&self, d: &contracts::slab::publication::Decision<'_>) -> Result<u64> {
        self.commit_kv_ops_with_generation(d.scope(), &d.encoded()?)?
            .ok_or(model::Error::FeatureNotActive)
    }

    fn before_write(&self, _scope_id: u64) -> Result<()> {
        if !self.is_primary {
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
        scope_id: u64,
        encoded_ops: &[u8],
    ) -> Result<Option<u64>> {
        self.project_checked(scope_id, encoded_ops)?
            .map(Some)
            .ok_or_else(|| model::Error::Conflict("failed replicated KV precondition".into()))
    }

    fn commit_conditional_kv_ops(
        &self,
        scope_id: u64,
        encoded_ops: &[u8],
    ) -> Result<KvCommitStatus> {
        Ok(if self.project_checked(scope_id, encoded_ops)?.is_some() {
            KvCommitStatus::Committed
        } else {
            KvCommitStatus::ConditionFailed
        })
    }

    fn commit_conditional_before(
        &self,
        scope_id: u64,
        encoded_ops: &[u8],
        deadline: model::KvCommitDeadline,
    ) -> Result<KvCommitStatus> {
        self.before_write(scope_id)?;
        let (mut guards, mut ops) = Self::decode(encoded_ops)?;
        let receipt = volume::transaction::DeadlineReceipt::new(scope_id, deadline, &guards, &ops);
        // Keep both writes in shard order. Only the primary samples the clock.
        let _order = self.order.lock();
        let timeout = Duration::from_secs(5);
        let applied = self
            .primary_store
            .commit_kv_ops_before(scope_id, deadline, &guards, &ops, timeout)?;
        let decision = self
            .primary_store
            .get(receipt.key())?
            .ok_or_else(|| model::Error::corruption("missing primary deadline receipt"))?;
        // Replicate the exact decision even on rejection. A replay must never
        // reapply mutations over a newer value after promotion.
        if !applied {
            guards.clear();
            ops.clear();
        }
        guards.push(volume::KvGuard::Absent(receipt.key()));
        ops.push(volume::KvOp::Put(receipt.key(), &decision));
        if !self
            .follower_store
            .commit_kv_ops_checked(&guards, &ops, timeout)?
            && self.follower_store.get(receipt.key())?.as_deref() != Some(decision.as_slice())
        {
            return Err(model::Error::Conflict(
                "follower deadline receipt mismatch".into(),
            ));
        }
        Ok(if applied {
            KvCommitStatus::Committed
        } else {
            KvCommitStatus::ConditionFailed
        })
    }
}

/// Reusable `K = DEFAULT_TEST_SHARD_COUNT` (`4`) multi-shard `TableEngine` cluster fixture
/// with Primary/Follower replication, process restart, and real `SlabFabric` / `CasIndex`.
pub struct K4TableCluster {
    handles: K4<TableImages>,
    pub _owned_dir: Option<tempfile::TempDir>,
}
struct TableImages {
    primary_paths: Vec<std::path::PathBuf>,
    follower_paths: Vec<std::path::PathBuf>,
    slab: Arc<replication::slab::SlabFabric>,
}
impl std::ops::Deref for K4TableCluster {
    type Target = TableRunning;
    fn deref(&self) -> &TableRunning {
        &self.handles
    }
}
impl std::ops::DerefMut for K4TableCluster {
    fn deref_mut(&mut self) -> &mut TableRunning {
        &mut self.handles
    }
}
pub struct TableRunning {
    pub primary_engines: Vec<TableEngine>,
    pub follower_engines: Vec<TableEngine>,
    pub primary_stores: Vec<Arc<Store>>,
    pub follower_stores: Vec<Arc<Store>>,
    pub slab: Arc<replication::slab::SlabFabric>,
}
impl K4TableCluster {
    pub fn new(tag: &str) -> Result<Self> {
        Self::open_at(tag, None, false)
    }

    /// A supplied directory belongs to the parent process. Never format its images.
    pub fn open_at(tag: &str, existing: Option<&Path>, promote: bool) -> Result<Self> {
        let dir = if existing.is_none() {
            Some(tempfile::tempdir()?)
        } else {
            None
        };
        let root = existing.unwrap_or_else(|| dir.as_ref().unwrap().path());
        let slab = open_test_slab_fabric(root, tag, existing.is_none())?;
        let mut primary_paths = Vec::with_capacity(DEFAULT_TEST_SHARD_COUNT);
        let mut follower_paths = Vec::with_capacity(DEFAULT_TEST_SHARD_COUNT);
        for s in 0..DEFAULT_TEST_SHARD_COUNT {
            primary_paths.push(root.join(format!("{tag}-primary-s{s}.img")));
            follower_paths.push(root.join(format!("{tag}-follower-s{s}.img")));
        }
        if promote {
            std::mem::swap(&mut primary_paths, &mut follower_paths);
        }
        Ok(Self {
            handles: K4::start(
                TableImages {
                    primary_paths,
                    follower_paths,
                    slab,
                },
                existing.is_none(),
            )?,
            _owned_dir: dir,
        })
    }
    pub fn primary_paths(&self) -> &[std::path::PathBuf] {
        &self.handles.config().primary_paths
    }

    pub fn into_directory(mut self) -> Result<tempfile::TempDir> {
        self.handles.stop()?;
        Ok(self._owned_dir.unwrap())
    }
    pub fn shard_count(&self) -> usize {
        self.primary_engines.len()
    }

    pub fn shard_for_pk(&self, pk: &str) -> usize {
        let h = blake3::hash(pk.as_bytes());
        (h.as_bytes()[0] as usize) % self.shard_count()
    }

    /// Rebind stores and engines to the current roles within this process.
    /// Process recovery uses `open_at` after the previous slab has released its disk locks.
    pub fn restart(&mut self) {
        self.handles.restart(|_| {}).unwrap();
    }
    pub fn promote(&mut self) {
        self.handles
            .restart(|c| std::mem::swap(&mut c.primary_paths, &mut c.follower_paths))
            .unwrap();
    }
}
impl Fixture for TableImages {
    type Running = TableRunning;
    fn open(&self, fresh: bool) -> Result<TableRunning> {
        if !fresh {
            for path in self.primary_paths.iter().chain(&self.follower_paths) {
                std::fs::metadata(path)?;
            }
        }
        let mut live = TableRunning {
            primary_engines: vec![],
            follower_engines: vec![],
            primary_stores: vec![],
            follower_stores: vec![],
            slab: self.slab.clone(),
        };
        for (p_path, f_path) in self.primary_paths.iter().zip(&self.follower_paths) {
            let p_store = open_store(p_path);
            let f_store = open_store(f_path);
            let p_bridge =
                ReplicatedTableKvBridge::primary(Arc::clone(&p_store), Arc::clone(&f_store));
            let f_bridge =
                ReplicatedTableKvBridge::follower(Arc::clone(&p_store), Arc::clone(&f_store));
            let slab_port = Arc::clone(&self.slab) as Arc<dyn contracts::slab::SlabPort>;
            let fmt = BranchFrameFormatSource::new_gjbr02();
            live.primary_engines.push(TableEngine::with_bridge(
                Arc::clone(&p_store),
                p_bridge,
                Arc::clone(&slab_port),
                fmt.clone(),
            ));
            live.follower_engines.push(TableEngine::with_bridge(
                Arc::clone(&f_store),
                f_bridge,
                slab_port,
                fmt,
            ));
            live.primary_stores.push(p_store);
            live.follower_stores.push(f_store);
        }
        Ok(live)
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

#[test]
fn guarded_batch_replays_primary_decision_after_promotion() -> Result<()> {
    use contracts::storage::{KvBatchOp, encode_tkv1_ops};
    use model::{KvCommitDeadline, OperationId};
    let mut cluster = K4TableCluster::new("deadline")?;
    let key = b"guarded";
    let batch = encode_tkv1_ops(
        [KvBatchOp::AssertAbsent(key), KvBatchOp::Put(key, b"first")],
        0,
    )?;
    let replace = encode_tkv1_ops([KvBatchOp::Put(key, b"newer")], 0)?;
    let expired = KvCommitDeadline {
        operation: OperationId(1),
        before_ms: 1,
    };
    let valid = KvCommitDeadline {
        operation: OperationId(2),
        before_ms: u64::MAX,
    };
    for promoted in [false, true] {
        if promoted {
            cluster.promote();
        }
        for shard in 0..cluster.shard_count() {
            let p = &cluster.primary_stores[shard];
            let f = &cluster.follower_stores[shard];
            let primary = ReplicatedTableKvBridge::primary(p.clone(), f.clone());
            let follower = ReplicatedTableKvBridge::follower(p.clone(), f.clone());
            assert!(
                follower
                    .commit_conditional_before(1, &batch, valid)
                    .is_err()
            );
            if promoted {
                let changed = KvCommitDeadline {
                    before_ms: u64::MAX,
                    ..expired
                };
                assert!(
                    primary
                        .commit_conditional_before(1, &batch, changed)
                        .is_err()
                );
            }
            assert_eq!(
                primary.commit_conditional_before(1, &batch, expired)?,
                KvCommitStatus::ConditionFailed
            );
            if !promoted {
                assert!(p.get(key)?.is_none() && f.get(key)?.is_none());
            }
            assert_eq!(
                primary.commit_conditional_before(1, &batch, valid)?,
                KvCommitStatus::Committed
            );
            if !promoted {
                for store in [p, f] {
                    assert_eq!(store.get(key)?.as_deref(), Some(b"first".as_slice()));
                }
                assert!(primary.commit_kv_ops(1, &replace)?);
            }
            for store in [p, f] {
                assert_eq!(store.get(key)?.as_deref(), Some(b"newer".as_slice()));
            }
            assert!(
                primary
                    .commit_conditional_before(1, &replace, valid)
                    .is_err()
            );
        }
    }
    assert_eq!(slab_live_extent_count(&cluster.slab), 0);
    Ok(())
}
