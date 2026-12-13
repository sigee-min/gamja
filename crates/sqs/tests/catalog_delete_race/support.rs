#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use contracts::{
    slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabPort},
    sqs::{CreateQueueReq, SqsPort},
    storage::{KvBatchOp, KvCommitStatus, KvDurabilityPort, Tkv1Limits, decode_tkv1_ops},
    table::{
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp,
        PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp,
        QueryReq, QueryResp, TableId, TableMetricsSnapshot, TablePort, TransactWriteReq,
        TransactWriteResp, UpdateItemReq, UpdateItemResp,
    },
};
use model::{Error, Result, cdc::Sketch};
use parking_lot::Mutex;
use sqs::{SqsConfig, SqsEngine, SqsStoreRouter};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    future::Future,
    io::Read,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use table::engine::TableEngine;
use volume::{KvGuard, KvOp, Limits, Store, device::Group};

#[derive(Default)]
pub(crate) struct TestSlab {
    next_id: AtomicU64,
    blobs: Mutex<HashMap<[u8; 32], (usize, Bytes)>>,
    applied: Mutex<HashSet<[u8; 32]>>,
}

impl TestSlab {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn live_blobs(&self) -> usize {
        self.blobs.lock().len()
    }
}

impl SlabPort for TestSlab {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        let cid = ContentId::from_bytes(raw);
        let mut g = self.blobs.lock();
        g.entry(cid.0)
            .and_modify(|(rc, _)| *rc += 1)
            .or_insert_with(|| (1, Bytes::copy_from_slice(raw)));
        Ok(ExtentPtr {
            content_id: cid,
            slab_id: SlabId(self.next_id.fetch_add(1, Ordering::Relaxed) + 1),
            byte_offset: 0,
            stored_len: raw.len() as u32,
            raw_len: raw.len() as u32,
            codec: Codec::Raw,
            delta_base: None,
        })
    }

    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        chunks.iter().map(|(raw, _)| self.put(raw)).collect()
    }

    fn put_stream(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        Ok(vec![self.put(&buf)?])
    }

    fn put_aligned(&self, raw: &[u8], _frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        Ok(vec![self.put(raw)?])
    }

    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        let mut g = self.blobs.lock();
        let Some((rc, _)) = g.get_mut(&ptr.content_id.0) else {
            return Err(Error::NotFound);
        };
        *rc += 1;
        Ok(*ptr)
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.blobs
            .lock()
            .get(&ptr.content_id.0)
            .map(|(_, b)| b.clone())
            .ok_or(Error::NotFound)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        ptrs.iter().map(|p| self.get(p)).collect()
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        let mut g = self.blobs.lock();
        if let Some((rc, _)) = g.get_mut(&ptr.content_id.0) {
            if *rc <= 1 {
                g.remove(&ptr.content_id.0);
            } else {
                *rc -= 1;
            }
        }
        Ok(())
    }

    fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        let mut g = self.blobs.lock();
        let mut applied = self.applied.lock();
        for &(token, ptr) in items {
            if applied.insert(token)
                && let Some((rc, _)) = g.get_mut(&ptr.content_id.0)
            {
                if *rc <= 1 {
                    g.remove(&ptr.content_id.0);
                } else {
                    *rc -= 1;
                }
            }
        }
        Ok(())
    }

    fn compact(&self) -> Result<CompactReport> {
        Ok(CompactReport::default())
    }
}

struct DirectDurability {
    pause: Mutex<Option<(Arc<Barrier>, Arc<Barrier>)>>,
    follower: Mutex<Option<Arc<Store>>>,
    store: Arc<Store>,
}

impl DirectDurability {
    fn commit(&self, encoded: &[u8]) -> Result<bool> {
        let pause = self.pause.lock().take();
        if let Some((entered, release)) = pause {
            entered.wait();
            release.wait();
        }
        let follower = self.follower.lock();
        let applied = Self::apply_tkv1(&self.store, encoded)?;
        if let Some(replica) = follower.as_ref() {
            assert_eq!(Self::apply_tkv1(replica, encoded)?, applied);
        }
        Ok(applied)
    }

    fn apply_tkv1(store: &Store, encoded_ops: &[u8]) -> Result<bool> {
        let decoded = decode_tkv1_ops(encoded_ops, &Tkv1Limits::default(), |_| true)?;
        let (mut guards, mut ops) = (Vec::new(), Vec::new());
        for op in &decoded {
            match op {
                KvBatchOp::Put(k, v) => ops.push(KvOp::Put(k, v)),
                KvBatchOp::Delete(k) => ops.push(KvOp::Delete(k)),
                KvBatchOp::AssertAbsent(k) => guards.push(KvGuard::Absent(k)),
                KvBatchOp::AssertEq(k, v) => guards.push(KvGuard::Equal(k, v)),
            }
        }
        store.commit_kv_ops_checked(&guards, &ops, Duration::from_secs(5))
    }
}

impl KvDurabilityPort for DirectDurability {
    fn before_write(&self, _scope_id: u64) -> Result<()> {
        Ok(())
    }

    fn commit_kv_ops(&self, _scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
        self.commit(encoded_ops)
    }

    fn commit_conditional_kv_ops(
        &self,
        _scope_id: u64,
        encoded_ops: &[u8],
    ) -> Result<KvCommitStatus> {
        Ok(if self.commit(encoded_ops)? {
            KvCommitStatus::Committed
        } else {
            KvCommitStatus::ConditionFailed
        })
    }
}

pub(crate) struct InstrumentedSqsRouter {
    shards: Vec<Arc<DirectDurability>>,
    active_pins: Mutex<HashSet<Vec<u8>>>,
    pub(crate) opens: AtomicUsize,
    unpin_calls: AtomicUsize,
    pub(crate) fail_unpin: AtomicBool,
}

impl InstrumentedSqsRouter {
    fn new(stores: Vec<Arc<Store>>) -> Arc<Self> {
        Arc::new(Self {
            shards: stores
                .into_iter()
                .map(|store| {
                    Arc::new(DirectDurability {
                        store,
                        pause: Mutex::default(),
                        follower: Mutex::default(),
                    })
                })
                .collect(),
            active_pins: Mutex::new(HashSet::new()),
            opens: AtomicUsize::new(0),
            unpin_calls: AtomicUsize::new(0),
            fail_unpin: AtomicBool::new(false),
        })
    }

    fn shard(&self, key: &[u8]) -> &Arc<DirectDurability> {
        let hash = sqs::cell::store::queue_hash(std::str::from_utf8(key).unwrap());
        &self.shards[usize::from(hash[0]) % self.shards.len()]
    }

    pub(crate) fn pause_commit(&self, key: &str) -> (Arc<Barrier>, Arc<Barrier>) {
        let gates = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        *self.shard(key.as_bytes()).pause.lock() = Some(gates.clone());
        gates
    }

    pub(crate) fn pinned(&self, key: &str) -> bool {
        self.active_pins.lock().contains(key.as_bytes())
    }

    pub(crate) fn active_pin_count(&self) -> usize {
        self.active_pins.lock().len()
    }
}

impl SqsStoreRouter for InstrumentedSqsRouter {
    fn open_queue_handles(
        &self,
        shard_key: &[u8],
    ) -> Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
        self.opens.fetch_add(1, Ordering::AcqRel);
        self.active_pins.lock().insert(shard_key.to_vec());
        let shard = self.shard(shard_key);
        Ok((shard.store.clone(), shard.clone()))
    }

    fn unpin_queue(&self, shard_key: &[u8]) -> Result<()> {
        self.unpin_calls.fetch_add(1, Ordering::AcqRel);
        if self.fail_unpin.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown("injected unpin_queue failure".into()));
        }
        self.active_pins.lock().remove(shard_key);
        Ok(())
    }
}

/// `TablePort` wrapper that deterministically pauses a caller right AFTER `get_item` returns
/// an active queue record and BEFORE its subsequent conditional `put_item`.
pub(crate) struct BarrierTablePort {
    inner: Arc<dyn TablePort>,
    before_delete: Mutex<Option<(Arc<Barrier>, Arc<Barrier>)>>,
    skip: AtomicUsize,
    get_entered: Mutex<Option<Arc<Barrier>>>,
    get_release: Mutex<Option<Arc<Barrier>>>,
}

impl BarrierTablePort {
    fn new(inner: Arc<dyn TablePort>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            before_delete: Mutex::new(None),
            skip: AtomicUsize::new(0),
            get_entered: Mutex::new(None),
            get_release: Mutex::new(None),
        })
    }

    pub(crate) fn pause_before_delete(&self) -> (Arc<Barrier>, Arc<Barrier>) {
        let pair = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        *self.before_delete.lock() = Some(pair.clone());
        pair
    }

    pub(crate) fn arm_after_get_pause(&self) -> (Arc<Barrier>, Arc<Barrier>) {
        self.pause_after_reads(0)
    }

    pub(crate) fn pause_after_reads(&self, skip: usize) -> (Arc<Barrier>, Arc<Barrier>) {
        self.skip.store(skip, Ordering::Release);
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        *self.get_entered.lock() = Some(Arc::clone(&entered));
        *self.get_release.lock() = Some(Arc::clone(&release));
        (entered, release)
    }
}

impl TablePort for BarrierTablePort {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.inner.put_item(req)
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.inner.get_item(req)
    }
    fn query_settled(&self, req: &QueryReq) -> Result<QueryResp> {
        self.inner.query_settled(req)
    }
    fn get_settled_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        let resp = self.inner.get_settled_item(req)?;
        if self
            .skip
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok()
        {
            return Ok(resp);
        }
        let pause = self.get_entered.lock().take();
        if let Some(entered) = pause {
            entered.wait();
            if let Some(release) = self.get_release.lock().take() {
                release.wait();
            }
        }
        Ok(resp)
    }
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.inner.update_item(req)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        let pause = self.before_delete.lock().take();
        if let Some((entered, release)) = pause {
            entered.wait();
            release.wait();
        }
        self.inner.delete_item(req)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.inner.query(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.inner.batch_get(req)
    }
    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.inner.batch_write(req)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.inner.transact_write(req)
    }
    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.inner.prepare_transact_item(req)
    }
    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.inner.commit_transact(req)
    }
    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.inner.abort_transact(req)
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.inner.table_metrics(table_id)
    }
}

pub(crate) struct Harness {
    _dir: tempfile::TempDir,
    pub(crate) slab: Arc<TestSlab>,
    pub(crate) router: Arc<InstrumentedSqsRouter>,
    pub(crate) table: Arc<TableEngine>,
    pub(crate) barrier_table: Arc<BarrierTablePort>,
}

impl Harness {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let stores: Vec<_> = (0..4)
            .map(|i| {
                Arc::new(
                    Store::new(
                        Group::create_image(dir.path().join(format!("vol-{i}.img")), 64 << 20)
                            .unwrap(),
                        Limits::default(),
                    )
                    .unwrap(),
                )
            })
            .collect();
        let store = stores[0].clone();
        let slab = TestSlab::new();
        let router = InstrumentedSqsRouter::new(stores);
        let table = Arc::new(TableEngine::new(
            Arc::clone(&store),
            slab.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
        let barrier_table = BarrierTablePort::new(table.clone());
        Self {
            _dir: dir,
            slab,
            router,
            table,
            barrier_table,
        }
    }

    pub(crate) fn mirror_cells(&self) {
        for (i, shard) in self.router.shards.iter().enumerate() {
            let path = self._dir.path().join(format!("peer-{i}.img"));
            let group = Group::create_image(path, 64 << 20).unwrap();
            *shard.follower.lock() = Some(Arc::new(Store::new(group, Limits::default()).unwrap()));
        }
    }

    // Restart from the follower images with the same catalog and slab owner.
    pub(crate) fn promote_cells(&mut self) {
        let stores = self
            .router
            .shards
            .iter()
            .enumerate()
            .map(|(i, shard)| {
                drop(shard.follower.lock().take().unwrap());
                let path = self._dir.path().join(format!("peer-{i}.img"));
                Arc::new(Store::new(Group::open(&[path]).unwrap(), Limits::default()).unwrap())
            })
            .collect();
        self.router = InstrumentedSqsRouter::new(stores);
    }

    pub(crate) fn open_engine(&self, with_barrier: bool) -> Arc<SqsEngine> {
        let table_port: Arc<dyn TablePort> = if with_barrier {
            self.barrier_table.clone()
        } else {
            self.table.clone()
        };
        let ensure: Arc<dyn PlatformTableEnsurePort> = self.table.clone();
        SqsEngine::open_with_router(
            self.router.clone(),
            self.slab.clone(),
            table_port,
            ensure,
            SqsConfig {
                purge_cooldown_secs: 0,
                ..SqsConfig::default()
            },
        )
    }

    pub(crate) fn kv_keys(&self) -> usize {
        self.router
            .shards
            .iter()
            .map(|shard| {
                let snap = shard.store.snapshot().unwrap();
                snap.scan_prefix(contracts::storage::SQS_CELL_PREFIX, None, 128)
                    .unwrap()
                    .entries
                    .len()
            })
            .sum()
    }
}

pub(crate) fn spawn_rt<F, Fut, T>(f: F) -> std::thread::JoinHandle<T>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = T>,
    T: Send + 'static,
{
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f())
    })
}

pub(crate) async fn create_q(eng: &SqsEngine, name: &str, vt: Option<&str>) -> String {
    let mut attributes = BTreeMap::new();
    if let Some(v) = vt {
        attributes.insert("VisibilityTimeout".into(), v.into());
    }
    eng.create_queue(&CreateQueueReq {
        queue_name: name.into(),
        attributes,
        ..Default::default()
    })
    .await
    .unwrap()
    .queue_url
}
