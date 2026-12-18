use crate::support::{apply_tkv1, count_sqs_kv_keys, create_store, fast_config, open_store};
use contracts::{
    storage::{KvCommitStatus, KvDurabilityPort},
    table::{GetItemReq, GetItemResp, PlatformTableEnsurePort, QueryReq, QueryResp, TablePort},
    test_support::ContentSlab,
};
use model::{Error, Result};
use parking_lot::Mutex;
use sqs::{SqsEngine, SqsStoreRouter};
use std::{
    collections::HashSet,
    future::Future,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    },
};
use table::engine::TableEngine;
use volume::{Limits, Store};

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
        let applied = apply_tkv1(&self.store, encoded)?;
        if let Some(replica) = follower.as_ref() {
            assert_eq!(apply_tkv1(replica, encoded)?, applied);
        }
        Ok(applied)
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
    fn open_queue_handles(&self, key: &[u8]) -> Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
        self.active_pins.lock().insert(key.to_vec());
        let shard = self.shard(key);
        Ok((shard.store.clone(), shard.clone()))
    }
    fn unpin_queue(&self, key: &[u8]) -> Result<()> {
        if self.fail_unpin.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown("injected unpin_queue failure".into()));
        }
        self.active_pins.lock().remove(key);
        Ok(())
    }
}

pub(crate) struct BarrierTablePort {
    inner: Arc<dyn TablePort>,
    pause: Mutex<Option<(Arc<Barrier>, Arc<Barrier>)>>,
}

impl BarrierTablePort {
    fn new(inner: Arc<dyn TablePort>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            pause: Mutex::new(None),
        })
    }

    pub(crate) fn arm_after_get_pause(&self) -> (Arc<Barrier>, Arc<Barrier>) {
        let gates = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        *self.pause.lock() = Some(gates.clone());
        gates
    }
}

impl contracts::test_support::TestTablePort for BarrierTablePort {
    fn delegate(&self) -> Option<&dyn TablePort> {
        Some(self.inner.as_ref())
    }
}

impl TablePort for BarrierTablePort {
    contracts::test_support::impl_table_port!();
    fn query_settled(&self, req: &QueryReq) -> Result<QueryResp> {
        self.inner.query_settled(req)
    }
    fn get_settled_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        let resp = self.inner.get_settled_item(req)?;
        let pause = self.pause.lock().take();
        if let Some((entered, release)) = pause {
            entered.wait();
            release.wait();
        }
        Ok(resp)
    }
}

pub(crate) struct Harness {
    dir: tempfile::TempDir,
    pub(crate) slab: Arc<ContentSlab>,
    pub(crate) router: Arc<InstrumentedSqsRouter>,
    pub(crate) table: Arc<TableEngine>,
    pub(crate) barrier_table: Arc<BarrierTablePort>,
}

impl Harness {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let stores: Vec<_> = (0..4)
            .map(|i| create_store(dir.path(), &format!("vol-{i}.img"), 64))
            .collect();
        let slab = Arc::new(ContentSlab::default());
        let table = Arc::new(TableEngine::new(Arc::clone(&stores[0]), slab.clone()));
        let barrier_table = BarrierTablePort::new(table.clone());
        Self {
            dir,
            slab,
            router: InstrumentedSqsRouter::new(stores),
            table,
            barrier_table,
        }
    }

    pub(crate) fn mirror_cells(&self) {
        for (i, shard) in self.router.shards.iter().enumerate() {
            *shard.follower.lock() =
                Some(create_store(self.dir.path(), &format!("peer-{i}.img"), 64));
        }
    }

    pub(crate) fn promote_cells(&mut self) {
        let stores = self
            .router
            .shards
            .iter()
            .enumerate()
            .map(|(i, shard)| {
                drop(shard.follower.lock().take().unwrap());
                open_store(
                    &self.dir.path().join(format!("peer-{i}.img")),
                    64 << 20,
                    Limits::default(),
                )
            })
            .collect();
        self.router = InstrumentedSqsRouter::new(stores);
    }

    pub(crate) fn open_engine(&self, with_barrier: bool) -> Arc<SqsEngine> {
        let tp: Arc<dyn TablePort> = if with_barrier {
            self.barrier_table.clone()
        } else {
            self.table.clone()
        };
        let ensure: Arc<dyn PlatformTableEnsurePort> = self.table.clone();
        SqsEngine::open_with_router(
            self.router.clone(),
            self.slab.clone(),
            tp,
            ensure,
            fast_config(),
        )
    }

    pub(crate) fn kv_keys(&self) -> usize {
        self.router
            .shards
            .iter()
            .map(|s| count_sqs_kv_keys(&s.store))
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
