#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Barrier-controlled regression tests proving `SqsEngine::delete_queue` fences concurrent
//! opens and in-flight runtime writes before purging and releasing the MicroStore route pin,
//! and preserves a durable `deleting` tombstone for retryable cleanup across failures/restarts.

use bytes::Bytes;
use contracts::{
    slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabPort},
    sqs::{
        CreateQueueReq, DeleteQueueReq, GetQueueUrlReq, ListQueuesReq, SendMessageReq,
        SetQueueAttributesReq, SqsErrorCode, SqsPort,
    },
    storage::{KvBatchOp, KvCommitStatus, KvDurabilityPort, Tkv1Limits, decode_tkv1_ops},
    table::{PlatformTableEnsurePort, TablePort},
};
use model::{Error, Result, cdc::Sketch};
use parking_lot::Mutex;
use sqs::{SqsConfig, SqsEngine, SqsStoreRouter};
use std::{
    collections::{HashMap, HashSet},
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
struct SlabState {
    blobs: HashMap<[u8; 32], (usize, Bytes)>,
    applied_tokens: HashSet<[u8; 32]>,
}

struct TestSlab {
    next_id: AtomicU64,
    state: Mutex<SlabState>,
}

impl TestSlab {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            state: Mutex::new(SlabState::default()),
        })
    }

    fn live_blobs(&self) -> usize {
        self.state.lock().blobs.len()
    }
}

impl SlabPort for TestSlab {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        let cid = ContentId::from_bytes(raw);
        let mut g = self.state.lock();
        g.blobs
            .entry(cid.0)
            .and_modify(|(rc, _)| *rc += 1)
            .or_insert_with(|| (1, Bytes::copy_from_slice(raw)));
        Ok(ExtentPtr {
            content_id: cid,
            slab_id: SlabId(self.next_id.fetch_add(1, Ordering::Relaxed)),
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
        let mut g = self.state.lock();
        if let Some((rc, _)) = g.blobs.get_mut(&ptr.content_id.0) {
            *rc += 1;
            Ok(*ptr)
        } else {
            Err(Error::NotFound)
        }
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.state
            .lock()
            .blobs
            .get(&ptr.content_id.0)
            .map(|(_, b)| b.clone())
            .ok_or(Error::NotFound)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        ptrs.iter().map(|p| self.get(p)).collect()
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        let mut g = self.state.lock();
        if let Some((rc, _)) = g.blobs.get_mut(&ptr.content_id.0) {
            if *rc <= 1 {
                g.blobs.remove(&ptr.content_id.0);
            } else {
                *rc -= 1;
            }
        }
        Ok(())
    }

    fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        let mut g = self.state.lock();
        for &(token, ptr) in items {
            if g.applied_tokens.insert(token)
                && let Some((rc, _)) = g.blobs.get_mut(&ptr.content_id.0)
            {
                if *rc <= 1 {
                    g.blobs.remove(&ptr.content_id.0);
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

struct BarrierDurability {
    store: Arc<Store>,
    /// Optional one-shot barrier hit on the first `Put` commit (used to pause an in-flight sender
    /// inside `send_message_inner` while `delete_queue` races against it).
    put_entered: Mutex<Option<Arc<Barrier>>>,
    put_release: Mutex<Option<Arc<Barrier>>>,
}

impl BarrierDurability {
    fn new(store: Arc<Store>) -> Arc<Self> {
        Arc::new(Self {
            store,
            put_entered: Mutex::new(None),
            put_release: Mutex::new(None),
        })
    }

    fn arm_put_pause(&self, entered: Arc<Barrier>, release: Arc<Barrier>) {
        *self.put_entered.lock() = Some(entered);
        *self.put_release.lock() = Some(release);
    }

    fn apply_tkv1(store: &Store, encoded_ops: &[u8]) -> Result<bool> {
        let decoded = decode_tkv1_ops(encoded_ops, &Tkv1Limits::default(), |_| true)?;
        let mut guards = Vec::new();
        let mut ops = Vec::new();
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

impl KvDurabilityPort for BarrierDurability {
    fn before_write(&self, _scope_id: u64) -> Result<()> {
        Ok(())
    }

    fn commit_kv_ops(&self, _scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
        let decoded = decode_tkv1_ops(encoded_ops, &Tkv1Limits::default(), |_| true)?;
        let has_put = decoded.iter().any(|op| matches!(op, KvBatchOp::Put(_, _)));
        if has_put && let Some(entered) = self.put_entered.lock().take() {
            entered.wait();
            if let Some(release) = self.put_release.lock().take() {
                release.wait();
            }
        }
        Self::apply_tkv1(&self.store, encoded_ops)
    }

    fn commit_conditional_kv_ops(
        &self,
        _scope_id: u64,
        encoded_ops: &[u8],
    ) -> Result<KvCommitStatus> {
        let applied = Self::apply_tkv1(&self.store, encoded_ops)?;
        Ok(if applied {
            KvCommitStatus::Committed
        } else {
            KvCommitStatus::ConditionFailed
        })
    }
}

struct InstrumentedSqsRouter {
    store: Arc<Store>,
    durability: Arc<BarrierDurability>,
    active_pins: Mutex<HashSet<Vec<u8>>>,
    pin_calls: AtomicUsize,
    unpin_calls: AtomicUsize,
    fail_unpin: AtomicBool,
}

impl InstrumentedSqsRouter {
    fn new(store: Arc<Store>) -> Arc<Self> {
        let durability = BarrierDurability::new(Arc::clone(&store));
        Arc::new(Self {
            store,
            durability,
            active_pins: Mutex::new(HashSet::new()),
            pin_calls: AtomicUsize::new(0),
            unpin_calls: AtomicUsize::new(0),
            fail_unpin: AtomicBool::new(false),
        })
    }

    fn active_pin_count(&self) -> usize {
        self.active_pins.lock().len()
    }
}

impl SqsStoreRouter for InstrumentedSqsRouter {
    fn open_queue_handles(
        &self,
        shard_key: &[u8],
    ) -> Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
        self.pin_calls.fetch_add(1, Ordering::AcqRel);
        self.active_pins.lock().insert(shard_key.to_vec());
        Ok((Arc::clone(&self.store), self.durability.clone()))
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

fn count_sqs_kv_keys(store: &Store) -> usize {
    let snap = store.snapshot().unwrap();
    let msgs = snap.scan_prefix(b"sqsm", None, 128).unwrap().entries.len();
    let dedups = snap.scan_prefix(b"sqsd", None, 128).unwrap().entries.len();
    msgs + dedups
}

fn open_engine(
    store: Arc<Store>,
    router: Arc<InstrumentedSqsRouter>,
    slab: Arc<TestSlab>,
) -> Arc<SqsEngine> {
    let table = Arc::new(TableEngine::new(
        Arc::clone(&store),
        slab.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    ));
    let ensure: Arc<dyn PlatformTableEnsurePort> = table.clone();
    let table_port: Arc<dyn TablePort> = table;
    SqsEngine::open_with_router(router, slab, table_port, ensure, SqsConfig::default())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn barrier_controlled_inflight_send_and_delete_leaves_zero_residual_messages_or_pins() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        Store::new(
            Group::create_image(dir.path().join("sqs-fence.img"), 64 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    );
    let slab = TestSlab::new();
    let router = InstrumentedSqsRouter::new(Arc::clone(&store));
    let engine = open_engine(Arc::clone(&store), Arc::clone(&router), Arc::clone(&slab));

    let created = engine
        .create_queue(&CreateQueueReq {
            queue_name: "raced-q".into(),
            ..Default::default()
        })
        .await
        .unwrap();

    // Warm up the runtime so the sender retains an existing Arc<QueueRuntime>.
    engine
        .send_message(&SendMessageReq {
            queue_url: created.queue_url.clone(),
            message_body: "warmup".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(router.active_pin_count(), 1);

    // Pause the next sender inside `send_message_inner` right before KV commit.
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    router
        .durability
        .arm_put_pause(Arc::clone(&entered), Arc::clone(&release));

    let large_body = "x".repeat(8192); // spills to SlabPort so we also prove 0 leaked blobs
    let send_engine = Arc::clone(&engine);
    let send_url = created.queue_url.clone();
    let send_task = tokio::task::spawn_blocking(move || {
        tokio::runtime::Handle::current().block_on(send_engine.send_message(&SendMessageReq {
            queue_url: send_url,
            message_body: large_body,
            ..Default::default()
        }))
    });

    // Wait until the sender is inside `commit_kv_ops` (holding `write_fence.read()`).
    entered.wait();

    // Start `delete_queue` concurrently while the sender is paused mid-write.
    let del_engine = Arc::clone(&engine);
    let del_url = created.queue_url.clone();
    let del_task = tokio::task::spawn_blocking(move || {
        tokio::runtime::Handle::current()
            .block_on(del_engine.delete_queue(&DeleteQueueReq { queue_url: del_url }))
    });

    // Wait deterministically until `delete_queue` has persisted `deleting = true`, detached/fenced
    // the runtime, and is draining the paused in-flight sender on `write_fence.write()`.
    while engine
        .get_queue_url(&GetQueueUrlReq {
            queue_name: "raced-q".into(),
            ..Default::default()
        })
        .await
        .is_ok()
    {
        assert!(
            !del_task.is_finished(),
            "delete_queue finished before in-flight sender was released"
        );
        tokio::task::yield_now().await;
    }

    // Concurrent lifecycle and send operations arriving while `delete_queue` is draining an
    // in-flight writer MUST fail closed immediately rather than blocking on lifecycle/fence locks
    // or allocating a fresh pin.
    let late_err = engine
        .send_message(&SendMessageReq {
            queue_url: created.queue_url.clone(),
            message_body: "late-sender".into(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(late_err.code, SqsErrorCode::NonExistentQueue);

    let recreate_err = engine
        .create_queue(&CreateQueueReq {
            queue_name: "raced-q".into(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(recreate_err.code, SqsErrorCode::QueueDeletedRecently);

    let attr_err = engine
        .set_queue_attributes(&SetQueueAttributesReq {
            queue_url: created.queue_url.clone(),
            attributes: std::collections::BTreeMap::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(attr_err.code, SqsErrorCode::NonExistentQueue);

    // Release the paused in-flight sender; `delete_queue` must then purge its message and unpin.
    release.wait();
    let _ = send_task.await.unwrap();
    del_task.await.unwrap().unwrap();

    // Exact Zero Residual: 0 messages/dedups in KV, 0 slab blobs, 0 orphan route pins.
    assert_eq!(
        count_sqs_kv_keys(&store),
        0,
        "no post-purge message or dedup keys may survive"
    );
    assert_eq!(slab.live_blobs(), 0, "no slab blobs may leak after delete");
    assert_eq!(
        router.active_pin_count(),
        0,
        "no orphan route pin may survive delete"
    );

    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_senders_racing_delete_never_leave_orphan_pin_or_messages() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        Store::new(
            Group::create_image(dir.path().join("sqs-storm.img"), 64 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    );
    let slab = TestSlab::new();
    let router = InstrumentedSqsRouter::new(Arc::clone(&store));
    let engine = open_engine(Arc::clone(&store), Arc::clone(&router), Arc::clone(&slab));

    for round in 0..8 {
        let qname = format!("storm-q-{round}");
        let created = engine
            .create_queue(&CreateQueueReq {
                queue_name: qname,
                ..Default::default()
            })
            .await
            .unwrap();

        let workers = 8usize;
        let start = Arc::new(Barrier::new(workers + 1));
        let mut handles = Vec::with_capacity(workers + 1);

        for idx in 0..workers {
            let eng = Arc::clone(&engine);
            let url = created.queue_url.clone();
            let bar = Arc::clone(&start);
            handles.push(tokio::task::spawn_blocking(move || {
                bar.wait();
                for j in 0..4 {
                    let _ = tokio::runtime::Handle::current().block_on(eng.send_message(
                        &SendMessageReq {
                            queue_url: url.clone(),
                            message_body: format!("worker-{idx}-msg-{j}"),
                            ..Default::default()
                        },
                    ));
                }
            }));
        }

        let del_eng = Arc::clone(&engine);
        let del_url = created.queue_url.clone();
        let del_bar = Arc::clone(&start);
        let del_handle = tokio::task::spawn_blocking(move || {
            del_bar.wait();
            tokio::runtime::Handle::current()
                .block_on(del_eng.delete_queue(&DeleteQueueReq { queue_url: del_url }))
        });

        for h in handles {
            h.await.unwrap();
        }
        del_handle.await.unwrap().unwrap();

        assert_eq!(count_sqs_kv_keys(&store), 0, "round {round}: residual KV");
        assert_eq!(slab.live_blobs(), 0, "round {round}: residual slab blobs");
        assert_eq!(router.active_pin_count(), 0, "round {round}: orphan pin");
    }

    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_unpin_keeps_durable_deleting_state_across_restart_until_retry_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("sqs-retry.img");
    let store = Arc::new(
        Store::new(
            Group::create_image(&img, 64 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    );
    let slab = TestSlab::new();
    let router = InstrumentedSqsRouter::new(Arc::clone(&store));
    let engine = open_engine(Arc::clone(&store), Arc::clone(&router), Arc::clone(&slab));

    let created = engine
        .create_queue(&CreateQueueReq {
            queue_name: "retry-del-q".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    engine
        .send_message(&SendMessageReq {
            queue_url: created.queue_url.clone(),
            message_body: "y".repeat(8192),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(router.active_pin_count(), 1);

    // Inject transient unpin failure.
    router.fail_unpin.store(true, Ordering::Release);
    let err = engine
        .delete_queue(&DeleteQueueReq {
            queue_url: created.queue_url.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, SqsErrorCode::InternalError);

    // Queue is durably marked deleting: invisible to reads/opens/lists/creates, messages purged.
    assert_eq!(count_sqs_kv_keys(&store), 0);
    assert_eq!(slab.live_blobs(), 0);
    assert_eq!(router.active_pin_count(), 1);
    assert_eq!(
        engine
            .get_queue_url(&GetQueueUrlReq {
                queue_name: "retry-del-q".into(),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code,
        SqsErrorCode::NonExistentQueue
    );
    assert!(
        engine
            .list_queues(&ListQueuesReq::default())
            .await
            .unwrap()
            .queue_urls
            .is_empty()
    );
    assert_eq!(
        engine
            .create_queue(&CreateQueueReq {
                queue_name: "retry-del-q".into(),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code,
        SqsErrorCode::QueueDeletedRecently
    );
    engine.shutdown().await;

    // Simulate process restart with a fresh SqsEngine over the same Store + TableEngine.
    let reopened = open_engine(Arc::clone(&store), Arc::clone(&router), Arc::clone(&slab));
    assert_eq!(
        reopened
            .send_message(&SendMessageReq {
                queue_url: created.queue_url.clone(),
                message_body: "after-restart".into(),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code,
        SqsErrorCode::NonExistentQueue
    );
    assert_eq!(
        reopened
            .create_queue(&CreateQueueReq {
                queue_name: "retry-del-q".into(),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code,
        SqsErrorCode::QueueDeletedRecently
    );

    // Clear the transient unpin fault and retry `delete_queue`: must complete cleanly.
    router.fail_unpin.store(false, Ordering::Release);
    reopened
        .delete_queue(&DeleteQueueReq {
            queue_url: created.queue_url.clone(),
        })
        .await
        .unwrap();
    assert_eq!(router.active_pin_count(), 0);
    assert_eq!(count_sqs_kv_keys(&store), 0);
    assert_eq!(slab.live_blobs(), 0);

    // After tombstone removal, creating a fresh queue with the same name succeeds.
    reopened
        .create_queue(&CreateQueueReq {
            queue_name: "retry-del-q".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    reopened.shutdown().await;
}
