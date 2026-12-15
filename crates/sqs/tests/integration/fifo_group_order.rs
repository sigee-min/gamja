//! Regression coverage for #515: FIFO `MessageGroupId` ordering across writers sharing one
//! queue store. A per-group durable head record is the single sequence/visibility authority.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use contracts::{
    slab::{CompactReport, ExtentPtr, SlabPort},
    sqs::{
        CreateQueueReq, DeleteMessageReq, GetQueueAttributesReq, ReceiveMessageReq, SendMessageReq,
        SqsMessage, SqsPort,
    },
    storage::{KvBatchOp, KvCommitStatus, KvDurabilityPort, Tkv1Limits, decode_tkv1_ops},
    table::{PlatformTableEnsurePort, TablePort},
};
use model::{Error, Result, cdc::Sketch};
use sqs::{SqsConfig, SqsEngine, cell::store::SqsStoreRouter};
use std::{
    collections::BTreeMap,
    io::Read,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use table::engine::TableEngine;
use volume::{KvGuard, KvOp, Limits, Store, device::Group};

const GROUP: &str = "orders";

/// Bodies stay below the slab spill threshold, so payloads are always inline.
struct InlineOnlySlab;
impl SlabPort for InlineOnlySlab {
    fn put(&self, _: &[u8]) -> Result<ExtentPtr> {
        Err(Error::InvalidArgument("inline-only test slab".into()))
    }
    fn put_batch(&self, _: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        Err(Error::InvalidArgument("inline-only test slab".into()))
    }
    fn put_stream(&self, _: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        Err(Error::InvalidArgument("inline-only test slab".into()))
    }
    fn put_aligned(&self, _: &[u8], _: usize) -> Result<Vec<ExtentPtr>> {
        Err(Error::InvalidArgument("inline-only test slab".into()))
    }
    fn pin(&self, p: &ExtentPtr) -> Result<ExtentPtr> {
        Ok(*p)
    }
    fn get(&self, _: &ExtentPtr) -> Result<Bytes> {
        Err(Error::InvalidArgument("inline-only test slab".into()))
    }
    fn get_batch(&self, _: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        Err(Error::InvalidArgument("inline-only test slab".into()))
    }
    fn release(&self, _: &ExtentPtr) -> Result<()> {
        Ok(())
    }
    fn compact(&self) -> Result<CompactReport> {
        Err(Error::InvalidArgument("inline-only test slab".into()))
    }
}

enum GateMode {
    /// Pause the first conditional commit until released, then apply it.
    Pause {
        arrived: Arc<Barrier>,
        release: Arc<Barrier>,
    },
    /// Fail the first conditional commit before it reaches the store (crash before commit).
    CrashBeforeCommit,
}

/// Durability port applying TKV1 batches to the shared store, intercepting the first
/// conditional (FIFO) commit of one writer.
struct GatedDurability {
    store: Arc<Store>,
    mode: GateMode,
    fired: AtomicBool,
}

impl KvDurabilityPort for GatedDurability {
    fn commit_conditional_kv_ops(&self, _scope_id: u64, encoded: &[u8]) -> Result<KvCommitStatus> {
        let decoded = decode_tkv1_ops(encoded, &Tkv1Limits::default(), |_| true)?;
        if decoded
            .iter()
            .any(|op| matches!(op, KvBatchOp::Put(k, _) if k.starts_with(b"SQS1\0m\0")))
            && !self.fired.swap(true, Ordering::AcqRel)
        {
            match &self.mode {
                GateMode::Pause { arrived, release } => {
                    arrived.wait();
                    release.wait();
                }
                GateMode::CrashBeforeCommit => {
                    return Err(Error::Conflict("simulated crash before commit".into()));
                }
            }
        }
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
        let applied = self
            .store
            .commit_kv_ops_checked(&guards, &ops, Duration::from_secs(5))?;
        Ok(if applied {
            KvCommitStatus::Committed
        } else {
            KvCommitStatus::ConditionFailed
        })
    }
}

struct GatedRouter {
    store: Arc<Store>,
    durability: Arc<dyn KvDurabilityPort>,
}

impl SqsStoreRouter for GatedRouter {
    fn open_queue_handles(&self, _: &[u8]) -> Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
        Ok((Arc::clone(&self.store), Arc::clone(&self.durability)))
    }
}

struct Harness {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    slab: Arc<dyn SlabPort>,
    table: Arc<dyn TablePort>,
    ensure: Arc<dyn PlatformTableEnsurePort>,
}

impl Harness {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            Store::new(
                Group::create_image(dir.path().join("fifo-order.img"), 64 << 20).unwrap(),
                Limits::default(),
            )
            .unwrap(),
        );
        let slab: Arc<dyn SlabPort> = Arc::new(InlineOnlySlab);
        let engine = Arc::new(TableEngine::new(
            Arc::clone(&store),
            Arc::clone(&slab),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
        Self {
            _dir: dir,
            store,
            slab,
            table: engine.clone(),
            ensure: engine,
        }
    }

    fn config() -> SqsConfig {
        SqsConfig {
            purge_cooldown_secs: 0,
            ..SqsConfig::default()
        }
    }

    fn engine(&self) -> Arc<SqsEngine> {
        SqsEngine::open(
            Arc::clone(&self.store),
            Arc::clone(&self.slab),
            Arc::clone(&self.table),
            Arc::clone(&self.ensure),
            Self::config(),
        )
    }

    fn gated_engine(&self, mode: GateMode) -> Arc<SqsEngine> {
        let durability: Arc<dyn KvDurabilityPort> = Arc::new(GatedDurability {
            store: Arc::clone(&self.store),
            mode,
            fired: AtomicBool::new(false),
        });
        SqsEngine::open_with_router(
            Arc::new(GatedRouter {
                store: Arc::clone(&self.store),
                durability,
            }),
            Arc::clone(&self.slab),
            Arc::clone(&self.table),
            Arc::clone(&self.ensure),
            Self::config(),
        )
    }
}

async fn create_fifo(engine: &SqsEngine, name: &str) -> String {
    engine
        .create_queue(&CreateQueueReq {
            queue_name: name.into(),
            attributes: BTreeMap::from([("FifoQueue".into(), "true".into())]),
            ..Default::default()
        })
        .await
        .unwrap()
        .queue_url
}

/// Open the engine's queue runtime at the current durable state.
async fn warm(engine: &SqsEngine, url: &str) {
    engine
        .get_queue_attributes(&GetQueueAttributesReq {
            queue_url: url.into(),
            attribute_names: vec!["ApproximateNumberOfMessages".into()],
        })
        .await
        .unwrap();
}

fn send_req(url: &str, group: &str, body: &str) -> SendMessageReq {
    SendMessageReq {
        queue_url: url.into(),
        message_body: body.into(),
        message_group_id: Some(group.into()),
        message_deduplication_id: Some(format!("dedup-{body}")),
        ..Default::default()
    }
}

async fn send(engine: &SqsEngine, url: &str, group: &str, body: &str) -> u64 {
    engine
        .send_message(&send_req(url, group, body))
        .await
        .unwrap()
        .sequence_number
        .unwrap()
        .parse()
        .unwrap()
}

async fn receive_one(engine: &SqsEngine, url: &str) -> Option<SqsMessage> {
    let mut resp = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: url.into(),
            max_number_of_messages: Some(1),
            attribute_names: vec!["SequenceNumber".into(), "MessageGroupId".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(resp.messages.len() <= 1);
    resp.messages.pop()
}

async fn delete(engine: &SqsEngine, url: &str, msg: &SqsMessage) {
    engine
        .delete_message(&DeleteMessageReq {
            queue_url: url.into(),
            receipt_handle: msg.receipt_handle.clone(),
        })
        .await
        .unwrap();
}

fn seq_of(msg: &SqsMessage) -> u64 {
    msg.attributes["SequenceNumber"].parse().unwrap()
}

/// Drain the queue through `engine`, asserting strictly increasing SequenceNumbers per group.
async fn drain_in_order(engine: &SqsEngine, url: &str) -> Vec<String> {
    let mut bodies = Vec::new();
    let mut last: BTreeMap<String, u64> = BTreeMap::new();
    while let Some(msg) = receive_one(engine, url).await {
        let seq = seq_of(&msg);
        let group = msg.attributes["MessageGroupId"].clone();
        let prev = last.insert(group.clone(), seq).unwrap_or(0);
        assert!(
            seq > prev,
            "group {group}: SequenceNumber {seq} received after {prev}"
        );
        bodies.push(msg.body.clone());
        delete(engine, url, &msg).await;
    }
    bodies
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lower_sequence_send_committing_after_higher_send_is_resequenced_and_gated() {
    let h = Harness::new();
    let (arrived, release) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    let slow = h.gated_engine(GateMode::Pause {
        arrived: Arc::clone(&arrived),
        release: Arc::clone(&release),
    });
    let fast = h.engine();
    let url = create_fifo(&fast, "order-gate.fifo").await;
    warm(&slow, &url).await;
    warm(&fast, &url).await;
    // Advance the fast writer's counter so its next send takes a higher sequence than the
    // slow writer's pending send (both runtimes opened at the same initial state).
    for i in 0..3 {
        send(&fast, &url, "other", &format!("other-{i}")).await;
    }

    let slow_task = {
        let slow = Arc::clone(&slow);
        let url = url.clone();
        tokio::spawn(async move { send(&slow, &url, GROUP, "first").await })
    };
    // The slow send has observed the group head and allocated its sequence; it is paused
    // just before its durable commit.
    tokio::task::spawn_blocking(move || arrived.wait())
        .await
        .unwrap();
    let fast_seq = send(&fast, &url, GROUP, "second").await;
    tokio::task::spawn_blocking(move || release.wait())
        .await
        .unwrap();
    let slow_seq = slow_task.await.unwrap();
    assert!(
        slow_seq > fast_seq,
        "a send committing after another in the same group must take a higher SequenceNumber \
         ({slow_seq} <= {fast_seq})"
    );

    // The slow writer must not expose its later message while the earlier one, committed by
    // another writer, is still pending in the shared store.
    for _ in 0..3 {
        let got = receive_one(&slow, &url).await;
        assert!(
            got.as_ref().is_none_or(|m| m.body.starts_with("other")),
            "later group message visible before earlier pending one: {got:?}"
        );
        if let Some(m) = got {
            delete(&slow, &url, &m).await;
        }
    }

    // Resolving the earlier message (received and deleted through its writer) unblocks the group.
    let mut earlier = None;
    while let Some(m) = receive_one(&fast, &url).await {
        if m.body == "second" {
            earlier = Some(m);
            break;
        }
        delete(&fast, &url, &m).await;
    }
    let earlier = earlier.expect("earlier group message must be receivable by its writer");
    assert_eq!(seq_of(&earlier), fast_seq);
    delete(&fast, &url, &earlier).await;

    let later = receive_one(&slow, &url)
        .await
        .expect("later message unblocks");
    assert_eq!(later.body, "first");
    assert_eq!(seq_of(&later), slow_seq);
    delete(&slow, &url, &later).await;

    slow.shutdown().await;
    fast.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fresh_reader_sees_pending_lower_send_order_after_writers_interleave() {
    let h = Harness::new();
    let (arrived, release) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    let slow = h.gated_engine(GateMode::Pause {
        arrived: Arc::clone(&arrived),
        release: Arc::clone(&release),
    });
    let fast = h.engine();
    let url = create_fifo(&fast, "order-reader.fifo").await;
    warm(&slow, &url).await;
    warm(&fast, &url).await;
    for i in 0..5 {
        send(&fast, &url, "other", &format!("other-{i}")).await;
    }
    let slow_task = {
        let slow = Arc::clone(&slow);
        let url = url.clone();
        tokio::spawn(async move { send(&slow, &url, GROUP, "a").await })
    };
    tokio::task::spawn_blocking(move || arrived.wait())
        .await
        .unwrap();
    send(&fast, &url, GROUP, "b").await;
    send(&fast, &url, GROUP, "c").await;
    tokio::task::spawn_blocking(move || release.wait())
        .await
        .unwrap();
    slow_task.await.unwrap();
    send(&fast, &url, GROUP, "d").await;

    // A runtime opened from the shared store receives the group in commit (= sequence) order.
    let reader = h.engine();
    let bodies = drain_in_order(&reader, &url).await;
    let group_bodies: Vec<&str> = bodies
        .iter()
        .map(String::as_str)
        .filter(|b| !b.starts_with("other"))
        .collect();
    assert_eq!(group_bodies, ["b", "c", "a", "d"]);

    reader.shutdown().await;
    slow.shutdown().await;
    fast.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_sends_from_separate_engines_receive_in_strict_sequence_order() {
    let h = Harness::new();
    let engines: Vec<Arc<SqsEngine>> = (0..4).map(|_| h.engine()).collect();
    let url = create_fifo(&engines[0], "order-concurrent.fifo").await;
    for e in &engines {
        warm(e, &url).await;
    }
    let barrier = Arc::new(tokio::sync::Barrier::new(engines.len()));
    let mut tasks = Vec::new();
    for (w, e) in engines.iter().enumerate() {
        let (e, url, barrier) = (Arc::clone(e), url.clone(), Arc::clone(&barrier));
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            let mut seqs = Vec::new();
            for i in 0..8 {
                seqs.push(send(&e, &url, GROUP, &format!("w{w}-{i}")).await);
            }
            seqs
        }));
    }
    for t in tasks {
        let seqs = t.await.unwrap();
        assert!(seqs.windows(2).all(|p| p[0] < p[1]));
    }

    let reader = h.engine();
    let bodies = drain_in_order(&reader, &url).await;
    assert_eq!(bodies.len(), 32);
    for w in 0..4 {
        let mine: Vec<&String> = bodies
            .iter()
            .filter(|b| b.starts_with(&format!("w{w}-")))
            .collect();
        let expected: Vec<String> = (0..8).map(|i| format!("w{w}-{i}")).collect();
        assert_eq!(mine, expected.iter().collect::<Vec<_>>());
    }
    reader.shutdown().await;
    for e in engines {
        e.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_before_commit_leaves_no_head_or_gap_and_retry_after_restart_stays_ordered() {
    let h = Harness::new();
    let crashing = h.gated_engine(GateMode::CrashBeforeCommit);
    let url = create_fifo(&crashing, "order-crash.fifo").await;
    warm(&crashing, &url).await;
    assert!(
        crashing
            .send_message(&send_req(&url, GROUP, "x"))
            .await
            .is_err(),
        "the crashed commit must fail the send"
    );
    crashing.shutdown().await;

    // Restart: a fresh runtime sees neither the message nor an advanced group head, so the
    // retried send and its successors are received contiguously in order.
    let restarted = h.engine();
    warm(&restarted, &url).await;
    assert!(receive_one(&restarted, &url).await.is_none());
    let x = send(&restarted, &url, GROUP, "x").await;
    let y = send(&restarted, &url, GROUP, "y").await;
    assert!(x < y);
    restarted.shutdown().await;

    let reader = h.engine();
    assert_eq!(drain_in_order(&reader, &url).await, ["x", "y"]);
    reader.shutdown().await;
}

async fn receive_batch(engine: &SqsEngine, url: &str) -> Vec<SqsMessage> {
    engine
        .receive_message(&ReceiveMessageReq {
            queue_url: url.into(),
            max_number_of_messages: Some(10),
            attribute_names: vec!["SequenceNumber".into(), "MessageGroupId".into()],
            ..Default::default()
        })
        .await
        .unwrap()
        .messages
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch_receive_withholds_messages_above_unknown_interleaved_foreign_predecessor() {
    let h = Harness::new();
    let x = h.engine();
    let y = h.engine();
    let url = create_fifo(&x, "order-batch.fifo").await;
    warm(&x, &url).await;
    warm(&y, &url).await;
    // Interleaved writers on one group: x -> y -> x. `x` never loads y's message, so its
    // later send carries a foreign floor at y's sequence.
    let a1 = send(&x, &url, GROUP, "a1").await;
    let b2 = send(&y, &url, GROUP, "b2").await;
    let a3 = send(&x, &url, GROUP, "a3").await;
    assert!(a1 < b2 && b2 < a3);

    // A multi-message batch may deliver a1 (below the unknown b2) but never a3 (above it).
    let first = receive_batch(&x, &url).await;
    let bodies: Vec<&str> = first.iter().map(|m| m.body.as_str()).collect();
    assert_eq!(bodies, ["a1"], "batch skipped pending foreign predecessor");
    delete(&x, &url, &first[0]).await;
    assert!(
        receive_batch(&x, &url).await.is_empty(),
        "a3 must stay withheld while b2 is pending"
    );

    // Resolving b2 through its writer unblocks a3 in a batch receive on x.
    let second = receive_batch(&y, &url).await;
    assert_eq!(
        second.iter().map(|m| m.body.as_str()).collect::<Vec<_>>(),
        ["b2"]
    );
    delete(&y, &url, &second[0]).await;
    let third = receive_batch(&x, &url).await;
    assert_eq!(
        third.iter().map(seq_of).collect::<Vec<_>>(),
        [a3],
        "a3 delivered once its predecessor resolved"
    );
    delete(&x, &url, &third[0]).await;

    x.shutdown().await;
    y.shutdown().await;
}
