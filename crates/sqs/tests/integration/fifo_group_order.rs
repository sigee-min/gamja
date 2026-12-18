//! Regression coverage for #515: FIFO `MessageGroupId` ordering across writers sharing one queue store.

use crate::support::{
    StaticRouter, apply_tkv1, create_q, create_store, del_msg, fast_config, open_engine,
    open_engine_with_router, q_attrs, recv_msgs,
};
use contracts::{
    slab::SlabPort,
    sqs::{SendMessageReq, SqsMessage, SqsPort},
    storage::{KvBatchOp, KvCommitStatus, KvDurabilityPort, Tkv1Limits, decode_tkv1_ops},
    test_support::InlineOnly,
};
use model::{Error, Result};
use sqs::SqsEngine;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    },
};
use table::engine::TableEngine;
use volume::Store;

const GROUP: &str = "orders";

enum GateMode {
    Pause(Arc<Barrier>, Arc<Barrier>),
    CrashBeforeCommit,
}

struct GatedDurability {
    store: Arc<Store>,
    mode: GateMode,
    fired: AtomicBool,
}

impl KvDurabilityPort for GatedDurability {
    fn commit_conditional_kv_ops(&self, _scope: u64, encoded: &[u8]) -> Result<KvCommitStatus> {
        let decoded = decode_tkv1_ops(encoded, &Tkv1Limits::default(), |_| true)?;
        if decoded
            .iter()
            .any(|op| matches!(op, KvBatchOp::Put(k, _) if k.starts_with(b"SQS1\0m\0")))
            && !self.fired.swap(true, Ordering::AcqRel)
        {
            match &self.mode {
                GateMode::Pause(arrived, release) => {
                    arrived.wait();
                    release.wait();
                }
                GateMode::CrashBeforeCommit => {
                    return Err(Error::Conflict("simulated crash before commit".into()));
                }
            }
        }
        Ok(if apply_tkv1(&self.store, encoded)? {
            KvCommitStatus::Committed
        } else {
            KvCommitStatus::ConditionFailed
        })
    }
}

struct Harness {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    slab: Arc<dyn SlabPort>,
    table: Arc<TableEngine>,
}

impl Harness {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = create_store(dir.path(), "fifo-order.img", 64);
        let slab: Arc<dyn SlabPort> = Arc::new(InlineOnly);
        let table = Arc::new(TableEngine::new(Arc::clone(&store), Arc::clone(&slab)));
        Self {
            _dir: dir,
            store,
            slab,
            table,
        }
    }

    fn engine(&self) -> Arc<SqsEngine> {
        open_engine(
            Arc::clone(&self.store),
            Arc::clone(&self.slab),
            Arc::clone(&self.table),
            fast_config(),
        )
    }

    fn gated_engine(&self, mode: GateMode) -> Arc<SqsEngine> {
        let durability: Arc<dyn KvDurabilityPort> = Arc::new(GatedDurability {
            store: Arc::clone(&self.store),
            mode,
            fired: AtomicBool::new(false),
        });
        open_engine_with_router(
            Arc::new(StaticRouter {
                store: Arc::clone(&self.store),
                durability,
            }),
            Arc::clone(&self.slab),
            Arc::clone(&self.table),
            fast_config(),
        )
    }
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

fn seq_of(msg: &SqsMessage) -> u64 {
    msg.attributes["SequenceNumber"].parse().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lower_sequence_send_committing_after_higher_send_is_resequenced_and_gated() {
    let h = Harness::new();
    let (arrived, release) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    let slow = h.gated_engine(GateMode::Pause(Arc::clone(&arrived), Arc::clone(&release)));
    let fast = h.engine();
    let url = create_q(
        &fast,
        "order-gate.fifo",
        BTreeMap::from([("FifoQueue".into(), "true".into())]),
    )
    .await
    .queue_url;
    let _ = (q_attrs(&slow, &url).await, q_attrs(&fast, &url).await);
    for i in 0..3 {
        send(&fast, &url, "other", &format!("other-{i}")).await;
    }

    let (s, u) = (Arc::clone(&slow), url.clone());
    let slow_task = tokio::spawn(async move { send(&s, &u, GROUP, "first").await });
    tokio::task::spawn_blocking(move || arrived.wait())
        .await
        .unwrap();
    let fast_seq = send(&fast, &url, GROUP, "second").await;
    tokio::task::spawn_blocking(move || release.wait())
        .await
        .unwrap();
    let slow_seq = slow_task.await.unwrap();
    assert!(slow_seq > fast_seq);

    for _ in 0..3 {
        let got = recv_msgs(&slow, &url, 1, None, None).await.pop();
        assert!(got.as_ref().is_none_or(|m| m.body.starts_with("other")));
        if let Some(m) = got {
            del_msg(&slow, &url, &m.receipt_handle).await;
        }
    }

    let mut earlier = None;
    while let Some(m) = recv_msgs(&fast, &url, 1, None, None).await.pop() {
        if m.body == "second" {
            earlier = Some(m);
            break;
        }
        del_msg(&fast, &url, &m.receipt_handle).await;
    }
    let earlier = earlier.expect("earlier message receivable");
    assert_eq!(seq_of(&earlier), fast_seq);
    del_msg(&fast, &url, &earlier.receipt_handle).await;

    let later = recv_msgs(&slow, &url, 1, None, None)
        .await
        .pop()
        .expect("later unblocks");
    assert_eq!((later.body.as_str(), seq_of(&later)), ("first", slow_seq));
    del_msg(&slow, &url, &later.receipt_handle).await;
    slow.shutdown().await;
    fast.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_before_commit_leaves_no_head_or_gap_and_retry_after_restart_stays_ordered() {
    let h = Harness::new();
    let crashing = h.gated_engine(GateMode::CrashBeforeCommit);
    let url = create_q(
        &crashing,
        "order-crash.fifo",
        BTreeMap::from([("FifoQueue".into(), "true".into())]),
    )
    .await
    .queue_url;
    let _ = q_attrs(&crashing, &url).await;
    assert!(
        crashing
            .send_message(&send_req(&url, GROUP, "x"))
            .await
            .is_err()
    );
    crashing.shutdown().await;

    let restarted = h.engine();
    let _ = q_attrs(&restarted, &url).await;
    assert!(recv_msgs(&restarted, &url, 1, None, None).await.is_empty());
    let (x, y) = (
        send(&restarted, &url, GROUP, "x").await,
        send(&restarted, &url, GROUP, "y").await,
    );
    assert!(x < y);
    restarted.shutdown().await;

    let reader = h.engine();
    let (mut bodies, mut last) = (Vec::new(), BTreeMap::<String, u64>::new());
    while let Some(msg) = recv_msgs(&reader, &url, 1, None, None).await.pop() {
        let seq = seq_of(&msg);
        assert!(
            seq > last
                .insert(msg.attributes["MessageGroupId"].clone(), seq)
                .unwrap_or(0)
        );
        bodies.push(msg.body);
        del_msg(&reader, &url, &msg.receipt_handle).await;
    }
    assert_eq!(bodies, ["x", "y"]);
    reader.shutdown().await;
}
