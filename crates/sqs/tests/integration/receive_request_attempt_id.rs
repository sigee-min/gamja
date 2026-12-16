#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Controlled-clock regression tests for #2684: FIFO `ReceiveRequestAttemptId`
//! replay, visibility reset, concurrent retry serialization, invalidation,
//! five-minute window, queue incarnation scoping, timer-retry interaction,
//! restart/ownership move behavior, and input validation.

use contracts::{
    slab::SlabPort,
    sqs::{
        ChangeMessageVisibilityReq, CreateQueueReq, DeleteMessageReq, DeleteQueueReq,
        GetQueueAttributesReq, PurgeQueueReq, ReceiveMessageReq, SendMessageReq, SqsErrorCode,
        SqsPort,
    },
    table::{
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, EnsurePlatformTablesReply,
        EnsurePlatformTablesRequest, GetItemReq, GetItemResp, PlatformTableEnsurePort,
        PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
        TableId, TableMetricsSnapshot, TablePort, TransactWriteReq, TransactWriteResp,
        UpdateItemReq, UpdateItemResp,
    },
    test_support::ContentSlab,
};
use model::{Error as ModelError, Result as ModelResult, time::Clock};
use parking_lot::Mutex;
use sqs::{SqsConfig, SqsEngine};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use table::engine::TableEngine;
use tokio::sync::Barrier;
use volume::{Limits, Store, device::Group};

struct ManualClock(AtomicU64);

impl ManualClock {
    fn new(now_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(now_ms)))
    }

    fn advance_ms(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct FaultTablePort {
    inner: Arc<TableEngine>,
    fail_by_queue: Mutex<HashMap<String, usize>>,
}

impl FaultTablePort {
    fn new(inner: Arc<TableEngine>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            fail_by_queue: Mutex::new(HashMap::new()),
        })
    }

    fn fail_next_get_for(&self, queue_name: &str, count: usize) {
        self.fail_by_queue
            .lock()
            .insert(queue_name.to_owned(), count);
    }
}

impl TablePort for FaultTablePort {
    fn put_item(&self, req: &PutItemReq) -> ModelResult<PutItemResp> {
        self.inner.put_item(req)
    }

    fn get_item(&self, req: &GetItemReq) -> ModelResult<GetItemResp> {
        self.inner.get_item(req)
    }

    fn get_settled_item(&self, req: &GetItemReq) -> ModelResult<GetItemResp> {
        if let Some(contracts::table::KeyScalar::String(ref sk)) = req.key.sk {
            let mut map = self.fail_by_queue.lock();
            if let Some(rem) = map.get_mut(sk)
                && *rem > 0
            {
                *rem -= 1;
                if *rem == 0 {
                    map.remove(sk);
                }
                return Err(ModelError::Io(std::io::Error::other(
                    "injected transient catalog lookup failure",
                )));
            }
        }
        self.inner.get_settled_item(req)
    }

    fn update_item(&self, req: &UpdateItemReq) -> ModelResult<UpdateItemResp> {
        self.inner.update_item(req)
    }

    fn delete_item(&self, req: &DeleteItemReq) -> ModelResult<DeleteItemResp> {
        self.inner.delete_item(req)
    }

    fn query(&self, req: &QueryReq) -> ModelResult<QueryResp> {
        self.inner.query(req)
    }

    fn query_settled(&self, req: &QueryReq) -> ModelResult<QueryResp> {
        self.inner.query_settled(req)
    }

    fn batch_get(&self, req: &BatchGetReq) -> ModelResult<BatchGetResp> {
        self.inner.batch_get(req)
    }

    fn batch_write(&self, req: &BatchWriteReq) -> ModelResult<BatchWriteResp> {
        self.inner.batch_write(req)
    }

    fn transact_write(&self, req: &TransactWriteReq) -> ModelResult<TransactWriteResp> {
        self.inner.transact_write(req)
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> ModelResult<PrepareTransactResp> {
        self.inner.prepare_transact_item(req)
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> ModelResult<()> {
        self.inner.commit_transact(req)
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> ModelResult<()> {
        self.inner.abort_transact(req)
    }

    fn table_metrics(&self, table_id: TableId) -> ModelResult<TableMetricsSnapshot> {
        self.inner.table_metrics(table_id)
    }
}

impl PlatformTableEnsurePort for FaultTablePort {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> ModelResult<EnsurePlatformTablesReply> {
        self.inner.ensure_platform_tables(req)
    }
}

struct Harness {
    _dir: tempfile::TempDir,
    cell_store: Arc<Store>,
    slab: Arc<dyn SlabPort>,
    fault_table: Arc<FaultTablePort>,
    clock: Arc<ManualClock>,
    engine: Arc<SqsEngine>,
}

impl Harness {
    async fn new() -> Self {
        Self::with_config(SqsConfig {
            purge_cooldown_secs: 0,
            ..SqsConfig::default()
        })
        .await
    }

    async fn with_config(config: SqsConfig) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let table_store = Arc::new(
            Store::new(
                Group::create_image(dir.path().join("cat.img"), 16 << 20).unwrap(),
                Limits::default(),
            )
            .unwrap(),
        );
        let cell_store = Arc::new(
            Store::new(
                Group::create_image(dir.path().join("cell.img"), 32 << 20).unwrap(),
                Limits::default(),
            )
            .unwrap(),
        );
        let slab: Arc<dyn SlabPort> = Arc::new(ContentSlab::default());
        let table_engine = Arc::new(TableEngine::new(table_store, Arc::clone(&slab)));
        let fault_table = FaultTablePort::new(table_engine);
        let clock = ManualClock::new(100_000_000);
        let engine = SqsEngine::open_with_clock(
            Arc::clone(&cell_store),
            Arc::clone(&slab),
            fault_table.clone(),
            fault_table.clone(),
            config,
            clock.clone(),
        );
        engine.shutdown().await;
        Self {
            _dir: dir,
            cell_store,
            slab,
            fault_table,
            clock,
            engine,
        }
    }

    async fn reopen_engine(&self, config: SqsConfig) -> Arc<SqsEngine> {
        let engine = SqsEngine::open_with_clock(
            Arc::clone(&self.cell_store),
            Arc::clone(&self.slab),
            self.fault_table.clone(),
            self.fault_table.clone(),
            config,
            self.clock.clone(),
        );
        engine.shutdown().await;
        engine
    }

    async fn create_fifo(&self, name: &str, extra_attrs: BTreeMap<String, String>) -> String {
        let mut attrs = extra_attrs;
        attrs.insert("FifoQueue".into(), "true".into());
        self.engine
            .create_queue(&CreateQueueReq {
                namespace: "root".into(),
                queue_name: name.into(),
                attributes: attrs,
                ..Default::default()
            })
            .await
            .unwrap()
            .queue_url
    }

    async fn create_standard(&self, name: &str) -> String {
        self.engine
            .create_queue(&CreateQueueReq {
                namespace: "root".into(),
                queue_name: name.into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .queue_url
    }

    async fn send_fifo(&self, queue_url: &str, group: &str, dedup: &str, body: &str) -> String {
        self.engine
            .send_message(&SendMessageReq {
                queue_url: queue_url.into(),
                message_body: body.into(),
                message_group_id: Some(group.into()),
                message_deduplication_id: Some(dedup.into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .message_id
    }

    async fn recv_attempt(
        &self,
        queue_url: &str,
        attempt_id: Option<&str>,
        max: u32,
        vis: Option<u32>,
    ) -> Vec<contracts::sqs::SqsMessage> {
        self.engine
            .receive_message(&ReceiveMessageReq {
                queue_url: queue_url.into(),
                attribute_names: vec!["All".into()],
                max_number_of_messages: Some(max),
                visibility_timeout: vis,
                wait_time_seconds: Some(0),
                receive_request_attempt_id: attempt_id.map(str::to_owned),
                ..Default::default()
            })
            .await
            .unwrap()
            .messages
    }
}

#[tokio::test]
async fn fifo_immediate_retry_replays_identical_message_receipt_count_and_resets_visibility() {
    let h = Harness::new().await;
    let url = h.create_fifo("attempt-basic.fifo", BTreeMap::new()).await;
    let sent_id = h.send_fifo(&url, "g1", "d1", "only-once-payload").await;

    // Initial receive with 30s visibility timeout.
    let first = h.recv_attempt(&url, Some("att-1"), 1, Some(30)).await;
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].message_id, sent_id);
    assert_eq!(first[0].body, "only-once-payload");
    assert_eq!(first[0].attributes["ApproximateReceiveCount"], "1");

    // Immediate retry with the same ReceiveRequestAttemptId replays identically.
    let immediate_retry = h.recv_attempt(&url, Some("att-1"), 1, Some(30)).await;
    assert_eq!(immediate_retry.len(), 1);
    assert_eq!(immediate_retry[0].message_id, first[0].message_id);
    assert_eq!(immediate_retry[0].receipt_handle, first[0].receipt_handle);
    assert_eq!(immediate_retry[0].body, first[0].body);
    assert_eq!(
        immediate_retry[0].attributes["ApproximateReceiveCount"],
        "1"
    );

    // Advance 15s (still within 30s visibility), retry -> resets visibility deadline to t=+45s.
    h.clock.advance_ms(15_000);
    let mid_retry = h.recv_attempt(&url, Some("att-1"), 1, Some(30)).await;
    assert_eq!(mid_retry.len(), 1);
    assert_eq!(mid_retry[0].message_id, first[0].message_id);
    assert_eq!(mid_retry[0].receipt_handle, first[0].receipt_handle);
    assert_eq!(mid_retry[0].attributes["ApproximateReceiveCount"], "1");

    // Advance to t=+35s (past original 30s deadline, before reset 45s deadline).
    // Message must still be invisible and still replayable.
    h.clock.advance_ms(20_000);
    h.engine.drive_wheel_once();
    let other_recv = h.recv_attempt(&url, None, 1, Some(30)).await;
    assert!(
        other_recv.is_empty(),
        "reset visibility must keep message invisible past original 30s deadline"
    );
    let attrs = h
        .engine
        .get_queue_attributes(&GetQueueAttributesReq {
            queue_url: url.clone(),
            attribute_names: vec!["All".into()],
        })
        .await
        .unwrap();
    assert_eq!(
        attrs.attributes["ApproximateNumberOfMessagesNotVisible"],
        "1"
    );

    // Advance past the reset 45s deadline (to t=+46s) and drive wheel -> message expires.
    h.clock.advance_ms(11_000);
    h.engine.drive_wheel_once();

    // Retrying with the same ID after visibility expiry must NOT replay the stale handle;
    // it must perform a normal redelivery with incremented receive count and fresh handle.
    let redelivered = h.recv_attempt(&url, Some("att-1"), 1, Some(30)).await;
    assert_eq!(redelivered.len(), 1);
    assert_eq!(redelivered[0].message_id, first[0].message_id);
    assert_ne!(
        redelivered[0].receipt_handle, first[0].receipt_handle,
        "expired delivery must never replay stale receipt handle"
    );
    assert_eq!(redelivered[0].attributes["ApproximateReceiveCount"], "2");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_retries_serialize_and_replay_single_delivery() {
    let h = Arc::new(Harness::new().await);
    let url = h
        .create_fifo("attempt-concurrent.fifo", BTreeMap::new())
        .await;
    h.send_fifo(&url, "g1", "d1", "m1").await;
    h.send_fifo(&url, "g1", "d2", "m2").await;
    h.send_fifo(&url, "g2", "d3", "m3").await;

    const CALLERS: usize = 8;
    let barrier = Arc::new(Barrier::new(CALLERS));
    let mut tasks = Vec::with_capacity(CALLERS);
    for _ in 0..CALLERS {
        let h = Arc::clone(&h);
        let url = url.clone();
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            h.recv_attempt(&url, Some("shared-att"), 1, Some(30)).await
        }));
    }

    let mut results = Vec::with_capacity(CALLERS);
    for t in tasks {
        results.push(t.await.unwrap());
    }

    let expected = &results[0];
    assert_eq!(
        expected.len(),
        1,
        "initial concurrent caller must get 1 message"
    );
    for (idx, got) in results.iter().enumerate() {
        assert_eq!(
            got.len(),
            1,
            "caller {idx} must get replayed message, not empty"
        );
        assert_eq!(got[0].message_id, expected[0].message_id, "caller {idx}");
        assert_eq!(
            got[0].receipt_handle, expected[0].receipt_handle,
            "caller {idx}"
        );
        assert_eq!(
            got[0].attributes["ApproximateReceiveCount"], "1",
            "caller {idx}"
        );
    }

    // Only one message was consumed; the other two remain ready (g2 has m3 ready).
    let remaining = h
        .recv_attempt(&url, Some("distinct-att"), 10, Some(30))
        .await;
    assert_eq!(remaining.len(), 1);
    assert_ne!(remaining[0].message_id, expected[0].message_id);
}

#[tokio::test]
async fn multi_message_batch_preserves_order_and_invalidates_on_delete_or_visibility_change() {
    let h = Harness::new().await;
    let url = h.create_fifo("attempt-batch.fifo", BTreeMap::new()).await;
    h.send_fifo(&url, "g1", "d1", "g1-1").await;
    h.send_fifo(&url, "g2", "d2", "g2-1").await;
    h.send_fifo(&url, "g1", "d3", "g1-2").await;
    h.send_fifo(&url, "g2", "d4", "g2-2").await;

    // Receive a 2-message batch (one per group or ordered across groups).
    let batch = h.recv_attempt(&url, Some("batch-att"), 2, Some(30)).await;
    assert_eq!(batch.len(), 2);

    // Retry replays the exact same ordered batch and handles without incrementing receive count.
    h.clock.advance_ms(10_000);
    let replay = h.recv_attempt(&url, Some("batch-att"), 2, Some(30)).await;
    assert_eq!(replay.len(), 2);
    for i in 0..2 {
        assert_eq!(replay[i].message_id, batch[i].message_id);
        assert_eq!(replay[i].receipt_handle, batch[i].receipt_handle);
        assert_eq!(replay[i].body, batch[i].body);
        assert_eq!(replay[i].attributes["ApproximateReceiveCount"], "1");
    }

    // Case A: Delete ONE message of the batch -> attempt stops being replayable immediately.
    h.engine
        .delete_message(&DeleteMessageReq {
            queue_url: url.clone(),
            receipt_handle: batch[0].receipt_handle.clone(),
        })
        .await
        .unwrap();
    let after_delete = h.recv_attempt(&url, Some("batch-att"), 2, Some(30)).await;
    assert!(
        after_delete
            .iter()
            .all(|m| m.message_id != batch[0].message_id && m.message_id != batch[1].message_id),
        "must never resurrect deleted message or replay partially deleted batch"
    );

    // Clean up remaining inflight message from first test case.
    h.engine
        .delete_message(&DeleteMessageReq {
            queue_url: url.clone(),
            receipt_handle: batch[1].receipt_handle.clone(),
        })
        .await
        .unwrap();
    for m in &after_delete {
        h.engine
            .delete_message(&DeleteMessageReq {
                queue_url: url.clone(),
                receipt_handle: m.receipt_handle.clone(),
            })
            .await
            .unwrap();
    }

    // Case B: Explicit ChangeMessageVisibility (> 0) invalidates the attempt.
    h.send_fifo(&url, "gv1", "dv1", "v1").await;
    h.send_fifo(&url, "gv2", "dv2", "v2").await;
    let vis_batch = h.recv_attempt(&url, Some("vis-att"), 2, Some(30)).await;
    assert_eq!(vis_batch.len(), 2);
    h.engine
        .change_message_visibility(&ChangeMessageVisibilityReq {
            execution: None,
            queue_url: url.clone(),
            receipt_handle: vis_batch[1].receipt_handle.clone(),
            visibility_timeout: 60,
        })
        .await
        .unwrap();
    let after_vis_ext = h.recv_attempt(&url, Some("vis-att"), 2, Some(30)).await;
    assert!(
        after_vis_ext.is_empty(),
        "explicit visibility extension must invalidate attempt so it falls through to normal receive"
    );

    // Case C: Explicit ChangeMessageVisibility(0) invalidates the attempt and redelivers with fresh handle.
    h.send_fifo(&url, "gz1", "dz1", "z1").await;
    let zero_batch = h.recv_attempt(&url, Some("zero-att"), 1, Some(30)).await;
    assert_eq!(zero_batch.len(), 1);
    h.engine
        .change_message_visibility(&ChangeMessageVisibilityReq {
            execution: None,
            queue_url: url.clone(),
            receipt_handle: zero_batch[0].receipt_handle.clone(),
            visibility_timeout: 0,
        })
        .await
        .unwrap();
    let after_vis_zero = h.recv_attempt(&url, Some("zero-att"), 1, Some(30)).await;
    assert_eq!(after_vis_zero.len(), 1);
    assert_eq!(after_vis_zero[0].message_id, zero_batch[0].message_id);
    assert_ne!(
        after_vis_zero[0].receipt_handle, zero_batch[0].receipt_handle,
        "visibility=0 release must never replay stale handle"
    );
    assert_eq!(after_vis_zero[0].attributes["ApproximateReceiveCount"], "2");

    // Case D: Same-group multi-message batch preserves exact sequence order on replay.
    let single_group_url = h
        .create_fifo("attempt-same-group.fifo", BTreeMap::new())
        .await;
    let sg1 = h.send_fifo(&single_group_url, "sg", "s1", "first").await;
    let sg2 = h.send_fifo(&single_group_url, "sg", "s2", "second").await;
    let sg3 = h.send_fifo(&single_group_url, "sg", "s3", "third").await;
    let sg_batch = h
        .recv_attempt(&single_group_url, Some("sg-att"), 3, Some(30))
        .await;
    let sg_ids: Vec<&str> = sg_batch.iter().map(|m| m.message_id.as_str()).collect();
    assert_eq!(sg_ids, vec![sg1.as_str(), sg2.as_str(), sg3.as_str()]);
    let sg_replay = h
        .recv_attempt(&single_group_url, Some("sg-att"), 3, Some(30))
        .await;
    assert_eq!(sg_replay.len(), 3);
    for i in 0..3 {
        assert_eq!(sg_replay[i].message_id, sg_batch[i].message_id);
        assert_eq!(sg_replay[i].receipt_handle, sg_batch[i].receipt_handle);
        assert_eq!(sg_replay[i].attributes["ApproximateReceiveCount"], "1");
    }
}

#[tokio::test]
async fn distinct_ids_unrelated_fifo_groups_and_dlq_counts_preserved() {
    let h = Harness::new().await;
    let dlq_url = h.create_fifo("attempt-dlq.fifo", BTreeMap::new()).await;
    let dlq_arn = h
        .engine
        .get_queue_attributes(&GetQueueAttributesReq {
            queue_url: dlq_url.clone(),
            attribute_names: vec!["QueueArn".into()],
        })
        .await
        .unwrap()
        .attributes["QueueArn"]
        .clone();
    let redrive = format!(r#"{{"deadLetterTargetArn":"{dlq_arn}","maxReceiveCount":2}}"#);
    let url = h
        .create_fifo(
            "attempt-src.fifo",
            BTreeMap::from([("RedrivePolicy".into(), redrive)]),
        )
        .await;

    let m1 = h.send_fifo(&url, "g1", "d1", "group1-msg").await;
    let m2 = h.send_fifo(&url, "g2", "d2", "group2-msg").await;

    // Receive g1 with att-1, retry 3 times -> receive count stays 1!
    let r1 = h.recv_attempt(&url, Some("att-1"), 1, Some(30)).await;
    assert_eq!(r1.len(), 1);
    let first_group = r1[0].attributes["MessageGroupId"].clone();
    let other_msg_id = if r1[0].message_id == m1 { m2 } else { m1 };
    for _ in 0..3 {
        let rep = h.recv_attempt(&url, Some("att-1"), 1, Some(30)).await;
        assert_eq!(rep.len(), 1);
        assert_eq!(rep[0].receipt_handle, r1[0].receipt_handle);
        assert_eq!(rep[0].attributes["ApproximateReceiveCount"], "1");
    }

    // Distinct attempt ID receives the unrelated FIFO group normally.
    let r2 = h.recv_attempt(&url, Some("att-2"), 1, Some(30)).await;
    assert_eq!(r2.len(), 1);
    assert_eq!(r2[0].message_id, other_msg_id);
    assert_ne!(r2[0].attributes["MessageGroupId"], first_group);

    // Delete r2 so only r1 expires for DLQ count verification.
    h.engine
        .delete_message(&DeleteMessageReq {
            queue_url: url.clone(),
            receipt_handle: r2[0].receipt_handle.clone(),
        })
        .await
        .unwrap();

    // First visibility expiry: receive_count is still 1 (< maxReceiveCount=2), so NOT in DLQ.
    h.clock.advance_ms(31_000);
    h.engine.drive_wheel_once();
    assert!(
        h.recv_attempt(&dlq_url, None, 10, Some(30))
            .await
            .is_empty()
    );

    // Second real delivery + expiry reaches maxReceiveCount=2 -> moves to DLQ.
    let r1_second = h.recv_attempt(&url, None, 1, Some(30)).await;
    assert_eq!(r1_second.len(), 1);
    assert_eq!(r1_second[0].attributes["ApproximateReceiveCount"], "2");
    h.clock.advance_ms(31_000);
    h.engine.drive_wheel_once();
    let dlq_msgs = h.recv_attempt(&dlq_url, None, 10, Some(30)).await;
    assert_eq!(dlq_msgs.len(), 1);
    assert_eq!(dlq_msgs[0].body, r1[0].body);
}

#[tokio::test]
async fn five_minute_window_expiry_stops_replay_even_while_still_invisible() {
    let h = Harness::new().await;
    let url = h.create_fifo("attempt-window.fifo", BTreeMap::new()).await;
    h.send_fifo(&url, "g1", "d1", "long-vis-msg").await;

    // 10-minute visibility timeout (> 5-minute deduplication window).
    let first = h.recv_attempt(&url, Some("win-att"), 1, Some(600)).await;
    assert_eq!(first.len(), 1);

    // At 4m59.999s from original receive: still replayable!
    h.clock.advance_ms(299_999);
    let before_cutoff = h.recv_attempt(&url, Some("win-att"), 1, Some(600)).await;
    assert_eq!(before_cutoff.len(), 1);
    assert_eq!(before_cutoff[0].receipt_handle, first[0].receipt_handle);
    assert_eq!(before_cutoff[0].attributes["ApproximateReceiveCount"], "1");

    // At exact 5m00.000s from original receive: window expired even though retry just reset visibility!
    h.clock.advance_ms(1);
    let at_cutoff = h.recv_attempt(&url, Some("win-att"), 1, Some(600)).await;
    assert!(
        at_cutoff.is_empty(),
        "five-minute window from original receive must not be extended by retries"
    );
}

#[tokio::test]
async fn queue_recreation_and_purge_scope_attempts_to_incarnation() {
    let h = Harness::new().await;
    let url = h
        .create_fifo("attempt-incarnation.fifo", BTreeMap::new())
        .await;
    let m1 = h.send_fifo(&url, "g1", "d1", "gen1-msg").await;
    let r1 = h.recv_attempt(&url, Some("same-att"), 1, Some(30)).await;
    assert_eq!(r1.len(), 1);
    assert_eq!(r1[0].message_id, m1);

    // Delete and recreate queue with the exact same name -> new incarnation.
    h.engine
        .delete_queue(&DeleteQueueReq {
            queue_url: url.clone(),
        })
        .await
        .unwrap();
    let url2 = h
        .create_fifo("attempt-incarnation.fifo", BTreeMap::new())
        .await;
    let m2 = h.send_fifo(&url2, "g1", "d2", "gen2-msg").await;

    let r2 = h.recv_attempt(&url2, Some("same-att"), 1, Some(30)).await;
    assert_eq!(r2.len(), 1);
    assert_eq!(r2[0].message_id, m2);
    assert_ne!(r2[0].message_id, m1);
    assert_eq!(r2[0].body, "gen2-msg");

    // Verify retry on the recreated queue replays gen2-msg (never gen1-msg).
    let r2_replay = h.recv_attempt(&url2, Some("same-att"), 1, Some(30)).await;
    assert_eq!(r2_replay.len(), 1);
    assert_eq!(r2_replay[0].message_id, m2);
    assert_eq!(r2_replay[0].receipt_handle, r2[0].receipt_handle);
    assert_eq!(r2_replay[0].attributes["ApproximateReceiveCount"], "1");

    // PurgeQueue must also drop all prior attempts in the runtime.
    h.engine
        .purge_queue(&PurgeQueueReq {
            queue_url: url2.clone(),
        })
        .await
        .unwrap();
    let m3 = h.send_fifo(&url2, "g1", "d3", "post-purge-msg").await;
    let r3 = h.recv_attempt(&url2, Some("same-att"), 1, Some(30)).await;
    assert_eq!(r3.len(), 1);
    assert_eq!(r3[0].message_id, m3);
    assert_ne!(r3[0].message_id, m2);
    assert_eq!(r3[0].body, "post-purge-msg");
}

#[tokio::test]
async fn expired_visibility_during_timer_retry_backoff_never_replays_stale_handle() {
    let h = Harness::new().await;
    let url = h.create_fifo("attempt-backoff.fifo", BTreeMap::new()).await;
    h.send_fifo(&url, "g1", "d1", "backoff-msg").await;

    let first = h.recv_attempt(&url, Some("backoff-att"), 1, Some(30)).await;
    assert_eq!(first.len(), 1);

    // Advance 10s (still visible): replay succeeds and resets visibility deadline to t=+40s.
    h.clock.advance_ms(10_000);
    let before_expiry = h.recv_attempt(&url, Some("backoff-att"), 1, Some(30)).await;
    assert_eq!(before_expiry.len(), 1);
    assert_eq!(before_expiry[0].receipt_handle, first[0].receipt_handle);
    assert_eq!(before_expiry[0].attributes["ApproximateReceiveCount"], "1");

    // At t=+40s, inject a transient catalog failure so the VisibilityExpire timer
    // enters #2683 retry backoff without transitioning the message back to Ready yet.
    h.clock.advance_ms(30_000);
    h.fault_table.fail_next_get_for("attempt-backoff.fifo", 1);
    h.engine.drive_wheel_once();
    assert_eq!(
        h.engine.timer_metrics().pending_retries,
        1,
        "VisibilityExpire timer should be in #2683 retry backoff"
    );

    // While visibility has already expired (now >= visible_at_ms) and timer retry is pending,
    // retrying with the same ReceiveRequestAttemptId must NOT replay or extend the expired delivery.
    h.clock.advance_ms(10);
    let during_backoff = h.recv_attempt(&url, Some("backoff-att"), 1, Some(30)).await;
    assert!(
        during_backoff.is_empty(),
        "expired message awaiting timer retry must never be replayed"
    );

    // Advance past retry backoff so the timer finishes recovery -> normal redelivery with fresh handle.
    h.clock.advance_ms(100);
    h.engine.drive_wheel_once();
    assert_eq!(h.engine.timer_metrics().pending_retries, 0);

    let redelivered = h.recv_attempt(&url, Some("backoff-att"), 1, Some(30)).await;
    assert_eq!(redelivered.len(), 1);
    assert_eq!(redelivered[0].message_id, first[0].message_id);
    assert_ne!(redelivered[0].receipt_handle, first[0].receipt_handle);
    assert_eq!(redelivered[0].attributes["ApproximateReceiveCount"], "2");
}

#[tokio::test]
async fn restart_or_ownership_move_returns_normal_receive_never_stale_handle() {
    let h = Harness::new().await;
    let url = h.create_fifo("attempt-restart.fifo", BTreeMap::new()).await;
    let m1 = h.send_fifo(&url, "g1", "d1", "before-restart").await;
    let m2 = h.send_fifo(&url, "g2", "d2", "other-group").await;

    let first = h.recv_attempt(&url, Some("restart-att"), 1, Some(30)).await;
    assert_eq!(first.len(), 1);
    let first_id = first[0].message_id.clone();
    let other_id = if first_id == m1 { m2 } else { m1 };

    // Reopen a fresh engine on the same durable store + clock (simulating restart / ownership move).
    let engine2 = h
        .reopen_engine(SqsConfig {
            purge_cooldown_secs: 0,
            ..SqsConfig::default()
        })
        .await;

    // While first delivery is still inflight (t=+10s): retry with same ID on new owner performs
    // a normal receive (never returns a stale handle; delivers the other ready group instead).
    h.clock.advance_ms(10_000);
    let after_restart = engine2
        .receive_message(&ReceiveMessageReq {
            queue_url: url.clone(),
            attribute_names: vec!["All".into()],
            max_number_of_messages: Some(1),
            visibility_timeout: Some(30),
            wait_time_seconds: Some(0),
            receive_request_attempt_id: Some("restart-att".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .messages;
    assert_eq!(after_restart.len(), 1);
    assert_eq!(after_restart[0].message_id, other_id);
    assert_ne!(after_restart[0].receipt_handle, first[0].receipt_handle);

    // Advance past original 30s expiry -> first message redelivers with receive_count=2 and fresh handle.
    h.clock.advance_ms(21_000);
    engine2.drive_wheel_once();
    let redelivered = engine2
        .receive_message(&ReceiveMessageReq {
            queue_url: url.clone(),
            attribute_names: vec!["All".into()],
            max_number_of_messages: Some(1),
            visibility_timeout: Some(30),
            wait_time_seconds: Some(0),
            receive_request_attempt_id: Some("restart-att-2".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .messages;
    assert_eq!(redelivered.len(), 1);
    assert_eq!(redelivered[0].message_id, first_id);
    assert_ne!(redelivered[0].receipt_handle, first[0].receipt_handle);
    assert_eq!(redelivered[0].attributes["ApproximateReceiveCount"], "2");
}

#[tokio::test]
async fn validation_empty_poll_and_omitted_id_behavior() {
    let h = Harness::new().await;
    let std_url = h.create_standard("attempt-std").await;
    let fifo_url = h.create_fifo("attempt-valid.fifo", BTreeMap::new()).await;

    // Standard queue rejects ReceiveRequestAttemptId immediately even with WaitTimeSeconds=20.
    let std_err = h
        .engine
        .receive_message(&ReceiveMessageReq {
            queue_url: std_url.clone(),
            wait_time_seconds: Some(20),
            receive_request_attempt_id: Some("att-std".into()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(std_err.code, SqsErrorCode::InvalidParameterValue);

    // Invalid ReceiveRequestAttemptId values on FIFO queue fail immediately.
    let too_long = "a".repeat(129);
    for bad in [
        "",
        "has space",
        "has\ttab",
        "has\nnewline",
        "non-ascii-✓",
        too_long.as_str(),
    ] {
        let err = h
            .engine
            .receive_message(&ReceiveMessageReq {
                queue_url: fifo_url.clone(),
                wait_time_seconds: Some(20),
                receive_request_attempt_id: Some(bad.into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            SqsErrorCode::InvalidParameterValue,
            "expected InvalidParameterValue for {bad:?}"
        );
    }

    // Empty poll with a valid 128-char punctuation ReceiveRequestAttemptId does NOT cache an empty attempt.
    let valid_128 = format!("{}!\"#$%&'()*+,-./:;<=>?@[\\]^_`{{|}}~", "x".repeat(96));
    assert_eq!(valid_128.len(), 128);
    let empty_poll = h
        .engine
        .receive_message(&ReceiveMessageReq {
            queue_url: fifo_url.clone(),
            wait_time_seconds: Some(0),
            receive_request_attempt_id: Some(valid_128.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(empty_poll.messages.is_empty());

    // Sending after an empty poll allows the same attempt ID to receive (including via long poll) and replay.
    let engine = Arc::clone(&h.engine);
    let lp_url = fifo_url.clone();
    let lp_id = valid_128.clone();
    let lp_task = tokio::spawn(async move {
        engine
            .receive_message(&ReceiveMessageReq {
                queue_url: lp_url,
                attribute_names: vec!["All".into()],
                max_number_of_messages: Some(1),
                visibility_timeout: Some(30),
                wait_time_seconds: Some(20),
                receive_request_attempt_id: Some(lp_id),
                ..Default::default()
            })
            .await
            .unwrap()
            .messages
    });
    tokio::task::yield_now().await;
    let m1 = h.send_fifo(&fifo_url, "g1", "d1", "after-empty-lp").await;
    let got = lp_task.await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].message_id, m1);
    let replayed = h
        .recv_attempt(&fifo_url, Some(&valid_128), 1, Some(30))
        .await;
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].receipt_handle, got[0].receipt_handle);
    assert_eq!(replayed[0].attributes["ApproximateReceiveCount"], "1");

    // Omitted ReceiveRequestAttemptId on FIFO works exactly as before (does not replay inflight).
    h.send_fifo(&fifo_url, "g2", "d2", "omitted-id-msg").await;
    let omitted_1 = h.recv_attempt(&fifo_url, None, 1, Some(30)).await;
    assert_eq!(omitted_1.len(), 1);
    assert_eq!(omitted_1[0].body, "omitted-id-msg");
    let omitted_2 = h.recv_attempt(&fifo_url, None, 1, Some(30)).await;
    assert!(omitted_2.is_empty());
}

#[tokio::test]
async fn hard_bound_evicts_oldest_attempts_and_never_replays_evicted_handles() {
    let h = Harness::with_config(SqsConfig {
        purge_cooldown_secs: 0,
        max_receive_attempts_per_queue: 3,
        ..SqsConfig::default()
    })
    .await;
    let url = h.create_fifo("attempt-bound.fifo", BTreeMap::new()).await;
    for i in 1..=4 {
        h.send_fifo(&url, &format!("g{i}"), &format!("d{i}"), &format!("m{i}"))
            .await;
    }

    let mut handles = Vec::new();
    for i in 1..=4 {
        let got = h
            .recv_attempt(&url, Some(&format!("bound-{i}")), 1, Some(60))
            .await;
        assert_eq!(got.len(), 1);
        handles.push(got[0].receipt_handle.clone());
    }

    // Attempts 2..=4 remain retained and replayable within the hard bound of 3.
    for i in 2..=4 {
        let rep = h
            .recv_attempt(&url, Some(&format!("bound-{i}")), 1, Some(60))
            .await;
        assert_eq!(rep.len(), 1);
        assert_eq!(rep[0].receipt_handle, handles[i - 1]);
        assert_eq!(rep[0].attributes["ApproximateReceiveCount"], "1");
    }

    // Attempt 1 was evicted by the hard bound -> falls through to normal receive (empty while g1 is inflight).
    let evicted = h.recv_attempt(&url, Some("bound-1"), 1, Some(60)).await;
    assert!(evicted.is_empty());
}
