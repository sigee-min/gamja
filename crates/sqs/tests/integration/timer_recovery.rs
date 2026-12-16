#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Controlled-clock regression tests for #2683: recovering due SQS timers
//! (`VisibilityExpire`, `DelayPromote`, `CellRefill`) after transient catalog,
//! runtime-open, and storage failures without stalling FIFO groups or
//! double-redriving to DLQs.

use contracts::{
    slab::SlabPort,
    sqs::{
        ChangeMessageVisibilityReq, CreateQueueReq, DeleteMessageReq, DeleteQueueReq,
        GetQueueAttributesReq, ReceiveMessageReq, SendMessageReq, SetQueueAttributesReq, SqsPort,
    },
    storage::{KvDurabilityPort, NoopKvDurabilityPort},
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
use sqs::{SqsConfig, SqsEngine, SqsStoreRouter};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use table::engine::TableEngine;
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

/// Thin `TablePort` wrapper that injects deterministic one-shot / N-shot transient I/O errors
/// on `get_settled_item` (optionally scoped to a single `queue_name` sort key).
struct FaultTablePort {
    inner: Arc<TableEngine>,
    fail_all_remaining: AtomicUsize,
    fail_by_queue: Mutex<HashMap<String, usize>>,
    injected_failures: AtomicUsize,
}

impl FaultTablePort {
    fn new(inner: Arc<TableEngine>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            fail_all_remaining: AtomicUsize::new(0),
            fail_by_queue: Mutex::new(HashMap::new()),
            injected_failures: AtomicUsize::new(0),
        })
    }

    fn fail_next_get_for(&self, queue_name: &str, count: usize) {
        self.fail_by_queue
            .lock()
            .insert(queue_name.to_owned(), count);
    }

    fn clear_failures(&self) {
        self.fail_all_remaining.store(0, Ordering::SeqCst);
        self.fail_by_queue.lock().clear();
    }

    fn injected_count(&self) -> usize {
        self.injected_failures.load(Ordering::SeqCst)
    }

    fn maybe_fail_get(&self, req: &GetItemReq) -> ModelResult<()> {
        if let Some(contracts::table::KeyScalar::String(ref sk)) = req.key.sk {
            let mut map = self.fail_by_queue.lock();
            if let Some(rem) = map.get_mut(sk)
                && *rem > 0
            {
                *rem -= 1;
                if *rem == 0 {
                    map.remove(sk);
                }
                self.injected_failures.fetch_add(1, Ordering::SeqCst);
                return Err(ModelError::Io(std::io::Error::other(
                    "injected transient catalog lookup failure",
                )));
            }
        }
        let prev = self.fail_all_remaining.load(Ordering::SeqCst);
        if prev > 0
            && self
                .fail_all_remaining
                .compare_exchange(prev, prev - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            self.injected_failures.fetch_add(1, Ordering::SeqCst);
            return Err(ModelError::Io(std::io::Error::other(
                "injected transient catalog lookup failure",
            )));
        }
        Ok(())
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
        self.maybe_fail_get(req)?;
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

/// Router that assigns dedicated `volume::Store` instances (optionally with `max_read_views = 1`
/// so tests can hold a snapshot pin to trigger real transient storage read failures per queue).
struct FaultStoreRouter {
    default_store: Arc<Store>,
    overrides: Mutex<HashMap<String, Arc<Store>>>,
    fail_open_remaining: AtomicUsize,
}

impl FaultStoreRouter {
    fn new(default_store: Arc<Store>) -> Arc<Self> {
        Arc::new(Self {
            default_store,
            overrides: Mutex::new(HashMap::new()),
            fail_open_remaining: AtomicUsize::new(0),
        })
    }

    fn route_queue_prefix(&self, queue_name: &str, store: Arc<Store>) {
        self.overrides.lock().insert(queue_name.to_owned(), store);
    }
}

impl SqsStoreRouter for FaultStoreRouter {
    fn open_queue_handles(
        &self,
        shard_key: &[u8],
    ) -> ModelResult<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
        let prev = self.fail_open_remaining.load(Ordering::SeqCst);
        if prev > 0
            && self
                .fail_open_remaining
                .compare_exchange(prev, prev - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            return Err(ModelError::Io(std::io::Error::other(
                "injected transient runtime open failure",
            )));
        }
        let key_str = std::str::from_utf8(shard_key).unwrap_or("");
        let store = self
            .overrides
            .lock()
            .iter()
            .find(|(name, _)| key_str.contains(name.as_str()))
            .map(|(_, s)| Arc::clone(s))
            .unwrap_or_else(|| Arc::clone(&self.default_store));
        Ok((store, Arc::new(NoopKvDurabilityPort)))
    }
}

struct TestFixture {
    _dir: tempfile::TempDir,
    clock: Arc<ManualClock>,
    table: Arc<FaultTablePort>,
    router: Arc<FaultStoreRouter>,
    engine: Arc<SqsEngine>,
}

impl TestFixture {
    async fn new(cell_store_limits: Limits) -> Self {
        Self::with_config(
            cell_store_limits,
            SqsConfig {
                purge_cooldown_secs: 0,
                ..SqsConfig::default()
            },
        )
        .await
    }

    async fn with_config(cell_store_limits: Limits, config: SqsConfig) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let table_store = Arc::new(
            Store::new(
                Group::create_image(dir.path().join("catalog.img"), 32 << 20).unwrap(),
                Limits::default(),
            )
            .unwrap(),
        );
        let cell_store = Arc::new(
            Store::new(
                Group::create_image(dir.path().join("cells.img"), 32 << 20).unwrap(),
                cell_store_limits,
            )
            .unwrap(),
        );
        let slab: Arc<dyn SlabPort> = Arc::new(ContentSlab::default());
        let raw_table = Arc::new(TableEngine::new(table_store, Arc::clone(&slab)));
        let table = FaultTablePort::new(raw_table);
        let router = FaultStoreRouter::new(cell_store);
        let clock = ManualClock::new(10_000_000);
        let engine = SqsEngine::open_with_router_and_clock(
            router.clone(),
            slab,
            table.clone(),
            table.clone(),
            config,
            clock.clone(),
        );
        // Stop background timing-wheel task so every tick is driven deterministically by ManualClock.
        engine.shutdown().await;
        Self {
            _dir: dir,
            clock,
            table,
            router,
            engine,
        }
    }

    fn extra_store(&self, file_name: &str, limits: Limits) -> Arc<Store> {
        Arc::new(
            Store::new(
                Group::create_image(self._dir.path().join(file_name), 16 << 20).unwrap(),
                limits,
            )
            .unwrap(),
        )
    }

    async fn create_queue(&self, name: &str, attrs: BTreeMap<String, String>) -> (String, String) {
        let resp = self
            .engine
            .create_queue(&CreateQueueReq {
                namespace: "root".into(),
                queue_name: name.into(),
                attributes: attrs,
                ..Default::default()
            })
            .await
            .unwrap();
        (resp.queue_url, resp.queue_arn)
    }

    async fn send_fifo(&self, url: &str, group: &str, dedup: &str, body: &str) {
        self.engine
            .send_message(&SendMessageReq {
                queue_url: url.into(),
                message_body: body.into(),
                message_group_id: Some(group.into()),
                message_deduplication_id: Some(dedup.into()),
                ..Default::default()
            })
            .await
            .unwrap();
    }

    async fn receive_now(
        &self,
        url: &str,
        max: u32,
        vis_secs: u32,
    ) -> Vec<contracts::sqs::SqsMessage> {
        self.engine
            .receive_message(&ReceiveMessageReq {
                queue_url: url.into(),
                max_number_of_messages: Some(max),
                visibility_timeout: Some(vis_secs),
                wait_time_seconds: Some(0),
                attribute_names: vec!["ApproximateReceiveCount".into()],
                ..Default::default()
            })
            .await
            .unwrap()
            .messages
    }
}

#[tokio::test]
async fn fifo_visibility_timeout_recovers_after_catalog_lookup_failure_and_preserves_order() {
    let fx = TestFixture::new(Limits::default()).await;
    let mut attrs = BTreeMap::new();
    attrs.insert("FifoQueue".into(), "true".into());
    let (url, _) = fx.create_queue("fifo-cat.fifo", attrs).await;

    fx.send_fifo(&url, "g1", "d1", "head-1").await;
    fx.send_fifo(&url, "g1", "d2", "second-2").await;

    // Receive only the FIFO head; group g1 is now blocked while head-1 is inflight.
    let first = fx.receive_now(&url, 1, 30).await;
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].body, "head-1");
    assert!(fx.receive_now(&url, 10, 30).await.is_empty());

    // Advance past visibility timeout and inject a one-shot catalog failure on timer dispatch.
    fx.clock.advance_ms(31_000);
    fx.table.fail_next_get_for("fifo-cat.fifo", 1);
    fx.engine.drive_wheel_once();
    assert_eq!(fx.table.injected_count(), 1);

    // Advance past initial retry backoff and drive the wheel again without restart/eviction.
    fx.clock.advance_ms(50);
    fx.engine.drive_wheel_once();

    // Group head must recover first, followed by second-2 in strict FIFO order.
    let recovered = fx.receive_now(&url, 2, 30).await;
    let bodies: Vec<&str> = recovered.iter().map(|m| m.body.as_str()).collect();
    assert_eq!(bodies, vec!["head-1", "second-2"]);
    assert_eq!(recovered[0].attributes["ApproximateReceiveCount"], "2");
    assert_eq!(recovered[1].attributes["ApproximateReceiveCount"], "1");
}

#[tokio::test]
async fn fifo_visibility_timeout_recovers_after_storage_access_failure_without_double_redrive() {
    let fx = TestFixture::new(Limits::default()).await;
    let restricted = fx.extra_store(
        "restricted-dlq-src.img",
        Limits {
            max_read_views: 1,
            ..Limits::default()
        },
    );
    fx.router
        .route_queue_prefix("fifo-dlq-src.fifo", Arc::clone(&restricted));

    let mut dlq_attrs = BTreeMap::new();
    dlq_attrs.insert("FifoQueue".into(), "true".into());
    let (dlq_url, dlq_arn) = fx.create_queue("fifo-dlq.fifo", dlq_attrs).await;

    let mut src_attrs = BTreeMap::new();
    src_attrs.insert("FifoQueue".into(), "true".into());
    src_attrs.insert(
        "RedrivePolicy".into(),
        serde_json::json!({
            "deadLetterTargetArn": dlq_arn,
            "maxReceiveCount": 2
        })
        .to_string(),
    );
    let (src_url, _) = fx.create_queue("fifo-dlq-src.fifo", src_attrs).await;

    fx.send_fifo(&src_url, "g1", "d1", "poison-head").await;
    fx.send_fifo(&src_url, "g1", "d2", "healthy-tail").await;

    // Receive #1 -> expire normally -> Receive #2 (reaches maxReceiveCount = 2).
    let r1 = fx.receive_now(&src_url, 1, 30).await;
    assert_eq!(r1[0].body, "poison-head");
    fx.clock.advance_ms(31_000);
    fx.engine.drive_wheel_once();

    let r2 = fx.receive_now(&src_url, 1, 30).await;
    assert_eq!(r2[0].body, "poison-head");
    assert_eq!(r2[0].attributes["ApproximateReceiveCount"], "2");

    // Advance past second visibility timeout while exhausting the store's read-view limit.
    fx.clock.advance_ms(31_000);
    let pin = restricted.snapshot().unwrap();
    fx.engine.drive_wheel_once();
    drop(pin);

    // Recover on the retry tick and drive additional ticks to prove no double-redrive.
    fx.clock.advance_ms(50);
    fx.engine.drive_wheel_once();
    fx.clock.advance_ms(5_000);
    fx.engine.drive_wheel_once();

    // DLQ must contain exactly one copy of poison-head.
    let dlq_msgs = fx.receive_now(&dlq_url, 10, 30).await;
    assert_eq!(dlq_msgs.len(), 1);
    assert_eq!(dlq_msgs[0].body, "poison-head");

    // Source FIFO group g1 must now unblock and deliver healthy-tail.
    let next_src = fx.receive_now(&src_url, 10, 30).await;
    assert_eq!(next_src.len(), 1);
    assert_eq!(next_src[0].body, "healthy-tail");
}

#[tokio::test]
async fn delay_promote_recovers_after_catalog_failure_and_wakes_receiver() {
    let fx = TestFixture::new(Limits::default()).await;
    let (url, _) = fx.create_queue("delayed-recover", BTreeMap::new()).await;

    fx.engine
        .send_message(&SendMessageReq {
            queue_url: url.clone(),
            message_body: "after-delay".into(),
            delay_seconds: Some(10),
            ..Default::default()
        })
        .await
        .unwrap();

    // Advance past DelaySeconds and fail the catalog lookup once.
    fx.clock.advance_ms(11_000);
    fx.table.fail_next_get_for("delayed-recover", 1);
    fx.engine.drive_wheel_once();
    assert_eq!(fx.table.injected_count(), 1);

    // Before backoff elapses, the delayed message is not ready yet.
    assert!(fx.receive_now(&url, 1, 30).await.is_empty());

    // Advance by backoff and drive the wheel: delayed promotion recovers and delivers the message.
    fx.clock.advance_ms(50);
    fx.engine.drive_wheel_once();

    let attrs = fx
        .engine
        .get_queue_attributes(&GetQueueAttributesReq {
            queue_url: url.clone(),
            attribute_names: vec![
                "ApproximateNumberOfMessages".into(),
                "ApproximateNumberOfMessagesDelayed".into(),
            ],
        })
        .await
        .unwrap();
    assert_eq!(attrs.attributes["ApproximateNumberOfMessages"], "1");
    assert_eq!(attrs.attributes["ApproximateNumberOfMessagesDelayed"], "0");

    let got = fx.receive_now(&url, 1, 30).await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].body, "after-delay");
}

#[tokio::test]
async fn spilled_cell_refill_recovers_after_storage_failure_and_wakes_receiver() {
    let fx = TestFixture::new(Limits::default()).await;
    let restricted = fx.extra_store(
        "restricted-refill.img",
        Limits {
            max_read_views: 1,
            ..Limits::default()
        },
    );
    fx.router
        .route_queue_prefix("spilled-refill.fifo", Arc::clone(&restricted));

    let mut attrs = BTreeMap::new();
    attrs.insert("FifoQueue".into(), "true".into());
    attrs.insert("DelaySeconds".into(), "60".into());
    let (url, _) = fx.create_queue("spilled-refill.fifo", attrs).await;

    // Fill one cell shard to DEFAULT_MAX_RESIDENT_PER_CELL (256) with 60s-delayed messages.
    for i in 0..sqs::cell::DEFAULT_MAX_RESIDENT_PER_CELL {
        fx.send_fifo(&url, "g1", &format!("init-{i}"), &format!("init-{i}"))
            .await;
    }

    // Switch queue-level DelaySeconds to 10s so the 257th message spills with a CellRefill timer.
    fx.engine
        .set_queue_attributes(&SetQueueAttributesReq {
            queue_url: url.clone(),
            attributes: BTreeMap::from([("DelaySeconds".into(), "10".into())]),
        })
        .await
        .unwrap();
    fx.send_fifo(&url, "g1", "spilled-1", "spilled-delayed-body")
        .await;

    // Advance past the 10s delay (while the 256 resident messages are still delayed until 60s)
    // and pin the store's only read view so CellRefill fails transiently.
    fx.clock.advance_ms(11_000);
    let pin = restricted.snapshot().unwrap();
    fx.engine.drive_wheel_once();
    drop(pin);
    assert_eq!(fx.engine.timer_metrics().pending_retries, 1);

    // Retry tick must recover CellRefill and make spilled-delayed-body deliverable.
    fx.clock.advance_ms(50);
    fx.engine.drive_wheel_once();
    assert_eq!(fx.engine.timer_metrics().pending_retries, 0);
    assert_eq!(fx.engine.timer_metrics().retries_succeeded_total, 1);

    let got = fx.receive_now(&url, 10, 30).await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].body, "spilled-delayed-body");
}

#[tokio::test]
async fn failing_queue_does_not_delay_unrelated_queue_due_timers() {
    let fx = TestFixture::new(Limits::default()).await;
    let mut attrs = BTreeMap::new();
    attrs.insert("FifoQueue".into(), "true".into());
    let (bad_url, _) = fx.create_queue("bad-q.fifo", attrs.clone()).await;
    let (good_url, _) = fx.create_queue("good-q.fifo", attrs).await;

    fx.send_fifo(&bad_url, "g1", "b1", "bad-msg").await;
    fx.send_fifo(&good_url, "g1", "g1", "good-msg").await;

    assert_eq!(fx.receive_now(&bad_url, 1, 30).await.len(), 1);
    assert_eq!(fx.receive_now(&good_url, 1, 30).await.len(), 1);

    // Fail bad-q repeatedly while good-q stays healthy.
    fx.table.fail_next_get_for("bad-q.fifo", 10);
    fx.clock.advance_ms(31_000);
    fx.engine.drive_wheel_once();

    // good-q's timer must progress immediately on the same tick without waiting for bad-q.
    let good_recovered = fx.receive_now(&good_url, 1, 30).await;
    assert_eq!(good_recovered.len(), 1);
    assert_eq!(good_recovered[0].body, "good-msg");

    // Repeated failures on bad-q back off cleanly and recover once the failure clears.
    for step_ms in [50, 100, 200] {
        fx.clock.advance_ms(step_ms);
        fx.engine.drive_wheel_once();
    }
    fx.table.clear_failures();
    fx.clock.advance_ms(5_000);
    fx.engine.drive_wheel_once();

    let bad_recovered = fx.receive_now(&bad_url, 1, 30).await;
    assert_eq!(bad_recovered.len(), 1);
    assert_eq!(bad_recovered[0].body, "bad-msg");
}

#[tokio::test]
async fn renewed_visibility_cancellation_and_recreated_queue_ignore_obsolete_retries() {
    let fx = TestFixture::new(Limits::default()).await;

    // 1. Renewed visibility cancels a pending retry so the extended lease holds.
    let (renew_url, _) = fx.create_queue("renew-q", BTreeMap::new()).await;
    fx.engine
        .send_message(&SendMessageReq {
            queue_url: renew_url.clone(),
            message_body: "renew-me".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let r = fx.receive_now(&renew_url, 1, 30).await.remove(0);
    fx.clock.advance_ms(31_000);
    fx.table.fail_next_get_for("renew-q", 1);
    fx.engine.drive_wheel_once();

    fx.engine
        .change_message_visibility(&ChangeMessageVisibilityReq {
            queue_url: renew_url.clone(),
            receipt_handle: r.receipt_handle.clone(),
            visibility_timeout: 120,
            execution: None,
        })
        .await
        .unwrap();
    // Advance past what would have been the retry backoff: message must remain inflight.
    fx.clock.advance_ms(10_000);
    fx.engine.drive_wheel_once();
    assert!(fx.receive_now(&renew_url, 1, 30).await.is_empty());

    // Advance past the renewed 120s lease: message now becomes visible again.
    fx.clock.advance_ms(111_000);
    fx.engine.drive_wheel_once();
    assert_eq!(fx.receive_now(&renew_url, 1, 30).await.len(), 1);

    // 2. Deleted message cancels a pending retry cleanly.
    let (del_url, _) = fx.create_queue("del-msg-q", BTreeMap::new()).await;
    fx.engine
        .send_message(&SendMessageReq {
            queue_url: del_url.clone(),
            message_body: "delete-me".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let d = fx.receive_now(&del_url, 1, 30).await.remove(0);
    fx.clock.advance_ms(31_000);
    fx.table.fail_next_get_for("del-msg-q", 1);
    fx.engine.drive_wheel_once();

    fx.engine
        .delete_message(&DeleteMessageReq {
            queue_url: del_url.clone(),
            receipt_handle: d.receipt_handle,
        })
        .await
        .unwrap();
    fx.clock.advance_ms(10_000);
    fx.engine.drive_wheel_once();
    assert!(fx.receive_now(&del_url, 1, 30).await.is_empty());

    // 3. Deleted and recreated queue with the same name never fires obsolete retries from generation 1.
    let (rec_url, _) = fx.create_queue("recreate-q", BTreeMap::new()).await;
    fx.engine
        .send_message(&SendMessageReq {
            queue_url: rec_url.clone(),
            message_body: "gen1-msg".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(fx.receive_now(&rec_url, 1, 30).await.len(), 1);
    fx.clock.advance_ms(31_000);
    fx.table.fail_next_get_for("recreate-q", 1);
    fx.engine.drive_wheel_once();

    fx.engine
        .delete_queue(&DeleteQueueReq {
            queue_url: rec_url.clone(),
        })
        .await
        .unwrap();
    let (rec_url2, _) = fx.create_queue("recreate-q", BTreeMap::new()).await;
    fx.engine
        .send_message(&SendMessageReq {
            queue_url: rec_url2.clone(),
            message_body: "gen2-msg".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(fx.receive_now(&rec_url2, 1, 300).await.len(), 1);

    fx.clock.advance_ms(10_000);
    fx.engine.drive_wheel_once();
    assert!(
        fx.receive_now(&rec_url2, 1, 30).await.is_empty(),
        "obsolete retry from deleted generation must not expire recreated queue message"
    );

    let m = fx.engine.timer_metrics();
    assert_eq!(m.pending_retries, 0);
    assert_eq!(m.retries_scheduled_total, 3);
    assert_eq!(m.retries_cancelled_total, 3);
    assert_eq!(m.retries_succeeded_total, 0);
}

#[tokio::test]
async fn repeated_failures_bound_backoff_and_pending_retries_while_unrelated_work_progresses() {
    let fx = TestFixture::with_config(
        Limits::default(),
        SqsConfig {
            purge_cooldown_secs: 0,
            max_pending_timer_retries: 2,
            ..SqsConfig::default()
        },
    )
    .await;

    let (bad_url, _) = fx.create_queue("capped-bad", BTreeMap::new()).await;
    let (ok_url, _) = fx.create_queue("healthy-other", BTreeMap::new()).await;
    for i in 0..4 {
        fx.engine
            .send_message(&SendMessageReq {
                queue_url: bad_url.clone(),
                message_body: format!("bad-{i}"),
                ..Default::default()
            })
            .await
            .unwrap();
    }
    fx.engine
        .send_message(&SendMessageReq {
            queue_url: ok_url.clone(),
            message_body: "ok-0".into(),
            ..Default::default()
        })
        .await
        .unwrap();

    assert_eq!(fx.receive_now(&bad_url, 10, 30).await.len(), 4);
    assert_eq!(fx.receive_now(&ok_url, 1, 30).await.len(), 1);

    // Fail capped-bad repeatedly while healthy-other stays healthy.
    fx.table.fail_next_get_for("capped-bad", 50);
    fx.clock.advance_ms(31_000);
    fx.engine.drive_wheel_once();

    // Unrelated queue progresses immediately even when pending retries hit the cap.
    let ok_got = fx.receive_now(&ok_url, 1, 30).await;
    assert_eq!(ok_got.len(), 1);
    assert_eq!(ok_got[0].body, "ok-0");

    let m = fx.engine.timer_metrics();
    assert_eq!(m.pending_retries, 2, "pending retries must stay capped");
    assert_eq!(m.max_pending_retries, 2);
    assert_eq!(m.retries_scheduled_total, 2);
    assert_eq!(m.retries_dropped_total, 2);

    let prom = fx.engine.render_timer_openmetrics();
    assert!(prom.contains("sqs_timer_pending_retries 2\n"));
    assert!(prom.contains("sqs_timer_pending_retries_limit 2\n"));
    assert!(prom.contains("sqs_timer_retries_scheduled_total 2\n"));
    assert!(prom.contains("sqs_timer_retries_dropped_total 2\n"));

    // Verify bounded exponential backoff (50 -> 100 -> 200 -> 400 -> 800 -> 1600 -> 3200 -> 5000 -> 5000ms)
    // and prove no busy-loop firing before each backoff expires.
    for backoff_ms in [50u64, 100, 200, 400, 800, 1_600, 3_200, 5_000, 5_000] {
        let before = fx.table.injected_count();
        fx.clock.advance_ms(backoff_ms - 1);
        fx.engine.drive_wheel_once();
        assert_eq!(
            fx.table.injected_count(),
            before,
            "retry must not fire before {backoff_ms}ms backoff elapses"
        );
        fx.clock.advance_ms(1);
        fx.engine.drive_wheel_once();
        assert_eq!(
            fx.table.injected_count(),
            before + 2,
            "both capped retries must fire once {backoff_ms}ms backoff elapses"
        );
        assert_eq!(fx.engine.timer_metrics().pending_retries, 2);
    }

    // Clear failure: both bounded retries recover on the next 5_000ms capped tick.
    fx.table.clear_failures();
    fx.clock.advance_ms(5_000);
    fx.engine.drive_wheel_once();

    let final_m = fx.engine.timer_metrics();
    assert_eq!(final_m.pending_retries, 0);
    assert_eq!(final_m.retries_succeeded_total, 2);
    assert_eq!(fx.receive_now(&bad_url, 10, 30).await.len(), 2);
}

#[tokio::test]
async fn deleting_message_while_dlq_retry_is_pending_prevents_obsolete_redrive() {
    let fx = TestFixture::new(Limits::default()).await;
    let (dlq_url, dlq_arn) = fx.create_queue("cancel-dlq", BTreeMap::new()).await;
    let src_attrs = BTreeMap::from([(
        "RedrivePolicy".into(),
        serde_json::json!({
            "deadLetterTargetArn": dlq_arn,
            "maxReceiveCount": 1
        })
        .to_string(),
    )]);
    let (src_url, _) = fx.create_queue("cancel-dlq-src", src_attrs).await;
    fx.engine
        .send_message(&SendMessageReq {
            queue_url: src_url.clone(),
            message_body: "delete-before-redrive".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let msg = fx.receive_now(&src_url, 1, 30).await.remove(0);

    // Fail the VisibilityExpire tick once so redrive is queued for retry.
    fx.clock.advance_ms(31_000);
    fx.table.fail_next_get_for("cancel-dlq-src", 1);
    fx.engine.drive_wheel_once();
    assert_eq!(fx.engine.timer_metrics().pending_retries, 1);

    // Delete the message before the retry fires: retry cancels and DLQ stays empty.
    fx.engine
        .delete_message(&DeleteMessageReq {
            queue_url: src_url.clone(),
            receipt_handle: msg.receipt_handle,
        })
        .await
        .unwrap();
    assert_eq!(fx.engine.timer_metrics().pending_retries, 0);
    assert_eq!(fx.engine.timer_metrics().retries_cancelled_total, 1);

    fx.clock.advance_ms(5_000);
    fx.engine.drive_wheel_once();
    assert!(fx.receive_now(&dlq_url, 10, 30).await.is_empty());
    assert!(fx.receive_now(&src_url, 10, 30).await.is_empty());
}
