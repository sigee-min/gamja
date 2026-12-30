//! Deterministic regression tests for `SqsAsyncInvocationQueue`:
//! - In-place upgrade of pre-existing `_gamja.function.async` on `QueueNameExists`
//! - Draining shared safety-net `_gamja.function.dlq` into isolated per-account DLQs
//! - Non-destructive cursor-paginated `list_dead_letters` & filtered `redrive_dead_letters`
//!   beyond 1,000 noise messages without calling `receive_message` / `change_message_visibility`
//! - Keeping receive times independent from execution admission, plus restart/failover/split-leader
//!   durability over real `volume::Store` + `SqsEngine`.
#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::Ordering},
};

use contracts::sqs::{
    ChangeMessageVisibilityReq, ClaimMessageByCursorReq, ClaimMessageByCursorResp, CreateQueueReq,
    CreateQueueResp, DeleteMessageReq, FUNCTION_ASYNC_QUEUE_NAME, FUNCTION_DLQ_QUEUE_NAME,
    GetQueueUrlReq, GetQueueUrlResp, PeekMessagesReq, PeekMessagesResp, ReceiveMessageReq,
    ReceiveMessageResp, SYSTEM_QUEUE_NAMESPACE, SendMessageReq, SendMessageResp,
    SendRedrivenMessageReq, SetQueueAttributesReq, SqsError, SqsFuture, SqsPort,
    StartMessageMoveTaskReq, StartMessageMoveTaskResp, function_account_dlq_queue_name,
};
use function::{
    dlq::DeadLetterQueue,
    ports::AsyncInvocationQueue,
    record::{AsyncInvocationEnvelope, DeadLetterFailure, FailureSource},
    store::SqsAsyncInvocationQueue,
};
use parking_lot::Mutex;

const REGION: &str = "us-east-1";

fn sample_env(ns: &str, fn_name: &str, req_id: &str) -> AsyncInvocationEnvelope {
    AsyncInvocationEnvelope {
        schedule_destination: None,
        request_id: req_id.into(),
        namespace: ns.into(),
        function_name: fn_name.into(),
        qualifier: None,
        function_instance_id: Some("inst-1".into()),
        payload: r#"{"ok":true}"#.into(),
        enqueued_at_ms: 1_000_000,
        attempt: 0,
        first_attempt_ms: None,
        failure: None,
    }
}

mod real_storage {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use contracts::{
        slab::SlabPort,
        sqs::{GetQueueAttributesReq, ListMessageMoveTasksReq, PurgeQueueReq},
        storage::KvDurabilityPort,
    };
    use contracts_test_support::InlineOnly;
    use model::{
        Result,
        time::{Clock, ManualClock},
    };
    use sqs::{
        SqsConfig, SqsEngine, SqsStoreRouter,
        cell::store::{CellDurableStore, queue_hash},
    };
    use std::{
        path::Path,
        sync::{atomic::AtomicBool, mpsc},
        time::Duration,
    };
    use table::engine::TableEngine;
    use volume::{Limits, Store, device::Group};

    type Gate = (tokio::sync::oneshot::Sender<()>, mpsc::Receiver<()>);

    #[derive(Default)]
    struct WriteGate {
        next: Mutex<Option<Gate>>,
        after_next: Mutex<Option<Gate>>,
        reject_once: AtomicBool,
        lose_reply: AtomicBool,
    }

    fn pause_once(slot: &Mutex<Option<Gate>>) {
        let gate = slot.lock().take();
        if let Some((entered, release)) = gate {
            entered.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(20)).unwrap();
        }
    }

    impl KvDurabilityPort for WriteGate {
        fn before_write(&self, _: u64) -> Result<()> {
            pause_once(&self.next);
            if self.reject_once.swap(false, Ordering::SeqCst) {
                return Err(model::Error::Conflict(
                    "injected destination write rejection".into(),
                ));
            }
            Ok(())
        }
        fn after_commit(&self, _: u64, _: u64) -> Result<()> {
            if self.lose_reply.swap(false, Ordering::SeqCst) {
                return Err(model::Error::Conflict("lost commit reply".into()));
            }
            pause_once(&self.after_next);
            Ok(())
        }
    }

    fn notifying_table(
        inner: Arc<TableEngine>,
        move_task_updated: Arc<tokio::sync::Notify>,
        pickup: Arc<Mutex<Option<Gate>>>,
    ) -> Arc<dyn contracts::table::TablePort> {
        Arc::new(
            contracts_test_support::HookedTable::new(inner)
                .on_get_settled(move |port, req| {
                    pause_once(&pickup);
                    port.get_settled_item(req)
                })
                .on_put(move |port, req| {
                    let resp = port.put_item(req)?;
                    if req.item.contains_key("task_handle") {
                        move_task_updated.notify_waiters();
                    }
                    Ok(resp)
                }),
        )
    }

    async fn queue_attrs(engine: &SqsEngine, queue_url: &str) -> BTreeMap<String, String> {
        engine
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: queue_url.to_owned(),
                attribute_names: vec!["All".into()],
            })
            .await
            .unwrap()
            .attributes
    }

    async fn wait_move_task_completed(
        engine: &SqsEngine,
        updated: &tokio::sync::Notify,
        source_arn: &str,
        expected_handle: &str,
        expected_moved: u64,
    ) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let notified = updated.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let tasks = engine
                    .list_message_move_tasks(&ListMessageMoveTasksReq {
                        source_arn: source_arn.to_owned(),
                        max_results: Some(10),
                    })
                    .await
                    .unwrap();
                let info = tasks
                    .results
                    .iter()
                    .find(|t| t.task_handle.as_deref() == Some(expected_handle))
                    .expect("move task listed");
                if info.status == "COMPLETED" {
                    assert_eq!(info.approximate_number_of_messages_moved, expected_moved);
                    break;
                }
                assert_eq!(info.status, "RUNNING");
                notified.await;
            }
        })
        .await
        .unwrap();
    }

    async fn poll_one_and_ack(queue: &SqsAsyncInvocationQueue, expected_req_id: &str) {
        let deliveries = queue.poll(10, 0, 30).await.unwrap();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].envelope.request_id, expected_req_id);
        queue.ack(&deliveries[0].receipt_handle).await.unwrap();
    }

    async fn enqueue_dlq(q: &SqsAsyncInvocationQueue, ns: &str, f: &str, id: &str) {
        q.enqueue_dead_letter(ns, failed(ns, f, id)).await.unwrap();
    }

    async fn start_move(q: &SqsAsyncInvocationQueue, ns: &str) -> String {
        q.redrive_dead_letters(ns, None, None, None)
            .await
            .unwrap()
            .task_handle
            .expect("unfiltered redrive starts move task")
    }

    async fn redrive_one(q: &SqsAsyncInvocationQueue, ns: &str) -> Option<u64> {
        q.redrive_dead_letters(ns, Some("target"), Some(1), None)
            .await
            .unwrap()
            .redriven_count
    }

    async fn peek_queue(engine: &SqsEngine, url: &str, max: u32) -> PeekMessagesResp {
        engine
            .peek_messages(&PeekMessagesReq {
                queue_url: url.to_owned(),
                max_number_of_messages: Some(max),
                cursor: None,
            })
            .await
            .unwrap()
    }

    fn open_store_image(dir: &Path, name: &str, size_bytes: u64) -> Arc<Store> {
        let path = dir.join(name);
        let group = if path.exists() {
            Group::open(&[path]).unwrap()
        } else {
            Group::create_image(path, size_bytes).unwrap()
        };
        Arc::new(Store::new(group, Limits::default()).unwrap())
    }

    struct Router {
        stores: [Arc<Store>; 4],
        pickup: Arc<Mutex<Option<Gate>>>,
        destination_gate: Arc<WriteGate>,
        source_gate: Arc<WriteGate>,
        fail_queue_pk: Mutex<Option<String>>,
        move_task_updated: Arc<tokio::sync::Notify>,
    }

    impl SqsStoreRouter for Router {
        fn open_queue_handles(
            &self,
            key: &[u8],
        ) -> Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
            let key = std::str::from_utf8(key).unwrap();
            let queue_pk = key.split_once('#').unwrap().0;
            if self
                .fail_queue_pk
                .lock()
                .as_deref()
                .is_some_and(|blocked| blocked == queue_pk)
            {
                return Err(model::Error::backend_message(
                    "injected queue write failure",
                ));
            }
            let hash = queue_hash(key);
            let store = self.stores[usize::from(hash[0]) % self.stores.len()].clone();
            let durability: Arc<dyn KvDurabilityPort> = if queue_pk
                == sqs::catalog::SqsCatalog::queue_pk(
                    SYSTEM_QUEUE_NAMESPACE,
                    FUNCTION_ASYNC_QUEUE_NAME,
                ) {
                self.destination_gate.clone()
            } else {
                self.source_gate.clone()
            };
            Ok((store, durability))
        }
    }

    fn open(path: &Path, clock: Arc<ManualClock>) -> (Arc<SqsEngine>, Arc<Router>) {
        let stores = std::array::from_fn(|idx| {
            open_store_image(path, &format!("queue-{idx}.img"), 128 << 20)
        });
        let move_task_updated = Arc::new(tokio::sync::Notify::new());
        let router = Arc::new(Router {
            stores,
            pickup: Default::default(),
            destination_gate: Default::default(),
            source_gate: Default::default(),
            fail_queue_pk: Mutex::new(None),
            move_task_updated: move_task_updated.clone(),
        });
        let slab: Arc<dyn SlabPort> = Arc::new(InlineOnly);
        let tables = Arc::new(TableEngine::new(router.stores[0].clone(), slab.clone()));
        let observed_tables =
            notifying_table(tables.clone(), move_task_updated, router.pickup.clone());
        let engine = SqsEngine::open_with_router_and_clock(
            router.clone(),
            slab,
            observed_tables,
            tables,
            SqsConfig::default(),
            clock,
        );
        (engine, router)
    }

    async fn open_queue(
        dir: &Path,
        now_ms: u64,
    ) -> (
        Arc<SqsEngine>,
        Arc<Router>,
        Arc<ManualClock>,
        SqsAsyncInvocationQueue,
    ) {
        let clock = ManualClock::arc(now_ms);
        let (engine, router) = open(dir, clock.clone());
        let queue = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
            .await
            .unwrap();
        (engine, router, clock, queue)
    }

    fn failed(ns: &str, name: &str, id: &str) -> AsyncInvocationEnvelope {
        let mut envelope = sample_env(ns, name, id);
        envelope.failure = Some(DeadLetterFailure {
            attempts: 3,
            last_error_type: "Error".into(),
            last_error_message: "failed".into(),
            first_attempt_ms: 1_001_000,
            last_attempt_ms: 1_003_000,
            source: FailureSource::Async,
        });
        envelope
    }

    fn store_queue_count(store: Arc<Store>, storage_key: &str) -> usize {
        let durable = CellDurableStore::new(store, Arc::new(InlineOnly));
        let mut count = 0;
        durable
            .visit_queue_messages(&queue_hash(storage_key), |_| {
                count += 1;
                Ok(())
            })
            .unwrap();
        count
    }

    fn queue_count(engine: &SqsEngine, router: &dyn SqsStoreRouter, name: &str) -> usize {
        let pk = sqs::catalog::SqsCatalog::queue_pk(SYSTEM_QUEUE_NAMESPACE, name);
        let pk = engine.queue_storage_key(&pk).unwrap();
        let (store, _) = router.open_queue_handles(pk.as_bytes()).unwrap();
        store_queue_count(store, &pk)
    }

    fn assert_empty(engine: &SqsEngine, router: &dyn SqsStoreRouter, name: &str) {
        assert_eq!(
            queue_count(engine, router, name),
            0,
            "durable queue {name} has residual messages"
        );
    }

    fn assert_both_empty(engine: &SqsEngine, router: &dyn SqsStoreRouter, ns: &str) {
        assert_empty(engine, router, &function_account_dlq_queue_name(ns));
        assert_empty(engine, router, FUNCTION_ASYNC_QUEUE_NAME);
    }

    #[tokio::test]
    async fn safety_net_dlq_demuxes_into_isolated_account_dlqs_with_failure_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let (sqs, router, _, queue) = open_queue(dir.path(), 2_000_000).await;

        for (ns, fn_name, req_id) in [
            ("acct-a", "fn-a", "req-poison-a"),
            ("acct-b", "fn-b", "req-poison-b"),
        ] {
            sqs.send_message(&SendMessageReq {
                queue_url: queue.system_dlq_url().to_owned(),
                message_body: serde_json::to_string(&sample_env(ns, fn_name, req_id)).unwrap(),
                ..Default::default()
            })
            .await
            .unwrap();
        }

        let acct_b_pk = sqs::catalog::SqsCatalog::queue_pk(
            SYSTEM_QUEUE_NAMESPACE,
            &function_account_dlq_queue_name("acct-b"),
        );
        *router.fail_queue_pk.lock() = Some(acct_b_pk);
        assert!(queue.drain_safety_net_dlq(10).await.is_err());
        assert_eq!(
            queue_count(&sqs, router.as_ref(), FUNCTION_DLQ_QUEUE_NAME),
            1
        );

        *router.fail_queue_pk.lock() = None;
        let a_list = queue
            .list_dead_letters("acct-a", None, None, 50)
            .await
            .unwrap();
        assert_eq!(a_list.dead_letters.len(), 1);
        assert_eq!(a_list.dead_letters[0].request_id, "req-poison-a");
        let a_failure = a_list.dead_letters[0]
            .failure
            .as_ref()
            .expect("synthesized failure metadata must be populated");
        assert_eq!(a_failure.last_error_type, "MaxReceiveCountExceeded");
        assert_eq!(a_failure.attempts, 0);

        let b_list = queue
            .list_dead_letters("acct-b", None, None, 50)
            .await
            .unwrap();
        assert_eq!(b_list.dead_letters.len(), 1);
        assert_eq!(b_list.dead_letters[0].request_id, "req-poison-b");
        assert_empty(&sqs, router.as_ref(), FUNCTION_DLQ_QUEUE_NAME);
        sqs.shutdown().await;
    }

    #[tokio::test]
    async fn filtered_list_and_redrive_beyond_1000_messages_never_truncate_or_mutate_visibility() {
        let dir = tempfile::tempdir().unwrap();
        let (sqs, router, _, queue) = open_queue(dir.path(), 3_000_000).await;

        for i in 0..1_050 {
            enqueue_dlq(&queue, "acct-big", "fn-noise", &format!("req-fn-noise-{i}")).await;
        }
        for i in 0..5 {
            enqueue_dlq(
                &queue,
                "acct-big",
                "fn-target",
                &format!("req-fn-target-{i}"),
            )
            .await;
        }

        let (account_dlq_url, _) = queue.ensure_account_dlq("acct-big").await.unwrap();
        let account_dlq_name = function_account_dlq_queue_name("acct-big");

        let (mut found, mut page_token, mut pages) = (Vec::new(), None, 0);
        loop {
            pages += 1;
            let resp = queue
                .list_dead_letters("acct-big", Some("fn-target"), page_token.as_deref(), 50)
                .await
                .unwrap();
            found.extend(resp.dead_letters);
            if resp.next_page.is_none() {
                break;
            }
            page_token = resp.next_page;
            assert!(pages <= 5, "pagination must terminate");
        }
        assert_eq!((pages, found.len()), (2, 5));

        assert_eq!(
            queue_attrs(&sqs, &account_dlq_url).await["ApproximateNumberOfMessagesNotVisible"],
            "0"
        );
        let sample_peek = peek_queue(&sqs, &account_dlq_url, 50).await;
        assert!(sample_peek.messages.iter().all(|m| {
            m.message
                .attributes
                .get("ApproximateReceiveCount")
                .map(String::as_str)
                == Some("0")
        }));

        let redrive = queue
            .redrive_dead_letters("acct-big", Some("fn-target"), Some(5), None)
            .await
            .unwrap();
        assert_eq!(redrive.redriven_count, Some(5));
        assert_eq!(queue_count(&sqs, router.as_ref(), &account_dlq_name), 1_050);
        assert_eq!(
            queue_count(&sqs, router.as_ref(), FUNCTION_ASYNC_QUEUE_NAME),
            5
        );
        assert_eq!(
            queue_attrs(&sqs, &account_dlq_url).await["ApproximateNumberOfMessagesNotVisible"],
            "0"
        );
        sqs.shutdown().await;
    }

    mod scale {
        #[tokio::test]
        async fn filtered_redrive_resumes_after_capped_scan() {
            super::filtered_redrive(2_415, Some(2)).await;
        }
        #[tokio::test]
        #[ignore = "heavy: full filtered scan budget"]
        async fn filtered_redrive_resumes_beyond_10000_unrelated_real_messages() {
            super::filtered_redrive(10_415, None).await;
        }
    }

    async fn filtered_redrive(noise: usize, limit: Option<usize>) {
        let dir = tempfile::tempdir().unwrap();
        let (engine, router, _, queue) = open_queue(dir.path(), 2_000_000).await;
        let ns = "long-prefix";
        let (url, _) = queue.ensure_account_dlq(ns).await.unwrap();
        for i in 0..noise {
            enqueue_dlq(&queue, ns, "noise", &format!("noise-{i}")).await;
        }
        enqueue_dlq(&queue, ns, "target", "late-match").await;
        let first = queue
            .redrive_dead_letters(ns, Some("target"), limit, None)
            .await
            .unwrap();
        assert_eq!(first.redriven_count, Some(0));
        let continuation = first
            .next_page
            .expect("scan budget must return a continuation");
        let second = queue
            .redrive_dead_letters(ns, Some("target"), limit, Some(&continuation))
            .await
            .unwrap();
        assert_eq!(
            (second.redriven_count, second.next_page.is_none()),
            (Some(1), true)
        );
        poll_one_and_ack(&queue, "late-match").await;
        engine
            .purge_queue(&PurgeQueueReq { queue_url: url })
            .await
            .unwrap();
        assert_both_empty(&engine, router.as_ref(), ns);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn execution_claim_survives_unknown_commit_restart_and_receipt_race() {
        receipt_race(false).await;
        receipt_race(true).await;
    }

    async fn receipt_race(timer_first: bool) {
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualClock::arc(4_000_000);
        let one = async |queue: &SqsAsyncInvocationQueue, engine: &SqsEngine| {
            let msgs = queue.poll(2, 0, 1).await.unwrap();
            let [msg]: [_; 1] = msgs.try_into().unwrap_or_else(|actual: Vec<_>| {
                panic!(
                    "timer_first={timer_first} now={} receipts={actual:?} timers={:?}",
                    clock.now_ms(),
                    engine.timer_metrics()
                )
            });
            msg
        };
        let stale;
        {
            let (engine, router) = open(dir.path(), clock.clone());
            let queue = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
                .await
                .unwrap();
            queue
                .enqueue(sample_env("acct", "target", "claim"))
                .await
                .unwrap();
            let delivery = one(&queue, &engine).await;
            assert!(
                queue
                    .claim_execution(&delivery, clock.now_ms(), 2, 4)
                    .await
                    .is_err()
            );
            let mut wrong = delivery.clone();
            wrong.message_id.push('x');
            assert!(queue.claim_execution(&wrong, u64::MAX, 2, 4).await.is_err());
            router
                .destination_gate
                .reject_once
                .store(true, Ordering::SeqCst);
            assert!(
                queue
                    .claim_execution(&delivery, u64::MAX, 2, 4)
                    .await
                    .is_err()
            );
            queue
                .nack_with_delay(&delivery.receipt_handle, 0)
                .await
                .unwrap();
            stale = one(&queue, &engine).await;
            assert_eq!(
                (stale.envelope.attempt, stale.envelope.first_attempt_ms),
                (0, None)
            );
            clock.advance_ms(100);
            router
                .destination_gate
                .lose_reply
                .store(true, Ordering::SeqCst);
            assert!(queue.claim_execution(&stale, u64::MAX, 2, 4).await.is_err());
            assert!(queue.claim_execution(&stale, u64::MAX, 2, 4).await.is_err());
            clock.advance_ms(1500);
            engine.drive_wheel_once();
            assert!(queue.poll(1, 0, 1).await.unwrap().is_empty());
            engine.shutdown().await;
        }
        let (engine, router) = open(dir.path(), clock.clone());
        let queue = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
            .await
            .unwrap();
        // Join the autonomous driver before advancing either restored deadline.
        engine.shutdown().await;
        clock.advance_ms(500);
        assert!(queue.poll(1, 0, 1).await.unwrap().is_empty());
        clock.advance_ms(3000);
        engine.drive_wheel_once();
        let current = one(&queue, &engine).await;
        assert_eq!(
            (
                current.envelope.attempt,
                current.envelope.first_attempt_ms,
                current.last_attempt_ms
            ),
            (1, Some(4_000_100), Some(4_000_100))
        );
        assert!(queue.claim_execution(&stale, u64::MAX, 2, 4).await.is_err());

        let bound = Duration::from_secs(5);
        let barrier = tokio::sync::Barrier::new(2);
        let race = async || {
            barrier.wait().await;
            queue.claim_execution(&current, u64::MAX, 2, 1).await
        };
        let (a, b) = tokio::time::timeout(bound, async { tokio::join!(race(), race()) })
            .await
            .unwrap();
        let wins: Vec<_> = [a, b].into_iter().flatten().collect();
        assert_eq!(wins.len(), 1, "{wins:?} {current:?}");
        assert_eq!(
            (wins[0].ordinal, wins[0].first_ms, wins[0].last_ms),
            (2, 4_000_100, clock.now_ms())
        );

        let deadline = wins[0].last_ms + 1000;
        clock.advance_ms(999);
        assert!(queue.poll(1, 0, 1).await.unwrap().is_empty());
        clock.advance_ms(1);
        assert_eq!(clock.now_ms(), deadline);
        assert!(
            queue
                .claim_execution(&current, u64::MAX, 3, 1)
                .await
                .is_err()
        );
        if timer_first {
            // The catalog lookup follows take_due and precedes dispatch to the cell.
            let (entered, pickup) = tokio::sync::oneshot::channel();
            let (release, resume) = mpsc::channel();
            *router.pickup.lock() = Some((entered, resume));
            let driver = engine.clone();
            let dispatch = tokio::task::spawn_blocking(move || driver.drive_wheel_once());
            tokio::time::timeout(bound, pickup)
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "pickup deadline={deadline} {current:?} {:?}",
                        engine.timer_metrics()
                    )
                })
                .unwrap();
            let pending = queue.poll(2, 0, 1).await.unwrap();
            release.send(()).unwrap();
            tokio::time::timeout(bound, dispatch)
                .await
                .unwrap()
                .unwrap();
            assert!(pending.is_empty(), "in flight: {pending:?}");
        }
        // Otherwise receive itself owns the due timer.
        let exhausted = one(&queue, &engine).await;
        let timers = engine.timer_metrics();
        assert_eq!(timers.retries_scheduled_total, 0, "{current:?} {timers:?}");
        assert_eq!(exhausted.message_id, current.message_id);
        assert_ne!(exhausted.receipt_handle, current.receipt_handle);
        assert_eq!(exhausted.envelope.attempt, 2, "{exhausted:?} {timers:?}");
        assert_eq!(exhausted.envelope.first_attempt_ms, Some(wins[0].first_ms));
        assert_eq!(exhausted.last_attempt_ms, Some(wins[0].last_ms));
        assert!(
            queue
                .claim_execution(&exhausted, u64::MAX, 2, 1)
                .await
                .is_err()
        );
        queue.ack(&exhausted.receipt_handle).await.unwrap();
        assert_empty(&engine, router.as_ref(), FUNCTION_ASYNC_QUEUE_NAME);
    }

    struct SqsTestProxy {
        active_engine: Mutex<Arc<SqsEngine>>,
        source_url: Mutex<Option<String>>,
        drop_next_dest_ack: AtomicBool,
        fail_next_source_delete: AtomicBool,
        captured_receipt: Mutex<Option<String>>,
        release_results: Mutex<Vec<bool>>,
    }

    impl SqsTestProxy {
        fn new(engine: Arc<SqsEngine>) -> Arc<Self> {
            Arc::new(Self {
                active_engine: Mutex::new(engine),
                source_url: Mutex::new(None),
                drop_next_dest_ack: AtomicBool::new(false),
                fail_next_source_delete: AtomicBool::new(false),
                captured_receipt: Mutex::new(None),
                release_results: Mutex::new(Vec::new()),
            })
        }
        fn current(&self) -> Arc<SqsEngine> {
            self.active_engine.lock().clone()
        }
    }

    macro_rules! delegate_sqs {
        ($(fn $name:ident(&'a self, req: &'a $req:ty) -> SqsFuture<'a, $resp:ty>;)*) => {
            $(
                fn $name<'a>(&'a self, req: &'a $req) -> SqsFuture<'a, $resp> {
                    Box::pin(async move { self.current().$name(req).await })
                }
            )*
        };
    }

    impl SqsPort for SqsTestProxy {
        delegate_sqs! {
            fn create_queue(&'a self, req: &'a CreateQueueReq) -> SqsFuture<'a, CreateQueueResp>;
            fn get_queue_url(&'a self, req: &'a GetQueueUrlReq) -> SqsFuture<'a, GetQueueUrlResp>;
            fn set_queue_attributes(&'a self, req: &'a SetQueueAttributesReq) -> SqsFuture<'a, ()>;
            fn send_message(&'a self, req: &'a SendMessageReq) -> SqsFuture<'a, SendMessageResp>;
            fn receive_message(&'a self, req: &'a ReceiveMessageReq) -> SqsFuture<'a, ReceiveMessageResp>;
            fn peek_messages(&'a self, req: &'a PeekMessagesReq) -> SqsFuture<'a, PeekMessagesResp>;
            fn start_message_move_task(&'a self, req: &'a StartMessageMoveTaskReq) -> SqsFuture<'a, StartMessageMoveTaskResp>;
        }
        fn send_redriven_message<'a>(
            &'a self,
            req: &'a SendRedrivenMessageReq,
        ) -> SqsFuture<'a, ()> {
            Box::pin(async move {
                self.current().send_redriven_message(req).await?;
                if self.drop_next_dest_ack.swap(false, Ordering::SeqCst) {
                    return Err(SqsError::internal(
                        "injected lost destination acknowledgment after commit",
                    ));
                }
                Ok(())
            })
        }
        fn claim_message_by_cursor<'a>(
            &'a self,
            req: &'a ClaimMessageByCursorReq,
        ) -> SqsFuture<'a, ClaimMessageByCursorResp> {
            Box::pin(async move {
                let resp = self.current().claim_message_by_cursor(req).await?;
                if let Some(ref msg) = resp.message {
                    *self.captured_receipt.lock() = Some(msg.receipt_handle.clone());
                }
                Ok(resp)
            })
        }
        fn delete_message<'a>(&'a self, req: &'a DeleteMessageReq) -> SqsFuture<'a, ()> {
            Box::pin(async move {
                let is_source = self
                    .source_url
                    .lock()
                    .as_deref()
                    .is_some_and(|u| u == req.queue_url);
                if is_source && self.fail_next_source_delete.swap(false, Ordering::SeqCst) {
                    return Err(SqsError::internal(
                        "injected source delete failure after destination commit",
                    ));
                }
                self.current().delete_message(req).await
            })
        }
        fn change_message_visibility<'a>(
            &'a self,
            req: &'a ChangeMessageVisibilityReq,
        ) -> SqsFuture<'a, ()> {
            Box::pin(async move {
                let res = self.current().change_message_visibility(req).await;
                if req.visibility_timeout == 0 {
                    self.release_results.lock().push(res.is_ok());
                }
                res
            })
        }
        contracts_test_support::reject_sqs_management!();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn filtered_redrive_retry_is_idempotent_after_lost_destination_ack_and_failed_source_delete()
     {
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualClock::arc(7_000_000);
        let (engine, router) = open(dir.path(), clock.clone());
        let ns = "retry-safety";
        let dlq_name = function_account_dlq_queue_name(ns);
        let proxy = SqsTestProxy::new(engine.clone());
        let queue = SqsAsyncInvocationQueue::ensure(proxy.clone(), REGION)
            .await
            .unwrap();
        let (dlq_url, dlq_arn) = queue.ensure_account_dlq(ns).await.unwrap();
        *proxy.source_url.lock() = Some(dlq_url);

        // 1. Lost destination ack
        enqueue_dlq(&queue, ns, "target", "lost-dest-ack").await;
        proxy.drop_next_dest_ack.store(true, Ordering::SeqCst);
        assert!(
            queue
                .redrive_dead_letters(ns, Some("target"), Some(1), None)
                .await
                .is_err()
        );
        assert_eq!(queue_count(&engine, router.as_ref(), &dlq_name), 1);
        assert_eq!(
            queue_count(&engine, router.as_ref(), FUNCTION_ASYNC_QUEUE_NAME),
            1
        );
        assert_eq!(redrive_one(&queue, ns).await, Some(1));
        assert_empty(&engine, router.as_ref(), &dlq_name);
        assert_eq!(
            queue_count(&engine, router.as_ref(), FUNCTION_ASYNC_QUEUE_NAME),
            1
        );
        poll_one_and_ack(&queue, "lost-dest-ack").await;
        assert_empty(&engine, router.as_ref(), FUNCTION_ASYNC_QUEUE_NAME);

        // 2. Failed source delete past destination 24h retention
        enqueue_dlq(&queue, ns, "target", "failed-source-delete").await;
        proxy.fail_next_source_delete.store(true, Ordering::SeqCst);
        assert!(
            queue
                .redrive_dead_letters(ns, Some("target"), Some(1), None)
                .await
                .is_err()
        );
        assert_eq!(queue_count(&engine, router.as_ref(), &dlq_name), 1);
        assert_eq!(
            queue_count(&engine, router.as_ref(), FUNCTION_ASYNC_QUEUE_NAME),
            1
        );
        clock.advance_ms(86_401_000);
        assert!(queue.poll(10, 0, 30).await.unwrap().is_empty());
        assert_empty(&engine, router.as_ref(), FUNCTION_ASYNC_QUEUE_NAME);
        assert_eq!(queue_count(&engine, router.as_ref(), &dlq_name), 1);
        assert_eq!(redrive_one(&queue, ns).await, Some(1));
        assert_both_empty(&engine, router.as_ref(), ns);

        // 3. Failed source delete followed by unfiltered StartMessageMoveTask
        enqueue_dlq(&queue, ns, "target", "failed-del-unfiltered").await;
        proxy.fail_next_source_delete.store(true, Ordering::SeqCst);
        assert!(
            queue
                .redrive_dead_letters(ns, Some("target"), Some(1), None)
                .await
                .is_err()
        );
        assert_eq!(queue_count(&engine, router.as_ref(), &dlq_name), 1);
        assert_eq!(
            queue_count(&engine, router.as_ref(), FUNCTION_ASYNC_QUEUE_NAME),
            1
        );
        let task_handle = start_move(&queue, ns).await;
        wait_move_task_completed(
            &engine,
            &router.move_task_updated,
            &dlq_arn,
            &task_handle,
            1,
        )
        .await;
        poll_one_and_ack(&queue, "failed-del-unfiltered").await;
        assert_both_empty(&engine, router.as_ref(), ns);
        engine.shutdown().await;
    }
}
