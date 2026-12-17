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
    queue_gamja_arn,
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
        test_support::InlineOnly,
    };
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
        sync::{
            atomic::{AtomicBool, AtomicUsize},
            mpsc,
        },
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

    impl WriteGate {
        fn hold_next(&self) -> (tokio::sync::oneshot::Receiver<()>, mpsc::Sender<()>) {
            let (entered, wait_entered) = tokio::sync::oneshot::channel();
            let (release, wait_release) = mpsc::channel();
            *self.next.lock() = Some((entered, wait_release));
            (wait_entered, release)
        }
        fn hold_next_after_commit(&self) -> (tokio::sync::oneshot::Receiver<()>, mpsc::Sender<()>) {
            let (entered, wait_entered) = tokio::sync::oneshot::channel();
            let (release, wait_release) = mpsc::channel();
            *self.after_next.lock() = Some((entered, wait_release));
            (wait_entered, release)
        }
    }

    impl KvDurabilityPort for WriteGate {
        fn before_write(&self, _: u64) -> Result<()> {
            let gate = self.next.lock().take();
            if let Some((entered, release)) = gate {
                entered.send(()).unwrap();
                release.recv_timeout(Duration::from_secs(20)).unwrap();
            }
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
            let gate = self.after_next.lock().take();
            if let Some((entered, release)) = gate {
                entered.send(()).unwrap();
                release.recv_timeout(Duration::from_secs(20)).unwrap();
            }
            Ok(())
        }
    }

    fn notifying_table(
        inner: Arc<TableEngine>,
        move_task_updated: Arc<tokio::sync::Notify>,
    ) -> Arc<dyn contracts::table::TablePort> {
        Arc::new(
            contracts::test_support::HookedTable::new(inner).on_put(move |port, req| {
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

    async fn assert_move_task_running(engine: &SqsEngine, source_arn: &str, handle: &str) {
        // Retained: execute_move_loop parks on private QueueRuntime::waiters without an external hook.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let tasks = engine
            .list_message_move_tasks(&ListMessageMoveTasksReq {
                source_arn: source_arn.to_owned(),
                max_results: Some(10),
            })
            .await
            .unwrap();
        let status = &tasks
            .results
            .iter()
            .find(|t| t.task_handle.as_deref() == Some(handle))
            .expect("move task listed")
            .status;
        assert_eq!(status, "RUNNING", "move task must wait for active claim");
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

    async fn assert_vis(engine: &SqsEngine, url: &str, avail: &str, not_vis: &str) {
        let a = queue_attrs(engine, url).await;
        assert_eq!(
            (
                a["ApproximateNumberOfMessages"].as_str(),
                a["ApproximateNumberOfMessagesNotVisible"].as_str()
            ),
            (avail, not_vis)
        );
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
            destination_gate: Default::default(),
            source_gate: Default::default(),
            fail_queue_pk: Mutex::new(None),
            move_task_updated: move_task_updated.clone(),
        });
        let slab: Arc<dyn SlabPort> = Arc::new(InlineOnly);
        let tables = Arc::new(TableEngine::new(router.stores[0].clone(), slab.clone()));
        let observed_tables = notifying_table(tables.clone(), move_task_updated);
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
    async fn ensure_upgrades_preexisting_async_queue_in_place_on_queue_name_exists() {
        let dir = tempfile::tempdir().unwrap();
        let (sqs, _) = open(dir.path(), ManualClock::arc(1_000_000));
        let legacy_attrs = BTreeMap::from([
            ("MaximumMessageSize".into(), "1048576".into()),
            ("MessageRetentionPeriod".into(), "86400".into()),
        ]);
        let async_url = sqs
            .create_queue(&CreateQueueReq {
                namespace: SYSTEM_QUEUE_NAMESPACE.into(),
                queue_name: FUNCTION_ASYNC_QUEUE_NAME.into(),
                attributes: legacy_attrs,
                ..Default::default()
            })
            .await
            .unwrap()
            .queue_url;

        let queue = SqsAsyncInvocationQueue::ensure(sqs.clone(), REGION)
            .await
            .expect("ensure must upgrade pre-existing queue instead of failing on QueueNameExists");
        assert_eq!(queue.queue_url(), async_url);

        let attrs = queue_attrs(&sqs, &async_url).await;
        let dlq_attrs = queue_attrs(&sqs, queue.system_dlq_url()).await;
        let parsed: serde_json::Value = serde_json::from_str(&attrs["RedrivePolicy"]).unwrap();
        assert_eq!(
            parsed["deadLetterTargetArn"],
            dlq_attrs["QueueArn"].as_str()
        );
        assert_eq!(parsed["maxReceiveCount"], 100);
        sqs.shutdown().await;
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

    #[tokio::test]
    async fn unclaimed_receives_and_fresh_redrive_have_no_execution_timestamp() {
        let dir = tempfile::tempdir().unwrap();
        let (sqs, _, clock, queue) = open_queue(dir.path(), 5_000_000).await;

        let mut env = sample_env("acct-ts", "fn-ts", "req-ts-1");
        env.enqueued_at_ms = 5_000_000;
        queue.enqueue(env).await.unwrap();

        clock.advance_ms(30_000);
        let first = queue.poll(1, 0, 30).await.unwrap();
        assert_eq!(
            (
                first.len(),
                first[0].envelope.attempt,
                first[0].envelope.first_attempt_ms
            ),
            (1, 0, None)
        );

        queue
            .nack_with_delay(&first[0].receipt_handle, 0)
            .await
            .unwrap();
        clock.advance_ms(15_000);
        let second = queue.poll(1, 0, 30).await.unwrap();
        assert_eq!(
            (
                second.len(),
                second[0].envelope.attempt,
                second[0].envelope.first_attempt_ms
            ),
            (1, 0, None)
        );
        queue.ack(&second[0].receipt_handle).await.unwrap();

        let mut dlq_env = second[0].envelope.clone();
        dlq_env.failure = failed("acct-ts", "fn-ts", "req-ts-1").failure;
        queue.enqueue_dead_letter("acct-ts", dlq_env).await.unwrap();
        clock.advance_ms(60_000);
        queue
            .redrive_dead_letters("acct-ts", Some("fn-ts"), Some(1), None)
            .await
            .unwrap();
        clock.advance_ms(5_000);
        let redriven = queue.poll(1, 0, 30).await.unwrap();
        assert_eq!(
            (
                redriven.len(),
                redriven[0].envelope.attempt,
                redriven[0].envelope.first_attempt_ms
            ),
            (1, 0, None)
        );
        sqs.shutdown().await;
    }

    #[tokio::test]
    async fn expired_empty_peek_page_does_not_hide_live_messages() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, router, clock, queue) = open_queue(dir.path(), 1_000_000).await;
        let ns = "expired-prefix";
        let (url, _) = queue.ensure_account_dlq(ns).await.unwrap();
        engine
            .set_queue_attributes(&SetQueueAttributesReq {
                queue_url: url.clone(),
                attributes: [("MessageRetentionPeriod".into(), "60".into())].into(),
            })
            .await
            .unwrap();
        for i in 0..319 {
            enqueue_dlq(&queue, ns, "noise", &format!("expired-{i}")).await;
        }
        clock.advance_ms(61_000);
        enqueue_dlq(&queue, ns, "target", "live").await;

        let raw_page = peek_queue(&engine, &url, 100).await;
        assert!(raw_page.messages.is_empty() && raw_page.next_cursor.is_some());

        let listed = queue
            .list_dead_letters(ns, Some("target"), None, 50)
            .await
            .unwrap();
        assert_eq!(listed.dead_letters.len(), 1);
        assert_eq!(listed.dead_letters[0].request_id, "live");
        assert_eq!(redrive_one(&queue, ns).await, Some(1));
        poll_one_and_ack(&queue, "live").await;
        engine
            .purge_queue(&PurgeQueueReq { queue_url: url })
            .await
            .unwrap();
        assert_both_empty(&engine, router.as_ref(), ns);
        engine.shutdown().await;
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn held_destination_activation_allows_concurrent_open_and_drains_on_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, router, _, queue) = open_queue(dir.path(), 3_000_000).await;
        let url = queue.queue_url().to_owned();
        let (entered, release) = router.destination_gate.hold_next();
        let held =
            tokio::spawn(async move { queue.enqueue(sample_env("acct", "target", "held")).await });
        entered.await.unwrap();

        assert_eq!(
            queue_attrs(&engine, &url).await["ApproximateNumberOfMessages"],
            "0"
        );
        router
            .destination_gate
            .reject_once
            .store(true, Ordering::SeqCst);
        release.send(()).unwrap();
        assert!(held.await.unwrap().is_err());
        assert_empty(&engine, router.as_ref(), FUNCTION_ASYNC_QUEUE_NAME);

        engine
            .delete_queue(&contracts::sqs::DeleteQueueReq { queue_url: url })
            .await
            .unwrap();
        engine.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn overlapping_filtered_and_unfiltered_redrives_have_one_durable_move() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, router, clock, queue_a) = open_queue(dir.path(), 3_000_000).await;
        let queue_b = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
            .await
            .unwrap();
        let ns = "redrive-race";
        let (dlq_url, arn) = queue_a.ensure_account_dlq(ns).await.unwrap();

        // 1. Overlapping rejection path
        enqueue_dlq(&queue_a, ns, "target", "recovered-after-reject").await;
        let (entered, release) = router.destination_gate.hold_next();
        router
            .destination_gate
            .reject_once
            .store(true, Ordering::SeqCst);
        let qa = queue_a.clone();
        let rejected = tokio::spawn(async move {
            qa.redrive_dead_letters(ns, Some("target"), Some(1), None)
                .await
        });
        entered.await.unwrap();
        let task_handle = start_move(&queue_b, ns).await;
        assert_move_task_running(&engine, &arn, &task_handle).await;
        release.send(()).unwrap();
        assert!(rejected.await.unwrap().is_err());
        wait_move_task_completed(&engine, &router.move_task_updated, &arn, &task_handle, 1).await;
        poll_one_and_ack(&queue_b, "recovered-after-reject").await;
        assert_both_empty(&engine, router.as_ref(), ns);

        // 2. Overlapping success path
        enqueue_dlq(&queue_a, ns, "target", "once").await;
        let (entered, release) = router.destination_gate.hold_next();
        let qa = queue_a.clone();
        let first = tokio::spawn(async move { redrive_one(&qa, ns).await });
        entered.await.unwrap();
        assert_eq!(redrive_one(&queue_b, ns).await, Some(0));
        let task_handle = start_move(&queue_b, ns).await;
        assert_move_task_running(&engine, &arn, &task_handle).await;
        release.send(()).unwrap();
        assert_eq!(first.await.unwrap(), Some(1));
        wait_move_task_completed(&engine, &router.move_task_updated, &arn, &task_handle, 0).await;
        poll_one_and_ack(&queue_b, "once").await;
        assert_both_empty(&engine, router.as_ref(), ns);

        // 3. Orphaned claim lease expiry
        enqueue_dlq(&queue_a, ns, "target", "orphan-claim").await;
        let peek = peek_queue(&engine, &dlq_url, 1).await;
        let entry = &peek.messages[0];
        let claimed = engine
            .claim_message_by_cursor(&ClaimMessageByCursorReq {
                queue_url: dlq_url,
                cursor: entry.cursor.clone(),
                message_id: entry.message.message_id.clone(),
                visibility_timeout: Some(30),
            })
            .await
            .unwrap();
        assert!(claimed.message.is_some());
        let task_handle = start_move(&queue_b, ns).await;
        // Retained: execute_move_loop parks on private QueueRuntime::waiters without an external hook.
        tokio::time::sleep(Duration::from_millis(100)).await;
        clock.advance_ms(31_000);
        engine.drive_wheel_once();
        wait_move_task_completed(&engine, &router.move_task_updated, &arn, &task_handle, 1).await;
        poll_one_and_ack(&queue_b, "orphan-claim").await;
        assert_both_empty(&engine, router.as_ref(), ns);
        engine.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cursor_claim_waits_for_durable_standard_send_publication() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, router, _, sender) = open_queue(dir.path(), 3_500_000).await;
        let receiver = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
            .await
            .unwrap();
        let ns = "publication-race";
        let (url, _) = sender.ensure_account_dlq(ns).await.unwrap();
        let _ = queue_attrs(&engine, &url).await;

        let (committed, publish) = router.source_gate.hold_next_after_commit();
        let sending = tokio::spawn(async move {
            sender
                .enqueue_dead_letter(ns, failed(ns, "target", "publication"))
                .await
                .unwrap();
        });
        committed.await.unwrap();

        assert_eq!(
            receiver
                .list_dead_letters(ns, Some("target"), None, 10)
                .await
                .unwrap()
                .dead_letters
                .len(),
            1
        );
        let (started, wait_started) = tokio::sync::oneshot::channel();
        let mut redrive = tokio::spawn(async move {
            started.send(()).unwrap();
            receiver
                .redrive_dead_letters(ns, Some("target"), Some(1), None)
                .await
                .unwrap()
        });
        wait_started.await.unwrap();
        let early = tokio::time::timeout(Duration::from_millis(100), &mut redrive).await;
        publish.send(()).unwrap();
        sending.await.unwrap();
        assert!(early.is_err(), "move must not claim an unpublished send");
        assert_eq!(redrive.await.unwrap().redriven_count, Some(1));

        assert_vis(&engine, &url, "0", "0").await;
        let queue = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
            .await
            .unwrap();
        poll_one_and_ack(&queue, "publication").await;
        assert_both_empty(&engine, router.as_ref(), ns);
        engine.shutdown().await;
    }

    async fn use_two_receives(engine: &SqsEngine, queue: &SqsAsyncInvocationQueue) {
        let policy = serde_json::json!({
            "deadLetterTargetArn": queue_gamja_arn(REGION, SYSTEM_QUEUE_NAMESPACE, FUNCTION_DLQ_QUEUE_NAME),
            "maxReceiveCount": 2
        })
        .to_string();
        engine
            .set_queue_attributes(&SetQueueAttributesReq {
                queue_url: queue.queue_url().into(),
                attributes: [("RedrivePolicy".into(), policy)].into(),
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn execution_claim_survives_unknown_commit_restart_and_receipt_race() {
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualClock::arc(4_000_000);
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
            let delivery = queue.poll(1, 0, 1).await.unwrap().remove(0);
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
            stale = queue.poll(1, 0, 1).await.unwrap().remove(0);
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
        clock.advance_ms(500);
        assert!(queue.poll(1, 0, 1).await.unwrap().is_empty());
        clock.advance_ms(3000);
        engine.drive_wheel_once();
        let current = queue.poll(1, 0, 1).await.unwrap().remove(0);
        assert_eq!(
            (
                current.envelope.attempt,
                current.envelope.first_attempt_ms,
                current.last_attempt_ms
            ),
            (1, Some(4_000_100), Some(4_000_100))
        );
        assert!(queue.claim_execution(&stale, u64::MAX, 2, 4).await.is_err());

        let barrier = Arc::new(std::sync::Barrier::new(2));
        let racers = [0, 1].map(|_| {
            let (queue, current, barrier) = (queue.clone(), current.clone(), barrier.clone());
            let handle = tokio::runtime::Handle::current();
            tokio::task::spawn_blocking(move || {
                barrier.wait();
                handle.block_on(queue.claim_execution(&current, u64::MAX, 2, 1))
            })
        });
        let mut wins = Vec::new();
        for racer in racers {
            if let Ok(a) = racer.await.unwrap() {
                wins.push(a);
            }
        }
        assert_eq!(wins.len(), 1);
        assert_eq!(
            (wins[0].ordinal, wins[0].first_ms, wins[0].last_ms),
            (2, 4_000_100, clock.now_ms())
        );

        clock.advance_ms(2000);
        assert!(
            queue
                .claim_execution(&current, u64::MAX, 3, 1)
                .await
                .is_err()
        );
        engine.drive_wheel_once();
        let exhausted = queue.poll(1, 0, 1).await.unwrap().remove(0);
        assert_eq!(exhausted.envelope.attempt, 2);
        assert!(
            queue
                .claim_execution(&exhausted, u64::MAX, 2, 1)
                .await
                .is_err()
        );
        queue.ack(&exhausted.receipt_handle).await.unwrap();
        assert_empty(&engine, router.as_ref(), FUNCTION_ASYNC_QUEUE_NAME);
        engine.shutdown().await;
    }

    async fn drive_two_claimed_attempts(
        engine: &SqsEngine,
        queue: &SqsAsyncInvocationQueue,
        clock: &ManualClock,
        ns: &str,
        req_id: &str,
    ) -> (u64, u64) {
        use_two_receives(engine, queue).await;
        queue
            .enqueue(sample_env(ns, "target", req_id))
            .await
            .unwrap();
        clock.advance_ms(1_000);
        let first_ms = clock.now_ms();
        let d1 = queue.poll(1, 0, 1).await.unwrap().remove(0);
        assert_eq!(
            queue
                .claim_execution(&d1, u64::MAX, 2, 1)
                .await
                .unwrap()
                .ordinal,
            1
        );
        clock.advance_ms(2_000);
        engine.drive_wheel_once();
        let last_ms = clock.now_ms();
        let d2 = queue.poll(1, 0, 1).await.unwrap().remove(0);
        assert_eq!(
            queue
                .claim_execution(&d2, u64::MAX, 2, 1)
                .await
                .unwrap()
                .ordinal,
            2
        );
        (first_ms, last_ms)
    }

    #[tokio::test]
    async fn automatic_sqs_transfer_preserves_exact_attempts_after_restart_and_delayed_drain() {
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualClock::arc(4_000_000);
        let ns = "auto-transfer";
        let (first_attempt, last_attempt) = {
            let (engine, _) = open(dir.path(), clock.clone());
            let queue = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
                .await
                .unwrap();
            let times = drive_two_claimed_attempts(&engine, &queue, &clock, ns, "auto").await;
            engine.shutdown().await;
            times
        };
        let (engine, router) = open(dir.path(), clock.clone());
        let queue = SqsAsyncInvocationQueue::ensure(engine.clone(), REGION)
            .await
            .unwrap();
        use_two_receives(&engine, &queue).await;
        let _ = queue_attrs(&engine, queue.queue_url()).await;
        clock.advance_ms(2_000);
        engine.drive_wheel_once();
        assert_empty(&engine, router.as_ref(), FUNCTION_ASYNC_QUEUE_NAME);
        assert_eq!(
            peek_queue(&engine, queue.system_dlq_url(), 10)
                .await
                .messages
                .len(),
            1
        );
        clock.advance_ms(3_600_000);
        assert_eq!(queue.drain_safety_net_dlq(10).await.unwrap(), 1);
        let listed = queue.list_dead_letters(ns, None, None, 10).await.unwrap();
        let failure = listed.dead_letters[0].failure.as_ref().unwrap();
        assert_eq!(
            (
                failure.attempts,
                failure.first_attempt_ms,
                failure.last_attempt_ms
            ),
            (2, first_attempt, last_attempt)
        );
        assert_empty(&engine, router.as_ref(), FUNCTION_DLQ_QUEUE_NAME);
        engine.shutdown().await;
    }

    // Two-replica durability port using actual conditional TKV1 WAL operations with optional write gate.
    struct MirroredShard {
        replicas: [Arc<Store>; 2],
        order: Mutex<()>,
    }

    struct MirroredPort {
        shard: Arc<MirroredShard>,
        active: Arc<AtomicUsize>,
        replica: usize,
        gate: Option<Arc<WriteGate>>,
    }

    impl MirroredPort {
        fn apply(store: &Store, encoded: &[u8]) -> Result<bool> {
            use contracts::storage::{KvBatchOp, Tkv1Limits, decode_tkv1_ops};
            use volume::{KvGuard, KvOp};
            let decoded = decode_tkv1_ops(encoded, &Tkv1Limits::default(), |_| true)?;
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
        fn replicate(&self, encoded: &[u8]) -> Result<bool> {
            let _order = self.shard.order.lock();
            self.check_active()?;
            let primary = Self::apply(&self.shard.replicas[self.replica], encoded)?;
            let follower = Self::apply(&self.shard.replicas[1 - self.replica], encoded)?;
            assert_eq!(primary, follower, "replica guards must agree");
            Ok(primary)
        }
        fn check_active(&self) -> Result<()> {
            if self.active.load(Ordering::SeqCst) != self.replica {
                return Err(model::Error::Conflict(
                    "demoted replica is a Follower".into(),
                ));
            }
            Ok(())
        }
    }

    impl KvDurabilityPort for MirroredPort {
        fn before_write(&self, scope_id: u64) -> Result<()> {
            if let Some(gate) = &self.gate {
                gate.before_write(scope_id)?;
            }
            self.check_active()
        }
        fn after_commit(&self, scope_id: u64, gen_num: u64) -> Result<()> {
            if let Some(gate) = &self.gate {
                gate.after_commit(scope_id, gen_num)?;
            }
            Ok(())
        }
        fn commit_kv_ops(&self, _: u64, encoded: &[u8]) -> Result<bool> {
            assert!(self.replicate(encoded)?);
            Ok(true)
        }
        fn commit_conditional_kv_ops(
            &self,
            _: u64,
            encoded: &[u8],
        ) -> Result<contracts::storage::KvCommitStatus> {
            use contracts::storage::KvCommitStatus;
            Ok(if self.replicate(encoded)? {
                KvCommitStatus::Committed
            } else {
                KvCommitStatus::ConditionFailed
            })
        }
    }

    struct MirroredRouter {
        shards: [Arc<MirroredShard>; 4],
        active: Arc<AtomicUsize>,
        replica: usize,
        dest_gate: Option<Arc<WriteGate>>,
    }

    impl SqsStoreRouter for MirroredRouter {
        fn open_queue_handles(
            &self,
            key: &[u8],
        ) -> Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
            let key_str = std::str::from_utf8(key).unwrap();
            let hash = queue_hash(key_str);
            let shard = self.shards[usize::from(hash[0]) % self.shards.len()].clone();
            let store = shard.replicas[self.replica].clone();
            let gate = (key_str.split_once('#').unwrap().0
                == sqs::catalog::SqsCatalog::queue_pk(
                    SYSTEM_QUEUE_NAMESPACE,
                    FUNCTION_ASYNC_QUEUE_NAME,
                ))
            .then(|| self.dest_gate.clone())
            .flatten();
            Ok((
                store,
                Arc::new(MirroredPort {
                    shard,
                    active: self.active.clone(),
                    replica: self.replica,
                    gate,
                }),
            ))
        }
    }

    struct MirroredCluster {
        shards: [Arc<MirroredShard>; 4],
        active: Arc<AtomicUsize>,
        catalog: Arc<TableEngine>,
        observed_catalog: Arc<dyn contracts::table::TablePort>,
        move_task_updated: Arc<tokio::sync::Notify>,
        clock: Arc<ManualClock>,
    }

    impl MirroredCluster {
        fn open(dir: &Path, prefix: &str, now_ms: u64) -> Self {
            let shards = std::array::from_fn(|shard| {
                Arc::new(MirroredShard {
                    replicas: std::array::from_fn(|replica| {
                        open_store_image(
                            dir,
                            &format!("{prefix}-shard-{shard}-replica-{replica}.img"),
                            32 << 20,
                        )
                    }),
                    order: Mutex::new(()),
                })
            });
            let catalog = Arc::new(TableEngine::new(
                open_store_image(dir, &format!("{prefix}-catalog.img"), 32 << 20),
                Arc::new(InlineOnly),
            ));
            let move_task_updated = Arc::new(tokio::sync::Notify::new());
            let observed_catalog = notifying_table(catalog.clone(), move_task_updated.clone());
            Self {
                shards,
                active: Arc::new(AtomicUsize::new(0)),
                catalog,
                observed_catalog,
                move_task_updated,
                clock: ManualClock::arc(now_ms),
            }
        }

        fn engine(&self, replica: usize, dest_gate: Option<Arc<WriteGate>>) -> Arc<SqsEngine> {
            SqsEngine::open_with_router_and_clock(
                Arc::new(MirroredRouter {
                    shards: self.shards.clone(),
                    active: self.active.clone(),
                    replica,
                    dest_gate,
                }),
                Arc::new(InlineOnly),
                self.observed_catalog.clone(),
                self.catalog.clone(),
                SqsConfig::default(),
                self.clock.clone(),
            )
        }

        fn assert_all_empty(&self, engine: &SqsEngine, names: &[&str]) {
            for replica in 0..2 {
                let router = MirroredRouter {
                    shards: self.shards.clone(),
                    active: self.active.clone(),
                    replica,
                    dest_gate: None,
                };
                for name in names {
                    assert_eq!(
                        queue_count(engine, &router, name),
                        0,
                        "replica {replica}, queue {name}"
                    );
                }
            }
        }
    }

    /// Single `SqsPort` fault/failover proxy shared across retry-idempotency and leader-promotion tests.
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
        contracts::reject_sqs_management!();
    }

    #[tokio::test]
    async fn automatic_attempt_metadata_and_redrive_survive_four_shard_replica_promotion() {
        let dir = tempfile::tempdir().unwrap();
        let cluster = MirroredCluster::open(dir.path(), "promo", 5_000_000);
        let primary = cluster.engine(0, None);
        primary.shutdown().await;
        let before = SqsAsyncInvocationQueue::ensure(primary.clone(), REGION)
            .await
            .unwrap();
        let ns = "replica-promotion";
        let (first_ms, last_ms) =
            drive_two_claimed_attempts(&primary, &before, &cluster.clock, ns, "failover").await;

        cluster.active.store(1, Ordering::SeqCst);
        assert!(
            before
                .enqueue(sample_env(ns, "target", "fenced"))
                .await
                .is_err()
        );

        let promoted = cluster.engine(1, None);
        promoted.shutdown().await;
        let after = SqsAsyncInvocationQueue::ensure(promoted.clone(), REGION)
            .await
            .unwrap();
        use_two_receives(&promoted, &after).await;
        let _ = queue_attrs(&promoted, after.queue_url()).await;
        cluster.clock.advance_ms(2_000);
        promoted.drive_wheel_once();
        cluster.clock.advance_ms(3_600_000);
        assert_eq!(after.drain_safety_net_dlq(10).await.unwrap(), 1);
        let page = after
            .list_dead_letters(ns, Some("target"), None, 10)
            .await
            .unwrap();
        assert_eq!(page.dead_letters.len(), 1);
        let failure = page.dead_letters[0].failure.as_ref().unwrap();
        assert_eq!(
            (
                failure.attempts,
                failure.first_attempt_ms,
                failure.last_attempt_ms
            ),
            (2, first_ms, last_ms)
        );

        assert_eq!(
            after
                .redrive_dead_letters(ns, Some("target"), None, None)
                .await
                .unwrap()
                .redriven_count,
            Some(1)
        );
        let deliveries = after.poll(10, 0, 30).await.unwrap();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(
            (
                deliveries[0].envelope.request_id.as_str(),
                deliveries[0].envelope.attempt,
                deliveries[0].envelope.first_attempt_ms,
                deliveries[0].last_attempt_ms,
            ),
            ("failover", 0, None, None)
        );
        let fresh = after
            .claim_execution(&deliveries[0], u64::MAX, 1, 30)
            .await
            .unwrap();
        assert_eq!(
            (fresh.ordinal, fresh.first_ms, fresh.last_ms),
            (1, cluster.clock.now_ms(), cluster.clock.now_ms())
        );
        after.ack(&deliveries[0].receipt_handle).await.unwrap();
        cluster.assert_all_empty(
            &promoted,
            &[
                FUNCTION_ASYNC_QUEUE_NAME,
                FUNCTION_DLQ_QUEUE_NAME,
                &function_account_dlq_queue_name(ns),
            ],
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn filtered_redrive_routes_to_separate_source_and_destination_leaders() {
        use contracts::{
            controller::ReplicaGroupRecord,
            replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
        };
        use pki::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop};
        use std::{
            collections::HashMap,
            net::{IpAddr, Ipv4Addr, SocketAddr},
        };
        use transport::{
            AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig,
            start_multiplex_tls,
        };

        struct LeaderFencedDurability {
            leader_idx: usize,
            queue_pk: String,
            owners: Arc<Mutex<HashMap<String, usize>>>,
            locked_owners: Arc<AtomicBool>,
            foreign_writes: Arc<AtomicUsize>,
            gate: Arc<WriteGate>,
        }
        impl KvDurabilityPort for LeaderFencedDurability {
            fn before_write(&self, commit_seq: u64) -> Result<()> {
                let mut owners = self.owners.lock();
                if let Some(&owner) = owners.get(&self.queue_pk) {
                    if owner != self.leader_idx {
                        self.foreign_writes.fetch_add(1, Ordering::SeqCst);
                        return Err(model::Error::Conflict(
                            format!(
                                "leader {} does not own queue {} (owner {owner})",
                                self.leader_idx, self.queue_pk
                            )
                            .into(),
                        ));
                    }
                } else if !self.locked_owners.load(Ordering::SeqCst) {
                    owners.insert(self.queue_pk.clone(), self.leader_idx);
                } else {
                    self.foreign_writes.fetch_add(1, Ordering::SeqCst);
                    return Err(model::Error::Conflict(
                        format!(
                            "unexpected queue {} on leader {}",
                            self.queue_pk, self.leader_idx
                        )
                        .into(),
                    ));
                }
                drop(owners);
                self.gate.before_write(commit_seq)
            }
            fn after_commit(&self, a: u64, b: u64) -> Result<()> {
                self.gate.after_commit(a, b)
            }
        }

        struct LeaderRouter {
            leader_idx: usize,
            store: Arc<Store>,
            gate: Arc<WriteGate>,
            owners: Arc<Mutex<HashMap<String, usize>>>,
            locked_owners: Arc<AtomicBool>,
            foreign_writes: Arc<AtomicUsize>,
        }
        impl SqsStoreRouter for LeaderRouter {
            fn open_queue_handles(
                &self,
                key: &[u8],
            ) -> Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
                let queue_pk = std::str::from_utf8(key)
                    .unwrap()
                    .split_once('#')
                    .unwrap()
                    .0
                    .to_owned();
                Ok((
                    self.store.clone(),
                    Arc::new(LeaderFencedDurability {
                        leader_idx: self.leader_idx,
                        queue_pk,
                        owners: self.owners.clone(),
                        locked_owners: self.locked_owners.clone(),
                        foreign_writes: self.foreign_writes.clone(),
                        gate: self.gate.clone(),
                    }),
                ))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let slab: Arc<dyn SlabPort> = Arc::new(InlineOnly);
        let catalog = Arc::new(TableEngine::new(
            open_store_image(dir.path(), "catalog.img", 32 << 20),
            slab.clone(),
        ));
        let owners = Arc::new(Mutex::new(HashMap::new()));
        let locked_owners = Arc::new(AtomicBool::new(false));
        let foreign_writes = Arc::new(AtomicUsize::new(0));
        let stores: [Arc<Store>; 2] = std::array::from_fn(|idx| {
            open_store_image(dir.path(), &format!("leader-{idx}.img"), 32 << 20)
        });
        let gates: [Arc<WriteGate>; 2] = std::array::from_fn(|_| Arc::default());
        let engines: [Arc<SqsEngine>; 2] = std::array::from_fn(|idx| {
            SqsEngine::open_with_router_and_clock(
                Arc::new(LeaderRouter {
                    leader_idx: idx,
                    store: stores[idx].clone(),
                    gate: gates[idx].clone(),
                    owners: owners.clone(),
                    locked_owners: locked_owners.clone(),
                    foreign_writes: foreign_writes.clone(),
                }),
                slab.clone(),
                catalog.clone(),
                catalog.clone(),
                SqsConfig::default(),
                ManualClock::arc(6_000_000),
            )
        });

        let (ca_mat, ca) =
            CaAuthority::generate("Gamja-SplitLeader-Test-CA", model::time::now_secs()).unwrap();
        let ca_pem = ca_mat.cert_pem.into_bytes();
        let issue = |serial: u64, role: PeerRole, node: &str| {
            let kp = generate_keypair_and_pop(|_| b"split-leader-pop".to_vec()).unwrap();
            let dns = ["localhost".to_owned()];
            let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
            let signed = ca
                .sign_leaf(&LeafCertSpec {
                    serial,
                    role,
                    node_id: node,
                    dns_names: &dns,
                    ip_addrs: &ips,
                    pubkey_sec1: &kp.pubkey_sec1,
                    now_unix_secs: model::time::now_secs(),
                    ttl_secs: 3600,
                })
                .unwrap();
            (signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec())
        };

        let (mut servers, mut addrs) = (Vec::new(), Vec::new());
        for (idx, engine) in engines.iter().enumerate() {
            let (srv_cert, srv_key) =
                issue(10 + idx as u64, PeerRole::Agent, &format!("agent-{idx}"));
            let ext = sqs::SqsRpcExtension::new(engine.clone());
            let services = MultiplexServices::builder()
                .with_extension(&ext)
                .unwrap()
                .build();
            let mut cfg = ServerConfig::mtls(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
            cfg.request_timeout = Duration::from_secs(10);
            let server = start_multiplex_tls(cfg, services, &srv_cert, &srv_key, &ca_pem).unwrap();
            addrs.push(server.address());
            servers.push(server);
        }

        let (cli_cert, cli_key) = issue(30, PeerRole::GatewayFunction, "gw-fn-split");
        let (rep0, rep1) = (ReplicaId([1; 16]), ReplicaId([2; 16]));
        let pool = AgentPool::new(
            vec![
                AgentEndpoint {
                    node_id: "agent-0".into(),
                    address: addrs[0],
                    is_primary: true,
                    ready: true,
                    replica_id: Some(rep0),
                },
                AgentEndpoint {
                    node_id: "agent-1".into(),
                    address: addrs[1],
                    is_primary: false,
                    ready: true,
                    replica_id: Some(rep1),
                },
            ],
            AgentPoolConfig::mtls(&ca_pem, &cli_cert, &cli_key).unwrap(),
        )
        .unwrap();
        let mk_group = |id: u8, rep: ReplicaId| ReplicaGroupRecord {
            group_id: ReplicaGroupId([id; 16]),
            leader_replica: rep,
            term: AuthorityTerm(1),
            members: vec![rep],
            erasure: None,
            last_promotion_ms: 1,
            sub_quorum_fail_closed: false,
        };
        pool.replace_group_leaders(1, &[mk_group(10, rep0), mk_group(20, rep1)])
            .unwrap();

        let sqs_client: Arc<dyn SqsPort> = Arc::new(pool.sqs_client().unwrap());
        let queue = SqsAsyncInvocationQueue::ensure(sqs_client, REGION)
            .await
            .unwrap();

        queue
            .enqueue(sample_env("probe", "probe-fn", "probe-0"))
            .await
            .unwrap();
        poll_one_and_ack(&queue, "probe-0").await;
        let async_pk =
            sqs::catalog::SqsCatalog::queue_pk(SYSTEM_QUEUE_NAMESPACE, FUNCTION_ASYNC_QUEUE_NAME);
        let dest_leader = *owners.lock().get(&async_pk).expect("async owner recorded");

        let mut split_ns = None;
        for i in 0..64 {
            let candidate = format!("split-acct-{i}");
            let dlq_pk = sqs::catalog::SqsCatalog::queue_pk(
                SYSTEM_QUEUE_NAMESPACE,
                &function_account_dlq_queue_name(&candidate),
            );
            queue
                .enqueue_dead_letter(&candidate, failed(&candidate, "target", "cross-leader"))
                .await
                .unwrap();
            let dlq_leader = *owners.lock().get(&dlq_pk).expect("dlq owner recorded");
            if dlq_leader != dest_leader {
                split_ns = Some((candidate, dlq_leader, dlq_pk));
                break;
            }
            assert_eq!(redrive_one(&queue, &candidate).await, Some(1));
            poll_one_and_ack(&queue, "cross-leader").await;
        }
        let (ns, src_leader, dlq_pk) =
            split_ns.expect("found account DLQ routed to separate leader from async queue");
        assert_ne!(src_leader, dest_leader);
        locked_owners.store(true, Ordering::SeqCst);

        let (entered, release) = gates[dest_leader].hold_next();
        gates[dest_leader].reject_once.store(true, Ordering::SeqCst);
        let (q1, ns1) = (queue.clone(), ns.clone());
        let held = tokio::spawn(async move {
            q1.redrive_dead_letters(&ns1, Some("target"), Some(1), None)
                .await
        });
        entered.await.unwrap();
        assert_eq!(redrive_one(&queue, &ns).await, Some(0));
        let (dlq_url, _) = queue.ensure_account_dlq(&ns).await.unwrap();
        assert_vis(&engines[src_leader], &dlq_url, "0", "1").await;
        release.send(()).unwrap();
        assert!(held.await.unwrap().is_err());
        assert_vis(&engines[src_leader], &dlq_url, "1", "0").await;

        assert_eq!(redrive_one(&queue, &ns).await, Some(1));
        assert_eq!(foreign_writes.load(Ordering::SeqCst), 0);
        poll_one_and_ack(&queue, "cross-leader").await;

        for (idx, pk) in [(src_leader, &dlq_pk), (dest_leader, &async_pk)] {
            let key = engines[idx].queue_storage_key(pk).unwrap();
            assert_eq!(
                store_queue_count(stores[idx].clone(), &key),
                0,
                "leader {idx} queue {pk}"
            );
        }
        for engine in &engines {
            engine.shutdown().await;
        }
        for server in servers {
            server.shutdown().unwrap();
        }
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn external_move_claim_recovers_across_source_leader_promotion_during_held_destination_write()
     {
        let dir = tempfile::tempdir().unwrap();
        let cluster = MirroredCluster::open(dir.path(), "claim", 8_000_000);
        let dest_gate = Arc::new(WriteGate::default());
        let primary = cluster.engine(0, Some(dest_gate.clone()));
        let routing = SqsTestProxy::new(primary.clone());
        let queue = SqsAsyncInvocationQueue::ensure(routing.clone(), REGION)
            .await
            .unwrap();
        let ns = "claim-failover";
        let (dlq_url, dlq_arn) = queue.ensure_account_dlq(ns).await.unwrap();
        enqueue_dlq(&queue, ns, "target", "promoted-claim").await;

        let (entered, release) = dest_gate.hold_next();
        dest_gate.reject_once.store(true, Ordering::SeqCst);
        let held_queue = queue.clone();
        let held_redrive = tokio::spawn(async move {
            held_queue
                .redrive_dead_letters(ns, Some("target"), Some(1), None)
                .await
        });
        entered.await.unwrap();
        let claimed_receipt = routing
            .captured_receipt
            .lock()
            .clone()
            .expect("source claim receipt captured before destination write");

        cluster.active.store(1, Ordering::SeqCst);
        let promoted = cluster.engine(1, None);
        *routing.active_engine.lock() = promoted.clone();

        let attrs = queue_attrs(&promoted, &dlq_url).await;
        assert_eq!(
            (
                attrs["ApproximateNumberOfMessages"].as_str(),
                attrs["ApproximateNumberOfMessagesNotVisible"].as_str(),
                attrs["ApproximateNumberOfMessagesDelayed"].as_str(),
            ),
            ("0", "1", "0")
        );

        cluster.clock.advance_ms(15_000);
        promoted
            .change_message_visibility(&ChangeMessageVisibilityReq {
                execution: None,
                queue_url: dlq_url,
                receipt_handle: claimed_receipt,
                visibility_timeout: 30,
            })
            .await
            .expect("renewing recovered external claim on promoted leader must succeed");
        cluster.clock.advance_ms(20_000);
        promoted.drive_wheel_once();

        let task_handle = start_move(&queue, ns).await;
        assert_move_task_running(&promoted, &dlq_arn, &task_handle).await;

        release.send(()).unwrap();
        assert!(held_redrive.await.unwrap().is_err());
        assert_eq!(*routing.release_results.lock(), vec![true]);

        wait_move_task_completed(
            &promoted,
            &cluster.move_task_updated,
            &dlq_arn,
            &task_handle,
            1,
        )
        .await;
        poll_one_and_ack(&queue, "promoted-claim").await;
        cluster.assert_all_empty(
            &promoted,
            &[
                FUNCTION_ASYNC_QUEUE_NAME,
                &function_account_dlq_queue_name(ns),
            ],
        );
        primary.shutdown().await;
        promoted.shutdown().await;
    }
}
