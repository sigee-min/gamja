//! Storage-side integration tests for `crates/sqs`: Standard & FIFO lanes, 5m dedup,
//! `<4KiB` inline vs `>=4KiB` SlabPort spill + Store reopen recovery, Long Polling,
//! DelaySeconds/VisibilityTimeout timing wheel, MD5 checksums, DLQ redrive & move tasks.

use crate::support::{
    CellHarness, create_q, create_store, del_msg, make_queue, open_engine, open_store, q_attrs,
    recv_msgs, redrive_attrs, send_fifo, send_msg,
};
use contracts::sqs::{
    AddPermissionReq, CancelMessageMoveTaskReq, ChangeMessageVisibilityReq,
    ClaimMessageByCursorReq, CreateQueueReq, GetQueueUrlReq, ListDeadLetterSourceQueuesReq,
    ListMessageMoveTasksReq, ListQueueTagsReq, ListQueuesReq, PeekMessagesReq, PurgeQueueReq,
    ReceiveMessageReq, RemovePermissionReq, SendMessageBatchEntry, SendMessageBatchReq,
    SendMessageReq, SetQueueAttributesReq, SqsErrorCode, SqsMessageAttributeValue, SqsPort,
    SqsResult, StartMessageMoveTaskReq, TagQueueReq, UntagQueueReq,
};
use contracts::table::TableConflict;
use contracts_test_support::{ContentSlab, HookedTable};
use model::time::ManualClock;
use parking_lot::Mutex;
use sqs::{
    SqsConfig, SqsEngine,
    catalog::SqsCatalog,
    cell::{NUM_CELLS, QueueRuntime, store::CellDurableStore, wheel::TimingWheel},
    extended::PayloadS3Pointer,
};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
    time::Duration,
};
use table::engine::TableEngine;
use tokio::runtime::Handle;
use volume::{Limits, Store};

fn open_harness(
    dir: &tempfile::TempDir,
    slab: Arc<ContentSlab>,
    cfg: SqsConfig,
) -> (Arc<Store>, Arc<SqsEngine>) {
    let store = open_store(
        &dir.path().join("sqs-test.img"),
        64 << 20,
        Limits::default(),
    );
    let table = Arc::new(TableEngine::new(Arc::clone(&store), slab.clone()));
    (Arc::clone(&store), open_engine(store, slab, table, cfg))
}

fn str_attr(v: &str) -> SqsMessageAttributeValue {
    SqsMessageAttributeValue {
        data_type: "String".into(),
        string_value: Some(v.into()),
        ..Default::default()
    }
}

fn batch_entry(id: &str, body: impl Into<String>) -> SendMessageBatchEntry {
    SendMessageBatchEntry {
        id: id.into(),
        message_body: body.into(),
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standard_queue_crud_md5_batch_permissions_tags_and_purge() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = SqsConfig {
        purge_cooldown_secs: 60,
        ..Default::default()
    };
    let (_store, engine) = open_harness(&dir, Arc::new(ContentSlab::default()), cfg);

    let created = engine
        .create_queue(&CreateQueueReq {
            queue_name: "orders-q".into(),
            tags: BTreeMap::from([("env".into(), "dev".into())]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(created.queue_arn, "arn:gamja:sqs:us-east-1:root:orders-q");
    let url = &created.queue_url;
    let invalid = Err(SqsErrorCode::InvalidParameterValue);
    let missing = Err(SqsErrorCode::NonExistentQueue);
    for (caller, owner, expected) in [
        ("", None, Ok(url.as_str())),
        ("", Some(""), Ok(url.as_str())),
        ("tenant", Some("000000000000"), Ok(url.as_str())),
        ("tenant", Some(""), missing),
        ("root", Some("tenant"), missing),
        ("root", Some(" "), invalid),
        ("root", Some("root/tenant"), invalid),
        (" root", None, invalid),
    ] {
        let req = GetQueueUrlReq {
            namespace: caller.into(),
            queue_name: "orders-q".into(),
            queue_owner_aws_account_id: owner.map(String::from),
        };
        let got = engine.get_queue_url(&req).await;
        assert_eq!(
            got.as_ref()
                .map(|r| r.queue_url.as_str())
                .map_err(|e| e.code),
            expected
        );
    }

    // Tagging + Permissions
    let tags = BTreeMap::from([("team".into(), "core".into())]);
    engine
        .tag_queue(&TagQueueReq {
            queue_url: url.clone(),
            tags: tags.clone(),
        })
        .await
        .unwrap();
    engine
        .untag_queue(&UntagQueueReq {
            queue_url: url.clone(),
            tag_keys: vec!["env".into()],
        })
        .await
        .unwrap();
    assert_eq!(
        engine
            .list_queue_tags(&ListQueueTagsReq {
                queue_url: url.clone()
            })
            .await
            .unwrap()
            .tags,
        tags
    );

    engine
        .add_permission(&AddPermissionReq {
            queue_url: url.clone(),
            label: "allow-send".into(),
            aws_account_ids: vec!["111122223333".into()],
            actions: vec!["SendMessage".into()],
        })
        .await
        .unwrap();
    assert!(
        engine
            .get_queue_authz_info(url)
            .await
            .unwrap()
            .policy_json
            .as_deref()
            .unwrap()
            .contains("allow-send")
    );
    engine
        .remove_permission(&RemovePermissionReq {
            queue_url: url.clone(),
            label: "allow-send".into(),
        })
        .await
        .unwrap();
    assert!(
        engine
            .get_queue_authz_info(url)
            .await
            .unwrap()
            .policy_json
            .is_none()
    );

    // Exact MD5 + message attributes MD5 + batch send & receive & purge cooldown
    let sent = engine
        .send_message(&SendMessageReq {
            queue_url: url.clone(),
            message_body: "hello".into(),
            message_attributes: BTreeMap::from([("k1".into(), str_attr("v1"))]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sent.md5_of_message_body, "5d41402abc4b2a76b9719d911017c592");
    assert!(sent.md5_of_message_attributes.is_some());

    let batch = engine
        .send_message_batch(&SendMessageBatchReq {
            queue_url: url.clone(),
            entries: vec![batch_entry("m1", "one"), batch_entry("m2", "two")],
        })
        .await
        .unwrap();
    assert_eq!(batch.successful.len(), 2);

    let rec = recv_msgs(&engine, url, 10, None, None).await;
    assert_eq!(rec.len(), 3);
    assert_eq!(
        rec[0].md5_of_message_attributes,
        sent.md5_of_message_attributes
    );

    let purge = PurgeQueueReq {
        queue_url: url.clone(),
    };
    engine.purge_queue(&purge).await.unwrap();
    assert_eq!(
        engine.purge_queue(&purge).await.unwrap_err().code,
        SqsErrorCode::PurgeQueueInProgress
    );
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slab_spill_over_4kib_extended_pointer_and_store_reopen_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(ContentSlab::default());
    let url = {
        let (_store, engine) = open_harness(&dir, slab.clone(), SqsConfig::default());
        let q = create_q(&engine, "spill-q", BTreeMap::new()).await;
        send_msg(&engine, &q.queue_url, "X".repeat(16 * 1024)).await;
        let (puts, _, _, live) = slab.stats();
        assert_eq!((puts, live), (1, 1));
        let ptr = PayloadS3Pointer::new("s3-ext-bucket", "large/payload.json")
            .to_message_body()
            .unwrap();
        send_msg(&engine, &q.queue_url, ptr).await;
        engine.shutdown().await;
        q.queue_url
    };

    let (_store2, engine2) = open_harness(&dir, slab.clone(), SqsConfig::default());
    let rec = recv_msgs(&engine2, &url, 10, None, None).await;
    assert_eq!(rec.len(), 2);
    assert!(rec.iter().any(|m| m.body.len() == 16 * 1024));
    assert!(
        rec.iter()
            .any(|m| m.body.contains("PayloadS3Pointer") && m.body.contains("s3-ext-bucket"))
    );
    for m in rec {
        del_msg(&engine2, &url, &m.receipt_handle).await;
    }
    let (_, _, releases, live_after) = slab.stats();
    assert_eq!((releases, live_after), (1, 0));
    engine2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fifo_per_group_parallel_ordered_lanes_and_5m_dedup() {
    let dir = tempfile::tempdir().unwrap();
    let (_store, engine) =
        open_harness(&dir, Arc::new(ContentSlab::default()), SqsConfig::default());
    let url = create_q(
        &engine,
        "orders.fifo",
        BTreeMap::from([
            ("FifoQueue".into(), "true".into()),
            ("ContentBasedDeduplication".into(), "true".into()),
        ]),
    )
    .await
    .queue_url;

    let s1 = send_fifo(&engine, &url, "g1", None, "g1-first").await;
    let dup = send_fifo(&engine, &url, "g1", None, "g1-first").await;
    assert_eq!(
        (&s1.message_id, &s1.sequence_number),
        (&dup.message_id, &dup.sequence_number)
    );

    let s2 = send_fifo(&engine, &url, "g1", None, "g1-second").await;
    let s3 = send_fifo(&engine, &url, "g2", None, "g2-first").await;
    assert!(s2.sequence_number > s1.sequence_number && s3.sequence_number > s2.sequence_number);
    assert_eq!(s1.sequence_number.as_ref().unwrap().len(), 20);

    let r1 = recv_msgs(&engine, &url, 1, None, None).await;
    assert_eq!(r1[0].body, "g1-first");
    let r2 = recv_msgs(&engine, &url, 10, None, None).await;
    assert_eq!((r2.len(), r2[0].body.as_str()), (1, "g2-first"));

    del_msg(&engine, &url, &r1[0].receipt_handle).await;
    let r3 = recv_msgs(&engine, &url, 10, None, None).await;
    assert_eq!((r3.len(), r3[0].body.as_str()), (1, "g1-second"));
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dlq_redrive_and_start_message_move_task_roundtrip() {
    use contracts::table::AttributeValue::S;
    use tokio::sync::{mpsc, oneshot};
    use tokio::time::timeout;

    let dir = tempfile::tempdir().unwrap();
    let store = create_store(dir.path(), "sqs-test.img", 64);
    let (slab, clock) = (Arc::<ContentSlab>::default(), ManualClock::arc(1_000_000));
    let table = Arc::new(TableEngine::new(store.clone(), slab.clone()));
    // A prior process persisted RUNNING but left no owner in the new engine.
    let orphan = "gmj-move-0000000000000001-old";
    let row = contracts::sqs::MessageMoveTaskInfo {
        source_arn: "arn:gamja:sqs:us-east-1:root:work-dlq".into(),
        task_handle: Some(orphan.into()),
        status: "RUNNING".into(),
        approximate_number_of_messages_moved: 7,
        ..Default::default()
    };
    let catalog = SqsCatalog::new(table.clone(), table.clone(), "local", "http://sqs");
    catalog.put_move_task("0000000000000001", &row).unwrap();
    let (tx, mut pauses) = mpsc::unbounded_channel();
    let pause = move || {
        let (go, resume) = oneshot::channel();
        tx.send(go).unwrap();
        resume.blocking_recv().unwrap();
    };
    let limit = Duration::from_secs(5);
    let mut paused = async || timeout(limit, pauses.recv()).await.unwrap().unwrap();
    let [starts, completions] = std::array::from_fn(|_| contracts_test_support::Spy::default());
    let gates = Arc::new(tokio::sync::Semaphore::new(0));
    let queries = gates.clone();
    let stop = pause.clone();
    let hooked = HookedTable::new(table.clone())
        .on_put(move |port, req| {
            if req.item.get("status") == Some(&S("RUNNING".into())) && starts.record() == 1 {
                stop();
            }
            let result = port.put_item(req)?;
            if req.item.get("task_handle") == Some(&S(orphan.into())) {
                stop();
            }
            if req.item.get("status") == Some(&S("COMPLETED".into())) && completions.record() == 1 {
                stop();
                return Err(model::Error::OutcomeUnknown("lost completion reply".into()));
            }
            Ok(result)
        })
        .on_query(move |port, req| {
            let row = port.query(req)?;
            if req.index_name.is_some() && queries.forget_permits(1) == 1 {
                pause();
            }
            Ok(row)
        });
    let cfg = SqsConfig::default();
    let engine =
        SqsEngine::open_with_clock(store, slab, Arc::new(hooked), table, cfg, clock.clone());

    let dlq = create_q(&engine, "work-dlq", BTreeMap::new()).await;
    let src = create_q(&engine, "work-src", redrive_attrs(&dlq.queue_arn, 1, false)).await;
    let req = ListDeadLetterSourceQueuesReq {
        queue_url: dlq.queue_url.clone(),
        ..Default::default()
    };
    let sources = engine.list_dead_letter_source_queues(&req).await.unwrap();
    assert_eq!(sources.queue_urls, [src.queue_url.as_str()]);
    send_msg(&engine, &src.queue_url, "poison-payload").await;
    let received = recv_msgs(&engine, &src.queue_url, 1, Some(1), None).await;
    assert_eq!(received.len(), 1);
    clock.advance_secs(2);
    let recv_dlq = ReceiveMessageReq {
        queue_url: dlq.queue_url.clone(),
        wait_time_seconds: Some(3),
        visibility_timeout: Some(0),
        attribute_names: vec!["All".into()],
        ..Default::default()
    };
    let dlq_msg = engine.receive_message(&recv_dlq).await.unwrap().messages;
    assert_eq!(
        (dlq_msg.len(), dlq_msg[0].body.as_str()),
        (1, "poison-payload")
    );
    let src_arn = &dlq_msg[0].attributes["DeadLetterSourceArn"];
    assert_eq!(src_arn, "arn:aws:sqs:us-east-1:000000000000:work-src");

    let start = StartMessageMoveTaskReq {
        source_arn: dlq.queue_arn.clone(),
        destination_arn: Some(src.queue_arn.clone()),
        ..Default::default()
    };
    let list = ListMessageMoveTasksReq {
        source_arn: dlq.queue_arn.clone(),
        max_results: Some(10),
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let wait = async |handle: &str, expected: &str| {
        loop {
            assert!(tokio::time::Instant::now() < deadline);
            let tasks = engine.list_message_move_tasks(&list).await.unwrap().results;
            let t = tasks
                .iter()
                .find(|t| t.task_handle.as_deref() == Some(handle))
                .unwrap();
            if !matches!(t.status.as_str(), "RUNNING" | "CANCELLING") {
                assert_eq!(t.status, expected);
                return t.approximate_number_of_messages_moved;
            }
        }
    };
    let cancel = async |task_handle| {
        engine
            .cancel_message_move_task(&CancelMessageMoveTaskReq { task_handle })
            .await
            .unwrap()
            .approximate_number_of_messages_moved
    };
    let begin = async || {
        loop {
            assert!(tokio::time::Instant::now() < deadline);
            match engine.start_message_move_task(&start).await {
                Ok(task) => return task.task_handle,
                Err(e) => assert_eq!(e.code, SqsErrorCode::InvalidParameterValue),
            }
        }
    };
    let restart = async {
        assert_eq!(cancel(orphan.into()).await, 7);
        let history = engine.list_message_move_tasks(&list).await.unwrap().results;
        assert_eq!(history[0].status, "CANCELLING");
        begin().await
    };
    // Reject contenders during orphan cancellation, admission and completion.
    let (a, ()) = tokio::join!(restart, async {
        for _ in 0..3 {
            let resume = paused().await;
            assert!(engine.start_message_move_task(&start).await.is_err());
            resume.send(()).unwrap();
        }
    });
    assert_eq!(wait(&a, "COMPLETED").await, 1);
    let moved = recv_msgs(&engine, &src.queue_url, 10, None, None).await;
    assert_eq!((moved.len(), moved[0].body.as_str()), (1, "poison-payload"));

    // A cursor claim keeps the move waiting until we release it.
    clock.advance_secs(1);
    let queue_url = dlq.queue_url.clone();
    let message_id = send_msg(&engine, &queue_url, "next").await;
    let peek = PeekMessagesReq {
        queue_url: queue_url.clone(),
        ..Default::default()
    };
    let page = engine.peek_messages(&peek).await.unwrap();
    let claim = ClaimMessageByCursorReq {
        queue_url: queue_url.clone(),
        message_id,
        cursor: page.messages[0].cursor.clone(),
        visibility_timeout: Some(30),
    };
    let held = engine.claim_message_by_cursor(&claim).await.unwrap();
    let c = begin().await;
    // Both requests see C running. Delay one until the next owner has the same start time.
    gates.add_permits(2);
    let (first, second, b) = tokio::join!(cancel(c.clone()), cancel(c.clone()), async {
        let delayed = paused().await;
        paused().await.send(()).unwrap();
        assert_eq!(wait(&c, "CANCELLED").await, 0);
        let b = begin().await;
        delayed.send(()).unwrap();
        b
    });
    assert_eq!((first, second), (0, 0));
    assert!(b > c);
    let tasks = engine.list_message_move_tasks(&list).await.unwrap().results;
    assert_eq!(tasks[0].task_handle.as_ref(), Some(&b));
    assert_eq!(tasks[0].status, "RUNNING");
    assert_eq!(wait(&c, "CANCELLED").await, 0);
    assert_eq!(cancel(a.clone()).await, 1);
    assert_eq!(wait(&a, "COMPLETED").await, 1);
    // Resume a stale RUNNING lookup only after B finishes.
    let release = ChangeMessageVisibilityReq {
        queue_url,
        receipt_handle: held.message.unwrap().receipt_handle,
        ..Default::default()
    };
    gates.add_permits(1);
    let (count, ()) = tokio::join!(cancel(b.clone()), async {
        let resume = paused().await;
        engine.change_message_visibility(&release).await.unwrap();
        assert_eq!(wait(&b, "COMPLETED").await, 1);
        resume.send(()).unwrap();
    });
    assert_eq!(count, 1);
    assert_eq!(wait(&b, "COMPLETED").await, 1);
    let moved = recv_msgs(&engine, &src.queue_url, 10, None, None).await;
    assert_eq!((moved.len(), moved[0].body.as_str()), (1, "next"));
    assert_eq!(counts(&engine, &dlq.queue_url).await, ["0", "0", "0"]);

    let destination = PeekMessagesReq {
        queue_url: src.queue_url.clone(),
        ..Default::default()
    };
    let snapshot = async || {
        (
            engine.list_message_move_tasks(&list).await.unwrap().results,
            engine.peek_messages(&peek).await.unwrap(),
            engine.peek_messages(&destination).await.unwrap(),
        )
    };
    for (invalid, valid) in [(501, 500), (0, 1)] {
        send_msg(&engine, &dlq.queue_url, "rate boundary").await;
        let before = snapshot().await;
        let mut request = start.clone();
        request.max_number_of_messages_per_second = Some(invalid);
        let error = engine.start_message_move_task(&request).await.unwrap_err();
        assert_eq!(error.code, SqsErrorCode::InvalidParameterValue);
        assert_eq!(snapshot().await, before);

        request.max_number_of_messages_per_second = Some(valid);
        let task = engine.start_message_move_task(&request).await.unwrap();
        assert_eq!(wait(&task.task_handle, "COMPLETED").await, 1);
        let history = engine.list_message_move_tasks(&list).await.unwrap().results;
        assert_eq!(history[0].max_number_of_messages_per_second, Some(valid));
    }
    engine
        .set_queue_attributes(&SetQueueAttributesReq {
            queue_url: src.queue_url.clone(),
            attributes: BTreeMap::from([("VisibilityTimeout".into(), "45".into())]),
        })
        .await
        .unwrap();
    engine.shutdown().await;
}

#[tokio::test]
async fn bounded_working_set_cold_open_demand_paging_and_fifo_order() {
    let dir = tempfile::tempdir().unwrap();
    let store = create_store(dir.path(), "sqs-bounded.img", 64);
    let slab = Arc::new(ContentSlab::default());
    let clock: Arc<dyn model::time::Clock> = Arc::new(model::time::SystemClock);
    let wheel = Arc::new(parking_lot::Mutex::new(TimingWheel::new(clock.now_ms())));
    let wake = Arc::new(tokio::sync::Notify::new());
    let open_capped = |q: &sqs::catalog::QueueRecord| {
        let durable = CellDurableStore::new(Arc::clone(&store), slab.clone());
        QueueRuntime::open_with_resident_cap(
            q,
            durable,
            Arc::clone(&wheel),
            Arc::clone(&wake),
            Arc::clone(&clock),
            2,
        )
        .unwrap()
    };

    let drain = |rt: &QueueRuntime, q: &sqs::catalog::QueueRecord, max: u32| {
        let mut out = Vec::new();
        loop {
            let req = ReceiveMessageReq {
                queue_url: q.queue_url.clone(),
                max_number_of_messages: Some(max),
                visibility_timeout: Some(30),
                ..Default::default()
            };
            let batch = rt.try_receive(q, &req).unwrap();
            if batch.is_empty() {
                return out;
            }
            for m in batch {
                out.push(m.body);
                rt.delete_message(q, &m.receipt_handle).unwrap();
            }
        }
    };
    let send =
        |rt: &QueueRuntime, q: &sqs::catalog::QueueRecord, body: String, gid: Option<&str>| {
            let req = SendMessageReq {
                queue_url: q.queue_url.clone(),
                message_body: body,
                message_group_id: gid.map(Into::into),
                ..Default::default()
            };
            rt.send_message(q, &req).unwrap();
        };

    // 1. Standard queue: 120 messages under cap = 2/cell.
    let std_q = make_queue("bounded-std", false, 345_600, clock.now_ms());
    let rt = open_capped(&std_q);
    for i in 0..120 {
        send(&rt, &std_q, format!("msg-{i}"), None);
    }
    assert!(rt.resident_message_count() <= NUM_CELLS * 2);
    assert_eq!(wheel.lock().active_count(), 0);
    drop(rt);
    let rt2 = open_capped(&std_q);
    assert!(rt2.resident_message_count() <= NUM_CELLS * 2);
    assert_eq!(rt2.approximate_counts().0, 120);
    assert_eq!(
        drain(&rt2, &std_q, 10)
            .into_iter()
            .collect::<HashSet<_>>()
            .len(),
        120
    );

    // 2. FIFO queue: 40 messages in one group under cap = 2 preserves exact FIFO order.
    let fifo_q = make_queue("bounded.fifo", true, 345_600, clock.now_ms());
    let fifo_rt = open_capped(&fifo_q);
    for i in 0..40 {
        send(
            &fifo_rt,
            &fifo_q,
            format!("fifo-{i:03}"),
            Some("group-alpha"),
        );
    }
    assert!(fifo_rt.resident_message_count() <= 2);
    drop(fifo_rt);
    let fifo_rt2 = open_capped(&fifo_q);
    assert!(fifo_rt2.resident_message_count() <= 2);
    assert_eq!(
        drain(&fifo_rt2, &fifo_q, 1),
        (0..40).map(|i| format!("fifo-{i:03}")).collect::<Vec<_>>()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_message_batch_zero_clone_preserves_large_payloads_partial_errors_and_fifo_dedup() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = SqsConfig {
        purge_cooldown_secs: 60,
        ..Default::default()
    };
    let (_store, eng) = open_harness(&dir, Arc::new(ContentSlab::default()), cfg);

    let std_url = create_q(&eng, "batch-zero-clone-std", BTreeMap::new())
        .await
        .queue_url;
    let large_body = "x".repeat(48 * 1024);
    let attrs = BTreeMap::from([("trace-id".into(), str_attr("tr-674"))]);
    let sys_attrs = BTreeMap::from([("AWSTraceHeader".into(), str_attr("Root=1-674-abc"))]);

    let resp = eng
        .send_message_batch(&SendMessageBatchReq {
            queue_url: std_url.clone(),
            entries: vec![
                SendMessageBatchEntry {
                    delay_seconds: Some(0),
                    message_attributes: attrs.clone(),
                    message_system_attributes: sys_attrs,
                    ..batch_entry("ok-large", large_body.clone())
                },
                SendMessageBatchEntry {
                    delay_seconds: Some(901),
                    ..batch_entry("bad-delay", "invalid")
                },
                batch_entry("ok-small", "small-payload"),
            ],
        })
        .await
        .unwrap();
    assert_eq!((resp.successful.len(), resp.failed.len()), (2, 1));
    assert_eq!(resp.failed[0].id, "bad-delay");
    assert!(resp.failed[0].sender_fault);
    let large_ok = resp.successful.iter().find(|e| e.id == "ok-large").unwrap();
    assert!(large_ok.md5_of_message_attributes.is_some());
    assert!(large_ok.md5_of_message_system_attributes.is_some());

    let mut received = Vec::new();
    for _ in 0..4 {
        let r = recv_msgs(&eng, &std_url, 10, None, None).await;
        if r.is_empty() {
            break;
        }
        received.extend(r);
    }
    assert_eq!(received.len(), 2);
    let large_msg = received
        .iter()
        .find(|m| m.message_id == large_ok.message_id)
        .unwrap();
    assert_eq!(
        (&large_msg.body, &large_msg.message_attributes),
        (&large_body, &attrs)
    );

    let dup_req = SendMessageBatchReq {
        queue_url: std_url,
        entries: vec![batch_entry("dup", "a"), batch_entry("dup", "b")],
    };
    assert_eq!(
        eng.send_message_batch(&dup_req).await.unwrap_err().code,
        SqsErrorCode::BatchEntryIdsNotDistinct
    );

    let fifo_url = create_q(
        &eng,
        "batch-zero-clone.fifo",
        BTreeMap::from([("FifoQueue".into(), "true".into())]),
    )
    .await
    .queue_url;
    let f_ent = |id: &str, body: &str, g: Option<&str>| SendMessageBatchEntry {
        message_group_id: g.map(Into::into),
        message_deduplication_id: Some(if g.is_some() { "dedup-1" } else { "dedup-3" }.into()),
        ..batch_entry(id, body)
    };
    let fifo_resp = eng
        .send_message_batch(&SendMessageBatchReq {
            queue_url: fifo_url,
            entries: vec![
                f_ent("f1", "first", Some("grp-1")),
                f_ent("f2-dup", "first-duplicate", Some("grp-1")),
                f_ent("f3-missing-group", "no-group", None),
            ],
        })
        .await
        .unwrap();
    assert_eq!((fifo_resp.successful.len(), fifo_resp.failed.len()), (2, 1));
    assert_eq!(fifo_resp.failed[0].id, "f3-missing-group");
    assert_eq!(
        fifo_resp.successful[0].message_id,
        fifo_resp.successful[1].message_id
    );
    assert_eq!(
        fifo_resp.successful[0].sequence_number,
        fifo_resp.successful[1].sequence_number
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_message_batch_preflights_aggregate_body_size_before_any_send() {
    let cap = contracts::sqs::DEFAULT_MAX_MESSAGE_SIZE;
    let cfg = SqsConfig {
        max_message_size_cap: cap,
        ..Default::default()
    };
    async fn assert_empty(eng: &SqsEngine, url: &str) {
        let attrs = q_attrs(eng, url).await;
        for k in [
            "ApproximateNumberOfMessages",
            "ApproximateNumberOfMessagesNotVisible",
            "ApproximateNumberOfMessagesDelayed",
        ] {
            assert_eq!(attrs.get(k).map(String::as_str), Some("0"), "{k}");
        }
        assert!(recv_msgs(eng, url, 10, None, None).await.is_empty());
    }
    use SqsErrorCode as E;
    let (k2, k1) = (200 * 1024, 100 * 1024);
    for (name, specs, expected) in [
        (
            "200k-then-100k",
            [("e1", k2, None), ("e2", k1, None)],
            Err(E::BatchRequestTooLong),
        ),
        (
            "100k-then-200k",
            [("e1", k1, None), ("e2", k2, None)],
            Err(E::BatchRequestTooLong),
        ),
        (
            "one-byte-over",
            [("e1", k2, None), ("e2", cap - k2 + 1, None)],
            Err(E::BatchRequestTooLong),
        ),
        (
            "dup-id-precedence",
            [("dup", k2, None), ("dup", k1, None)],
            Err(E::BatchEntryIdsNotDistinct),
        ),
        (
            "exact-cap",
            [("e1", k2, None), ("e2", cap - k2, None)],
            Ok((2usize, 0usize)),
        ),
        (
            "valid-size-one-invalid-entry",
            [("ok", 1024, None), ("bad-delay", 1024, Some(901))],
            Ok((1usize, 1usize)),
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let slab = Arc::new(ContentSlab::default());
        let (_store, eng) = open_harness(&dir, slab.clone(), cfg.clone());
        let url = create_q(&eng, &format!("preflight-{name}"), BTreeMap::new())
            .await
            .queue_url;
        let entries = specs
            .into_iter()
            .map(|(id, len, delay_seconds)| SendMessageBatchEntry {
                delay_seconds,
                ..batch_entry(id, "x".repeat(len))
            })
            .collect();
        let res = eng
            .send_message_batch(&SendMessageBatchReq {
                queue_url: url.clone(),
                entries,
            })
            .await;
        match expected {
            Err(code) => {
                let err = res.expect_err(name);
                assert_eq!(
                    (
                        err.code,
                        err.code.http_status(),
                        err.code.fault_type(),
                        err.code.is_sender_fault()
                    ),
                    (code, 400, "Sender", true),
                    "{name}"
                );
                if code == E::BatchRequestTooLong {
                    assert_eq!(
                        err.code.aws_code(),
                        "AWS.SimpleQueueService.BatchRequestTooLong",
                        "{name}"
                    );
                }
                assert_eq!(slab.stats().0, 0, "{name}: slab puts");
                assert_empty(&eng, &url).await;
                eng.shutdown().await;
                drop((_store, eng));
                let (_store2, reopened) = open_harness(&dir, slab, cfg.clone());
                assert_empty(&reopened, &url).await;
                reopened.shutdown().await;
            }
            Ok((ok_len, err_len)) => {
                let resp = res.expect(name);
                assert_eq!(
                    (resp.successful.len(), resp.failed.len()),
                    (ok_len, err_len),
                    "{name}"
                );
                if err_len == 1 {
                    assert_eq!(
                        (resp.failed[0].id.as_str(), resp.failed[0].sender_fault),
                        ("bad-delay", true),
                        "{name}"
                    );
                }
                assert_eq!(
                    recv_msgs(&eng, &url, 10, None, None).await.len(),
                    ok_len,
                    "{name}"
                );
                eng.shutdown().await;
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_limits_and_continuation_gating() {
    use contracts::table::*;

    // Table-boundary invariants not observable over HTTP: limit=1000 on omission,
    // zero query_settled calls on invalid bounds/tokens, deleting-row exclusion,
    // mismatched continuation key kinds, and InvalidArgument error parity.
    #[derive(Default)]
    struct Hook {
        limit: usize,
        calls: usize,
        forced_key: Option<TableKey>,
        mark_deleting: bool,
        fail_invalid: bool,
    }
    struct PageTable(Arc<dyn TablePort>, Mutex<Hook>);
    macro_rules! fwd { ($($m:ident($r:ty) -> $o:ty),* $(,)?) => { $(fn $m(&self, r: &$r) -> model::Result<$o> { self.0.$m(r) })* }; }
    impl TablePort for PageTable {
        fwd!(put_item(PutItemReq)->PutItemResp, get_item(GetItemReq)->GetItemResp, get_settled_item(GetItemReq)->GetItemResp, update_item(UpdateItemReq)->UpdateItemResp, delete_item(DeleteItemReq)->DeleteItemResp, query(QueryReq)->QueryResp, batch_get(BatchGetReq)->BatchGetResp, batch_write(BatchWriteReq)->BatchWriteResp, transact_write(TransactWriteReq)->TransactWriteResp, prepare_transact_item(PrepareTransactReq)->PrepareTransactResp, commit_transact(CommitTransactReq)->(), abort_transact(AbortTransactReq)->());
        fn query_settled(&self, req: &QueryReq) -> model::Result<QueryResp> {
            let (forced, deleting, fail) = {
                let mut s = self.1.lock();
                (s.limit, s.calls) = (req.limit, s.calls + 1);
                (s.forced_key.clone(), s.mark_deleting, s.fail_invalid)
            };
            if fail {
                return Err(model::Error::InvalidArgument("bad".into()));
            }
            let mut r = self.0.query_settled(req)?;
            if deleting {
                for item in &mut r.items {
                    item.insert("deleting".into(), AttributeValue::Bool(true));
                }
            }
            if forced.is_some() {
                r.last_evaluated_key = forced;
            }
            Ok(r)
        }
        fn table_metrics(&self, id: TableId) -> model::Result<TableMetricsSnapshot> {
            self.0.table_metrics(id)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir.path().join("s.img"), 64 << 20, Limits::default());
    let slab = Arc::new(ContentSlab::default());
    let raw = Arc::new(TableEngine::new(Arc::clone(&store), slab.clone()));
    let table = Arc::new(PageTable(raw.clone(), Mutex::new(Hook::default())));
    let clock = Arc::new(model::time::SystemClock);
    let eng =
        SqsEngine::open_with_clock(store, slab, table.clone(), raw, SqsConfig::default(), clock);
    let dlq = create_q(&eng, "lim-dlq", BTreeMap::new()).await;
    let src = create_q(&eng, "lim-src", redrive_attrs(&dlq.queue_arn, 1, false)).await;
    let (dlq_u, src_u) = (dlq.queue_url.clone(), src.queue_url.clone());

    for (pfx, want) in [
        ("lim-d", vec![dlq_u.clone()]),
        ("", vec![dlq_u.clone(), src_u.clone()]),
        ("none-", vec![]),
    ] {
        let r = ListQueuesReq {
            queue_name_prefix: Some(pfx.into()),
            ..Default::default()
        };
        assert_eq!(
            eng.list_queues(&r).await.unwrap().queue_urls,
            want,
            "prefix={pfx}"
        );
    }

    use SqsErrorCode as E;
    let (pos, qk, bk) = (
        vec![1, 2, 3],
        KeyScalar::String("lim-dlq".into()),
        KeyScalar::Binary(vec![1, 2, 3]),
    );
    let hex = model::hex::encode(&pos);
    for (dlq_op, pk, sk, want_t, bad_sk) in [
        (false, "root", qk.clone(), "lim-dlq", bk.clone()),
        (true, dlq.queue_arn.as_str(), bk, hex.as_str(), qk),
    ] {
        let list = |max_results, next_token| {
            let (eng, queue_url) = (Arc::clone(&eng), dlq_u.clone());
            async move {
                if dlq_op {
                    let r = ListDeadLetterSourceQueuesReq {
                        queue_url,
                        next_token,
                        max_results,
                    };
                    eng.list_dead_letter_source_queues(&r)
                        .await
                        .map(|r| (r.queue_urls, r.next_token))
                } else {
                    let r = ListQueuesReq {
                        next_token,
                        max_results,
                        ..Default::default()
                    };
                    eng.list_queues(&r)
                        .await
                        .map(|r| (r.queue_urls, r.next_token))
                }
            }
        };
        let key = |sk| {
            Some(TableKey {
                pk: KeyScalar::String(pk.into()),
                sk: Some(sk),
            })
        };
        table.1.lock().forced_key = key(sk);
        for (max, wt) in [(None, None), (Some(1000), Some(want_t))] {
            let (_, nt) = list(max, None).await.unwrap();
            assert_eq!((table.1.lock().limit, nt.as_deref()), (1000, wt));
        }
        table.1.lock().mark_deleting = true;
        assert_eq!(
            list(Some(1), None).await.unwrap(),
            (vec![], Some(want_t.into()))
        );
        table.1.lock().mark_deleting = false;
        table.1.lock().forced_key = key(bad_sk);
        let mismatch = list(Some(1000), None).await;
        if dlq_op {
            assert_eq!(mismatch.unwrap_err().code, E::InternalError);
        } else {
            assert_eq!(mismatch.unwrap().1, None);
        }
        table.1.lock().forced_key = None;
        table.1.lock().mark_deleting = true;
        assert!(list(None, None).await.unwrap().0.is_empty());
        table.1.lock().mark_deleting = false;
        let calls = table.1.lock().calls;
        for bad in [0, 1001] {
            assert_eq!(
                list(Some(bad), None).await.unwrap_err().code,
                E::InvalidParameterValue
            );
        }
        if dlq_op {
            let over = "00".repeat(contracts::table::item::MAX_INDEX_POSITION_BYTES + 1);
            for tok in [String::new(), "zz".into(), over] {
                assert_eq!(
                    list(None, Some(tok)).await.unwrap_err().code,
                    E::InvalidParameterValue
                );
            }
        }
        assert_eq!(table.1.lock().calls, calls);
        table.1.lock().fail_invalid = true;
        for (tok, want_msg) in [
            (None, "bad"),
            (
                Some("0102".into()),
                if dlq_op { "Invalid NextToken" } else { "bad" },
            ),
        ] {
            let err = list(None, tok).await.unwrap_err();
            assert_eq!(
                (err.code, err.message.as_str()),
                (E::InvalidParameterValue, want_msg)
            );
        }
        table.1.lock().fail_invalid = false;
    }
    eng.shutdown().await;
}

#[tokio::test]
async fn wheel_rearms_an_unreadable_queue_and_discards_a_deleted_one() {
    let dir = tempfile::tempdir().unwrap();
    let store = create_store(dir.path(), "wheel.img", 64);
    let slab = Arc::<ContentSlab>::default();
    let table = Arc::new(TableEngine::new(store.clone(), slab.clone()));
    let clock = model::time::ManualClock::arc(1_000_000);
    let open = || {
        let (s, b, t, c) = (store.clone(), slab.clone(), table.clone(), clock.clone());
        SqsEngine::open_with_clock(s, b, t.clone(), t, Default::default(), c)
    };
    let (engine, peer) = (open(), open());
    engine.shutdown().await; // Only the drives below may fire timers.
    let mut urls = Vec::new();
    for name in ["kept", "gone"] {
        // Tags this large spill the catalog record, so reading it goes through the slab.
        let req = CreateQueueReq {
            queue_name: name.into(),
            attributes: BTreeMap::from([("DelaySeconds".into(), "1".into())]),
            tags: BTreeMap::from([("pad".into(), "p".repeat(8192))]),
            ..Default::default()
        };
        urls.push(engine.create_queue(&req).await.unwrap().queue_url);
        send_msg(&engine, urls.last().unwrap(), "due").await;
    }
    slab.before_read.fail_io_after(0, "injected catalog read");
    clock.advance_secs(1);
    engine.drive_wheel_once();
    assert_eq!(engine.timer_metrics().pending_retries, 2);
    slab.before_read.clear();
    let queue_url = urls.pop().unwrap();
    let gone = contracts::sqs::DeleteQueueReq { queue_url };
    peer.delete_queue(&gone).await.unwrap();
    clock.advance_ms(49);
    engine.drive_wheel_once();
    assert_eq!(engine.timer_metrics().pending_retries, 2);
    clock.advance_ms(1);
    engine.drive_wheel_once();
    let m = engine.timer_metrics();
    let settled = (m.retries_succeeded_total, m.retries_cancelled_total);
    assert_eq!(settled, (1, 1));
    let ready = &q_attrs(&engine, &urls[0]).await["ApproximateNumberOfMessages"];
    assert_eq!(ready, "1");
}

type Capped = (QueueRuntime, Arc<parking_lot::Mutex<TimingWheel>>);

fn capped(h: &CellHarness, cap: usize) -> Capped {
    let wheel = Arc::new(parking_lot::Mutex::new(TimingWheel::new(1_000_000)));
    let (store, slab) = (h.store.clone(), h.slab.clone());
    let kv = CellDurableStore::with_durability(store, slab, h.durability.clone());
    let (w, clock) = (wheel.clone(), h.clock.clone());
    let rt = QueueRuntime::open_with_resident_cap(&h.queue, kv, w, Default::default(), clock, cap);
    (rt.unwrap(), wheel)
}

#[test]
fn purge_publishes_only_committed_deletes() {
    use model::Error;
    // Inline keys followed by one slab, failing commit call, remaining messages.
    for (n, fail, left) in [(1, 1, 2), (4, 3, 3), (4, 0, 0)] {
        let h = CellHarness::new("partial.fifo", true, 32, None);
        let (rt, _) = h.open();
        for i in 0..n {
            h.send(&rt, &format!("item-{i:03}"), Some("g"));
        }
        h.send(&rt, &crate::support::body('x'), Some("g"));
        h.durability.commit.arm_at(move |call| {
            if call == 1 {
                Err(Error::backend(volume::AppendedPageBudgetExceeded {
                    pages_needed: n,
                    limit: n / 2,
                }))
            } else if call == fail {
                Err(Error::outcome_unknown("lost response"))
            } else {
                Ok(())
            }
        });
        assert_eq!(rt.purge().is_err(), left > 0);
        if left > 0 {
            assert_eq!(h.durability.commit.calls.count(), fail);
        }
        h.durability.commit.clear();
        assert_eq!(h.slab.releases(), usize::from(left == 0));
        assert_eq!(rt.approximate_counts(), (left, 0, 0));
        assert_eq!(h.receive(&rt, 10).unwrap().len(), left);
        let (rt, _) = h.open();
        assert_eq!(rt.approximate_counts(), (0, left, 0));
        rt.purge().unwrap();
        assert_eq!(h.slab.releases(), 1);
        assert_eq!(h.open().0.approximate_counts(), (0, 0, 0));
    }
}

#[test]
fn cleanup_survives_reopen_and_preserves_live_fifo_records() {
    use sqs::cell::{
        fifo_order::group_head_prefix,
        store::{dedup_prefix, msg_prefix},
    };
    for heads_only in [true, false] {
        let mut h = CellHarness::new("cleanup.fifo", true, 32, None);
        h.queue.message_retention_period = 60;
        let (rt, _) = h.open();
        let keys = || {
            let (store, q) = (&h.store, &rt.qhash);
            [msg_prefix(q), dedup_prefix(q), group_head_prefix(q)].map(|p| {
                let page = store.scan_prefix(&p, None, volume::tree::MAX_SCAN).unwrap();
                page.entries.len()
            })
        };
        for i in 0..128 {
            let id = format!("item-{i:03}");
            h.send(&rt, &id, Some(if heads_only { &id } else { "g" }));
            if heads_only {
                let m = h.receive(&rt, 1).unwrap().pop().unwrap();
                rt.delete_message(&h.queue, &m.receipt_handle).unwrap();
            }
        }
        if !heads_only {
            for i in 0..128 {
                let body = format!("slab-{i:03}{}", crate::support::body('s'));
                h.send(&rt, &body, Some("g"));
            }
        }
        h.advance_secs(301);
        if !heads_only {
            h.send(&rt, "survivor", Some("g"));
        }
        h.durability.reset();
        let (reopened, _) = h.open();
        assert!(h.durability.commits.count() > 1);
        if heads_only {
            assert_eq!(keys(), [0, 0, 128]);
        } else {
            assert_eq!(keys(), [1, 1, 1]);
            assert_eq!(h.slab.releases(), 128);
            assert_eq!(h.receive(&reopened, 1).unwrap()[0].body, "survivor");
        }
        h.durability.reset();
        reopened.purge().unwrap();
        assert!(h.durability.commits.count() > 1);
        assert_eq!(keys(), [0; 3]);
        let (rt, _) = h.open();
        for msg in ["first-01", "second02"] {
            h.send(&rt, msg, Some("item-000"));
        }
        assert_eq!(h.receive(&rt, 1).unwrap()[0].body, "first-01");
    }
}

#[test]
#[allow(clippy::disallowed_methods)] // The commit hook blocks a plain OS thread.
fn spilled_records_keep_one_charge_through_expiry_refill_and_reopen() {
    let mut h = CellHarness::new("lost", false, 32, None);
    let (rt, _) = h.open();
    let body = "x".repeat(crate::support::BODY_BYTES);
    h.durability.after.fail_io_after(0, "lost send reply");
    let request = SendMessageReq {
        message_body: body.clone(),
        ..Default::default()
    };
    assert!(rt.send_message(&h.queue, &request).is_err());
    h.durability.after.clear();
    let prefix = sqs::cell::store::msg_prefix(&rt.qhash);
    drop((rt, h.store));
    h.store = create_store(h._dir.path(), "sqs.img", 32);
    assert_eq!(
        h.store.scan_prefix(&prefix, None, 2).unwrap().entries.len(),
        1
    );
    let recovered = h.receive(&h.open().0, 1);
    assert_eq!(h.slab.live(), 1);
    assert_eq!(recovered.unwrap()[0].body, body);

    // Resident cap (all filled), resident delay, spill delay, retention, first drain at,
    // reopened at, delayed left. A first drain at 10 means both were sent after a clock rollback.
    for row in [
        (256, 900, 60, 60, 60, None, 256),    // expiry at eligibility
        (1, 900, 90, 60, 60, None, 1),        // before it
        (1, 900, 30, 60, 60, None, 1),        // after it
        (1, 0, 60, 60, 60, None, 0),          // behind a ready resident
        (1, 900, 0, 60, 60, None, 1),         // immediate spill
        (1, 900, 45, 60, 60, Some(30), 1),    // reopened before eligibility
        (1, 900, 10, 60, 60, Some(30), 1),    // reopened after it
        (1, 0, 900, 60, 80, Some(60), 0),     // cold cleanup of an in-flight record fails
        (300, 900, 900, 60, 60, Some(60), 0), // and of its second delete chunk
        (1, 0, 30, 600, 60, None, 0),         // demand refill promotes
        (1, 900, 30, 600, 60, None, 1),       // timer refill promotes
        (1, 0, 10, 600, 60, Some(30), 0),     // reopened as ready, not promoted again
        (1, 0, 30, 600, 10, None, 0),         // rolled back: loaded delayed, then promoted
        (1, 30, 10, 600, 10, None, 0),        // rolled back: the delayed resident is evicted
    ] {
        let (cap, resident, spill, retention, first, reopen, delayed) = row;
        let mut h = CellHarness::new("spill.fifo", true, 32, None);
        h.queue.message_retention_period = retention;
        h.advance_secs(if first == 10 { 100 } else { 0 });
        let (mut rt, mut wheel) = capped(&h, cap);
        h.clock.set_ms(1_000_000);
        for i in 0..=cap {
            h.queue.delay_seconds = if i < cap { resident } else { spill };
            h.send(&rt, &format!("msg-{i:04}"), Some(["g", "p15"][i / cap])); // one cell
        }
        if let Some(at) = reopen {
            if at == 60 {
                h.advance_secs(40);
                h.receive(&rt, 1).unwrap();
                let done = usize::from(cap > 256);
                h.durability.before.fail_io_after(done, "cold delete");
            }
            h.clock.set_ms(1_000_000 + at * 1000);
            (rt, wheel) = capped(&h, cap);
            h.durability.before.clear();
            let due = usize::from(u64::from(resident) <= at) + usize::from(u64::from(spill) <= at);
            assert_eq!(rt.approximate_counts().0, due, "{row:?}");
        }
        // Slow commits keep a second receiver inside every cleanup of the first.
        h.durability.before.arm(|| {
            std::thread::sleep(Duration::from_millis(5));
            Ok(())
        });
        for at in [first, 80] {
            h.clock.set_ms(1_000_000 + at * 1000);
            for _ in 0..3 {
                h.fire_due(&rt, &wheel);
                let got = std::thread::scope(|s| {
                    let other = s.spawn(|| h.receive(&rt, 10).unwrap());
                    [h.receive(&rt, 10).unwrap(), other.join().unwrap()].concat()
                });
                for m in got {
                    rt.delete_message(&h.queue, &m.receipt_handle).unwrap();
                }
            }
        }
        assert_eq!(rt.approximate_counts(), (0, 0, delayed), "{row:?}");
    }
}

#[test]
fn fifo_group_order_outlives_a_clock_that_ran_ahead() {
    // Cap, DelaySeconds of both early sends, receive size, a lease, reopened. "p15" is g's cell.
    for row @ (cap, one, two, max, leased, reopen) in [
        (256, 0, 0, 10, false, true),
        (2, 0, 0, 1, false, true),
        (1, 0, 0, 1, false, true),
        (256, 900, 900, 10, false, true),
        (1, 900, 900, 10, false, true),
        (256, 0, 0, 10, true, true),
        (3, 0, 0, 1, true, true),
        (2, 900, 0, 1, false, false), // no other writer: only the refill raises the floor
        (2, 900, 10, 1, false, false),
        (1, 10, 900, 1, false, false),
    ] {
        let mut h = CellHarness::new("order.fifo", true, 32, None);
        h.queue.delay_seconds = one;
        h.clock.set_ms(4_600_000);
        let (rt, wheel) = capped(&h, cap);
        h.send(&rt, "ahead-01", Some("g"));
        h.queue.delay_seconds = two;
        h.send(&rt, "ahead-02", Some("g"));
        let _lease = leased.then(|| h.receive(&rt, 1).unwrap());
        h.clock.set_ms(1_000_000);
        let (rt, wheel) = if reopen { capped(&h, cap) } else { (rt, wheel) };
        h.queue.delay_seconds = 0;
        h.send(&rt, "right-01", Some("g"));
        h.send(&rt, "peer-001", Some("p15"));
        h.send(&rt, "right-02", Some("g"));
        let receive = |at| {
            h.clock.set_ms(at);
            h.fire_due(&rt, &wheel);
            let got = h.receive(&rt, max).unwrap().into_iter();
            let acked = got.inspect(|m| rt.delete_message(&h.queue, &m.receipt_handle).unwrap());
            acked.map(|m| m.body).collect::<Vec<_>>()
        };
        let drain = |at| (0..8).flat_map(|_| receive(at)).collect::<Vec<_>>();
        let held = one > 0 || leased;
        let first = receive(1_000_000); // what a long poll finds at once
        assert!(!held || first == ["peer-001"], "{row:?} {first:?}");
        let now = [first, drain(1_000_000)].concat();
        assert!(rt.resident_message_count() <= cap + usize::from(leased));
        assert_eq!(now.len(), if held { 1 } else { 5 }, "{row:?} {now:?}");
        let mut all = [now, drain(5_000_000), drain(5_500_000)].concat();
        all.retain(|body| body != "peer-001");
        let sent = ["ahead-01", "ahead-02", "right-01", "right-02"];
        assert_eq!(all, sent, "{row:?}");
        assert_eq!(rt.approximate_counts(), (0, 0, 0), "{row:?}");
    }
}

#[tokio::test]
async fn a_blocked_group_leaves_its_cell_to_a_peer() {
    let h = CellHarness::new("writers.fifo", true, 64, None);
    // Another writer's message is unfinished: its successors free their slots for the peer.
    let ((other, _), (rt, _)) = (capped(&h, 2), capped(&h, 2));
    h.send(&other, "other-01", Some("g"));
    h.send(&rt, "mine-001", Some("g"));
    h.send(&rt, "mine-002", Some("g"));
    h.send(&rt, "peer-001", Some("p15"));
    assert_eq!(h.receive(&rt, 1).unwrap()[0].body, "peer-001");
    let done = h.receive(&other, 1).unwrap().remove(0).receipt_handle;
    other.delete_message(&h.queue, &done).unwrap();
    let mine = h.receive(&rt, 10).unwrap().into_iter().map(|m| m.body);
    assert_eq!(mine.collect::<Vec<_>>(), ["mine-001", "mine-002"]);
    // A long poll takes a peer redriven from a queue stamped ahead, past a delayed group.
    let table = Arc::new(TableEngine::new(h.store.clone(), h.slab.clone()));
    let open = || {
        let (s, b) = (h.store.clone(), h.slab.clone());
        let (t, c) = (table.clone(), h.clock.clone());
        SqsEngine::open_with_clock(s, b, t.clone(), t, Default::default(), c)
    };
    h.clock.set_ms(4_600_000);
    let engine = open();
    let attributes = BTreeMap::from([("FifoQueue".into(), "true".into())]);
    let dlq = create_q(&engine, "d.fifo", attributes).await;
    let mut attributes = redrive_attrs(&dlq.queue_arn, 1, true);
    attributes.insert("DelaySeconds".into(), "900".into());
    let src = create_q(&engine, "s.fifo", attributes).await;
    send_fifo(&engine, &src.queue_url, "g", Some("1"), "held").await;
    send_fifo(&engine, &dlq.queue_url, "g", Some("2"), "behind").await;
    send_fifo(&engine, &dlq.queue_url, "p15", Some("3"), "peer").await;
    engine.shutdown().await;
    h.clock.set_ms(1_000_000);
    let engine = open();
    let redrive = StartMessageMoveTaskReq {
        source_arn: dlq.queue_arn,
        ..Default::default()
    };
    engine.start_message_move_task(&redrive).await.unwrap();
    let poll = ReceiveMessageReq {
        queue_url: src.queue_url,
        wait_time_seconds: Some(20),
        ..Default::default()
    };
    let got = engine.receive_message(&poll).await.unwrap().messages;
    assert_eq!(got[0].body, "peer");
}

async fn counts(engine: &SqsEngine, url: &str) -> [String; 3] {
    let all = q_attrs(engine, url).await;
    ["", "NotVisible", "Delayed"].map(|k| all[&format!("ApproximateNumberOfMessages{k}")].clone())
}

#[tokio::test]
async fn cursor_claims_move_a_due_delayed_spill_exactly_once() {
    let dir = tempfile::tempdir().unwrap();
    let store = create_store(dir.path(), "claim.img", 64);
    let (slab, clock) = (Arc::<ContentSlab>::default(), ManualClock::arc(1_000_000));
    let table = Arc::new(TableEngine::new(store.clone(), slab.clone()));
    let (s, t, c) = (slab.clone(), table.clone(), clock.clone());
    let engine = SqsEngine::open_with_clock(store, s, t, table, Default::default(), c);
    engine.shutdown().await;
    let attributes = BTreeMap::from([("DelaySeconds".into(), "900".into())]);
    let url = create_q(&engine, "claims", attributes).await.queue_url;
    // Each empty receive advances the cell cursor, so every send lands in the first cell.
    let send = async |body: String| {
        let id = send_msg(&engine, &url, body).await;
        for _ in 1..NUM_CELLS {
            recv_msgs(&engine, &url, 1, None, None).await;
        }
        id
    };
    for _ in 0..256 {
        send("resident".into()).await;
    }
    let attributes = BTreeMap::from([("DelaySeconds".into(), "60".into())]);
    let (queue_url, mut cursor, mut seen) = (url.clone(), None, Vec::new());
    let set = SetQueueAttributesReq {
        queue_url,
        attributes,
    };
    engine.set_queue_attributes(&set).await.unwrap();
    let ids = [send("p".repeat(5000)).await, send("s".repeat(5000)).await];
    clock.advance_secs(60);
    for _ in 0..3 {
        let queue_url = url.clone();
        let req = PeekMessagesReq {
            queue_url,
            max_number_of_messages: Some(100),
            cursor,
        };
        let page = engine.peek_messages(&req).await.unwrap();
        (cursor, seen) = (page.next_cursor, [seen, page.messages].concat());
    }
    let [promoted, spilled] = ids.map(|message_id| {
        let found = seen
            .iter()
            .find(|m| m.message.message_id == message_id)
            .unwrap();
        let (queue_url, cursor) = (url.clone(), found.cursor.clone());
        let visibility_timeout = Some(30);
        ClaimMessageByCursorReq {
            queue_url,
            cursor,
            message_id,
            visibility_timeout,
        }
    });
    // Attribute reads drive the wheel, so the spilled claims come before the first one.
    slab.before_read.fail_io_after(0, "payload read");
    assert!(engine.claim_message_by_cursor(&spilled).await.is_err());
    slab.before_read.clear();
    let claimed = engine.claim_message_by_cursor(&spilled).await.unwrap();
    assert_eq!(counts(&engine, &url).await, ["1", "1", "256"]); // the other was promoted
    // Into the full cell the released claim spills again, with no receive count.
    let release = ChangeMessageVisibilityReq {
        queue_url: url.clone(),
        receipt_handle: claimed.message.unwrap().receipt_handle,
        ..Default::default()
    };
    engine.change_message_visibility(&release).await.unwrap();
    assert_eq!(counts(&engine, &url).await, ["2", "0", "256"]);
    engine.claim_message_by_cursor(&spilled).await.unwrap();
    engine.claim_message_by_cursor(&promoted).await.unwrap();
    assert_eq!(counts(&engine, &url).await, ["0", "2", "256"]);
}

/// One `op key value` request through the public port; `recreate` deletes, then creates again.
async fn edit(engine: &SqsEngine, url: &str, step: &str) -> SqsResult<()> {
    fn req<T: serde::de::DeserializeOwned>(body: &serde_json::Value) -> T {
        serde_json::from_value(body.clone()).unwrap()
    }
    let mut words = step.split(' ').chain(std::iter::repeat(""));
    let [op, key, value] = std::array::from_fn(|_| words.next().unwrap());
    let body = &serde_json::json!({
        "queue_url": url, "attributes": { key: value }, "tags": { key: value },
        "label": key, "aws_account_ids": [value], "actions": ["SendMessage"],
    });
    match op {
        "set" => engine.set_queue_attributes(&req(body)).await,
        "tag" => engine.tag_queue(&req(body)).await,
        "allow" => engine.add_permission(&req(body)).await,
        "revoke" => engine.remove_permission(&req(body)).await,
        "purge" => engine.purge_queue(&req(body)).await,
        _ => {
            engine.delete_queue(&req(body)).await?;
            if op == "recreate" {
                create_q(engine, key, BTreeMap::new()).await;
            }
            Ok(())
        }
    }
}

#[tokio::test]
async fn settings_edits_and_deletion_reapply_after_a_lost_revision_and_spare_a_replacement() {
    use SqsErrorCode::PurgeQueueInProgress as Cooling;
    use SqsErrorCode::{InternalError, InvalidParameterValue, NonExistentQueue};
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(ContentSlab::default());
    let store = create_store(dir.path(), "sqs-test.img", 64);
    let table = Arc::new(TableEngine::new(store.clone(), slab.clone()));
    let cfg = SqsConfig::default();
    let peer = open_engine(store.clone(), slab.clone(), table.clone(), cfg.clone());
    // (saves by `engine`, edits of `url` that `peer` commits ahead of them, last first)
    let state = Arc::new(Mutex::new((0, String::new(), Vec::<&str>::new())));
    let (hook_state, by) = (state.clone(), peer.clone());
    let marker = SqsCatalog::new(table.clone(), table.clone(), "local", "http://sqs");
    let hooked = HookedTable::new(table.clone()).on_put(move |port, req| {
        let (url, step) = {
            let mut state = hook_state.lock();
            state.0 += 1;
            (state.1.clone(), state.2.pop())
        };
        match step {
            Some("unknown") => return Err(model::Error::OutcomeUnknown("lost".into())),
            Some("locked") => return Err(TableConflict::ItemLocked.into()),
            Some("mark") => drop(marker.mark_queue_deleting_by_url(&url, "root").unwrap()),
            Some(step) => Handle::current().block_on(edit(&by, &url, step)).unwrap(),
            None => {}
        }
        port.put_item(req)
    });
    let hooked = Arc::new(hooked);
    let engine = SqsEngine::open(store, slab.clone(), hooked, table, cfg.clone());
    let url = create_q(&engine, "q", BTreeMap::new()).await.queue_url;
    let gone = create_q(&engine, "gone", BTreeMap::new()).await.queue_url;
    let doomed = create_q(&engine, "doomed", BTreeMap::new()).await.queue_url;
    let run = async |url: &str, step: &str, rivals: Vec<&'static str>, want, saves| {
        *state.lock() = (0, url.to_owned(), rivals);
        let got = edit(&engine, url, step).await.err().map(|e| e.code);
        assert_eq!((got, state.lock().0), (want, saves), "{step}");
    };
    let (failed, absent) = (Some(InternalError), Some(NonExistentQueue));
    send_msg(&engine, &url, crate::support::body('p')).await;
    for (step, rival, want, saves) in [
        ("set VisibilityTimeout 10", "tag team core", None, 2),
        ("tag env prod", "set DelaySeconds 5", None, 2),
        ("allow a 1", "set MaximumMessageSize 2048", None, 2),
        ("set DelaySeconds 7", "set DelaySeconds 8", None, 2),
        ("revoke a", "revoke a", Some(InvalidParameterValue), 1),
        ("tag late y", "unknown", failed, 1),
        ("tag late y", "locked", failed, 1),
    ] {
        run(&url, step, vec![rival], want, saves).await;
    }
    for rival in ["unknown", "locked"] {
        run(&url, "purge", vec![rival], failed, 1).await;
        assert_eq!(slab.releases(), 0);
    }
    run(&url, "purge", vec!["tag p y"], None, 2).await;
    assert_eq!(slab.releases(), 1);
    run(&url, "purge", vec![], Some(Cooling), 0).await;
    let busy = vec!["tag busy y"; 128];
    run(&url, "tag late y", busy, failed, 128).await;
    for (rival, saves) in [("recreate gone", 1), ("delete", 1), ("delete", 0)] {
        run(&gone, "tag late y", vec![rival], absent, saves).await;
    }
    for (rivals, want, saves) in [
        (vec!["unknown"], failed, 1),
        (vec!["locked"], failed, 1),
        (vec!["tag busy y"; 128], failed, 128),
        (vec!["recreate doomed"], absent, 1),
        // The replacement is still there: it takes an edit ahead of its own deletion.
        (vec!["tag late y"], None, 2),
    ] {
        run(&doomed, "delete", rivals, want, saves).await;
    }
    for (rivals, want) in [
        (vec![], None),
        (vec!["mark"], None),
        (vec!["delete"], absent),
    ] {
        // Creation also proves that the deletion before it removed its tombstone.
        create_q(&engine, "doomed", BTreeMap::new()).await;
        run(&doomed, "delete", rivals, want, 1).await;
    }
    engine.shutdown().await;
    peer.shutdown().await;
    drop((engine, peer));
    let (_store, reopened) = open_harness(&dir, slab, Default::default());
    let attrs = q_attrs(&reopened, &url).await;
    let settled = ["VisibilityTimeout", "DelaySeconds", "MaximumMessageSize"];
    assert_eq!(settled.map(|k| attrs[k].as_str()), ["10", "7", "2048"]);
    let req = ListQueueTagsReq { queue_url: url };
    let tags = reopened.list_queue_tags(&req).await.unwrap().tags;
    assert!(tags.keys().eq(["busy", "env", "p", "team"]));
    reopened.shutdown().await;
}

#[tokio::test]
async fn purge_admission_is_durable_and_scoped_to_one_generation() {
    use SqsErrorCode::{NonExistentQueue, PurgeQueueInProgress};
    for (pause, op, expected, timestamp) in [
        ("overlap", "purge", Some(PurgeQueueInProgress), 1_000_000),
        ("before admission", "recreate q", Some(NonExistentQueue), 0),
        ("after effect", "recreate q", None, 0),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let slab = Arc::new(ContentSlab::tracking_attempts());
        let disk = || {
            let store = create_store(dir.path(), "sqs-test.img", 64);
            let table = Arc::new(TableEngine::new(store.clone(), slab.clone()));
            (store, table)
        };
        let (store, table) = disk();
        let clock = ManualClock::arc(1_000_000);
        let open = |s,
                    t: Arc<TableEngine>,
                    port: Arc<dyn contracts::table::TablePort>,
                    purge_cooldown_secs| {
            let cfg = SqsConfig {
                purge_cooldown_secs,
                ..Default::default()
            };
            SqsEngine::open_with_clock(s, slab.clone(), port, t, cfg, clock.clone())
        };
        let peer = open(store.clone(), table.clone(), table.clone(), 7);
        let url = create_q(&peer, "q", BTreeMap::new()).await.queue_url;
        let (by, key, payloads) = (peer.clone(), url.clone(), slab.clone());
        let armed = Arc::new(Mutex::new(false));
        let ready = armed.clone();
        let hook = HookedTable::new(table.clone()).on_get_settled(move |port, req| {
            let after = pause == "after effect";
            if (after && payloads.releases() == 0) || !std::mem::take(&mut *ready.lock()) {
                return port.get_settled_item(req);
            }
            // Freeze the first snapshot, or intercept the first read after durable removal
            // (the old timestamp write's lookup, now the caller's next request).
            let snapshot = (!after).then(|| port.get_settled_item(req));
            Handle::current().block_on(async {
                edit(&by, &key, op).await.unwrap();
                send_msg(&by, &key, "survivor").await;
            });
            snapshot.unwrap_or_else(|| port.get_settled_item(req))
        });
        let engine = open(store.clone(), table.clone(), Arc::new(hook), 7);
        send_msg(&engine, &url, crate::support::body('a')).await;
        for _ in 0..if pause == "before admission" { 256 } else { 0 } {
            send_msg(&engine, &url, "old").await;
        }
        *armed.lock() = true;
        let got = edit(&engine, &url, "purge").await.err().map(|e| e.code);
        q_attrs(&engine, &url).await;
        assert_eq!(got, expected, "{pause}");
        assert_eq!(slab.releases(), 1);
        engine.shutdown().await;
        peer.shutdown().await;
        drop((engine, peer, store, table));
        let (store, table) = disk();
        let catalog = SqsCatalog::new(table.clone(), table.clone(), "local", "http://sqs");
        let saved = catalog.get_queue_by_url(&url, "root").unwrap();
        assert_eq!(saved.last_purge_ms, timestamp, "{pause}");
        let restarted = open(store.clone(), table.clone(), table.clone(), 7);
        let messages = recv_msgs(&restarted, &url, 2, None, None).await;
        assert_eq!(messages.len(), 1, "{pause}");
        assert_eq!(messages[0].body, "survivor");
        if pause != "overlap" {
            edit(&restarted, &url, "purge").await.unwrap();
        }
        for now in [990_000, 1_006_999] {
            clock.set_ms(now);
            let err = edit(&restarted, &url, "purge").await.unwrap_err();
            assert_eq!(err.code, PurgeQueueInProgress);
            assert!(err.message.contains("7 seconds"));
        }
        clock.set_ms(1_007_000);
        edit(&restarted, &url, "purge").await.unwrap();
        restarted.shutdown().await;
        let disabled = open(store, table.clone(), table, 0);
        for _ in 0..2 {
            edit(&disabled, &url, "purge").await.unwrap();
        }
        disabled.shutdown().await;
    }
}
