//! Storage-side integration tests for `crates/sqs`: Standard & FIFO lanes, 5m dedup,
//! `<4KiB` inline vs `>=4KiB` SlabPort spill + Store reopen recovery, Long Polling,
//! DelaySeconds/VisibilityTimeout timing wheel, MD5 checksums, DLQ redrive & move tasks.

use crate::support::{
    create_q, create_store, del_msg, make_queue, open_engine, open_store, q_attrs, recv_msgs,
    redrive_attrs, send_fifo, send_msg,
};
use contracts::sqs::{
    AddPermissionReq, CancelMessageMoveTaskReq, CreateQueueReq, GetQueueUrlReq,
    ListDeadLetterSourceQueuesReq, ListMessageMoveTasksReq, ListQueueTagsReq, ListQueuesReq,
    PurgeQueueReq, ReceiveMessageReq, RemovePermissionReq, SendMessageBatchEntry,
    SendMessageBatchReq, SendMessageReq, SetQueueAttributesReq, SqsErrorCode,
    SqsMessageAttributeValue, SqsPort, StartMessageMoveTaskReq, TagQueueReq, UntagQueueReq,
};
use contracts_test_support::ContentSlab;
use sqs::{
    SqsConfig, SqsEngine,
    cell::{NUM_CELLS, QueueRuntime, store::CellDurableStore, wheel::TimingWheel},
    extended::PayloadS3Pointer,
};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
    time::Duration,
};
use table::engine::TableEngine;
use volume::{Limits, Store};

fn open_harness(
    dir: &tempfile::TempDir,
    slab: Arc<ContentSlab>,
    purge_cooldown_secs: u64,
) -> (Arc<Store>, Arc<SqsEngine>) {
    let store = open_store(
        &dir.path().join("sqs-test.img"),
        64 << 20,
        Limits::default(),
    );
    let table = Arc::new(TableEngine::new(Arc::clone(&store), slab.clone()));
    let cfg = SqsConfig {
        purge_cooldown_secs,
        ..SqsConfig::default()
    };
    (Arc::clone(&store), open_engine(store, slab, table, cfg))
}

fn str_attr(v: &str) -> SqsMessageAttributeValue {
    SqsMessageAttributeValue {
        data_type: "String".into(),
        string_value: Some(v.into()),
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standard_queue_crud_md5_batch_permissions_tags_and_purge() {
    let dir = tempfile::tempdir().unwrap();
    let (_store, engine) = open_harness(&dir, Arc::new(ContentSlab::default()), 60);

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

    assert_eq!(
        engine
            .get_queue_url(&GetQueueUrlReq {
                queue_name: "orders-q".into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .queue_url,
        *url
    );
    assert_eq!(
        engine
            .list_queues(&ListQueuesReq {
                queue_name_prefix: Some("orders".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .queue_urls,
        vec![url.clone()]
    );

    // Tagging + Permissions
    engine
        .tag_queue(&TagQueueReq {
            queue_url: url.clone(),
            tags: BTreeMap::from([("team".into(), "core".into())]),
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
        BTreeMap::from([("team".into(), "core".into())])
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
            entries: vec![
                SendMessageBatchEntry {
                    id: "m1".into(),
                    message_body: "one".into(),
                    ..Default::default()
                },
                SendMessageBatchEntry {
                    id: "m2".into(),
                    message_body: "two".into(),
                    ..Default::default()
                },
            ],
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
        let (_store, engine) = open_harness(&dir, slab.clone(), 0);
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

    let (_store2, engine2) = open_harness(&dir, slab.clone(), 0);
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
    let (_store, engine) = open_harness(&dir, Arc::new(ContentSlab::default()), 0);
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
    let dir = tempfile::tempdir().unwrap();
    let (_store, engine) = open_harness(&dir, Arc::new(ContentSlab::default()), 0);

    let dlq = create_q(&engine, "work-dlq", BTreeMap::new()).await;
    let src = create_q(&engine, "work-src", redrive_attrs(&dlq.queue_arn, 1, false)).await;

    assert_eq!(
        engine
            .list_dead_letter_source_queues(&ListDeadLetterSourceQueuesReq {
                queue_url: dlq.queue_url.clone(),
                ..Default::default()
            })
            .await
            .unwrap()
            .queue_urls,
        vec![src.queue_url.clone()]
    );

    send_msg(&engine, &src.queue_url, "poison-payload").await;
    assert_eq!(
        recv_msgs(&engine, &src.queue_url, 1, Some(1), None)
            .await
            .len(),
        1
    );

    let dlq_msg = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: dlq.queue_url.clone(),
            wait_time_seconds: Some(3),
            visibility_timeout: Some(0),
            attribute_names: vec!["All".into()],
            ..Default::default()
        })
        .await
        .unwrap()
        .messages;
    assert_eq!(
        (dlq_msg.len(), dlq_msg[0].body.as_str()),
        (1, "poison-payload")
    );
    assert_eq!(
        dlq_msg[0]
            .attributes
            .get("DeadLetterSourceArn")
            .map(String::as_str),
        Some("arn:aws:sqs:us-east-1:000000000000:work-src")
    );

    let mv = engine
        .start_message_move_task(&StartMessageMoveTaskReq {
            source_arn: dlq.queue_arn.clone(),
            destination_arn: Some(src.queue_arn.clone()),
            max_number_of_messages_per_second: None,
        })
        .await
        .unwrap();
    for _ in 0..30 {
        let tasks = engine
            .list_message_move_tasks(&ListMessageMoveTasksReq {
                source_arn: dlq.queue_arn.clone(),
                max_results: None,
            })
            .await
            .unwrap();
        if tasks
            .results
            .first()
            .is_some_and(|t| t.status == "COMPLETED")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let moved = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: src.queue_url.clone(),
            wait_time_seconds: Some(2),
            ..Default::default()
        })
        .await
        .unwrap()
        .messages;
    assert_eq!((moved.len(), moved[0].body.as_str()), (1, "poison-payload"));
    assert_eq!(
        engine
            .cancel_message_move_task(&CancelMessageMoveTaskReq {
                task_handle: mv.task_handle
            })
            .await
            .unwrap()
            .approximate_number_of_messages_moved,
        1
    );
    assert_eq!(
        q_attrs(&engine, &dlq.queue_url)
            .await
            .get("ApproximateNumberOfMessages")
            .map(String::as_str),
        Some("0")
    );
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

    // 1. Standard queue: 120 messages under cap = 2/cell.
    let std_q = make_queue("bounded-std", false, 345_600, clock.now_ms());
    let rt = open_capped(&std_q);
    for i in 0..120 {
        rt.send_message(
            &std_q,
            &SendMessageReq {
                queue_url: std_q.queue_url.clone(),
                message_body: format!("msg-{i}"),
                ..Default::default()
            },
        )
        .unwrap();
    }
    assert!(rt.resident_message_count() <= NUM_CELLS * 2);
    assert_eq!(wheel.lock().active_count(), 0);
    drop(rt);

    let rt2 = open_capped(&std_q);
    assert!(rt2.resident_message_count() <= NUM_CELLS * 2);
    assert_eq!(rt2.approximate_counts().0, 120);
    let mut drained = HashSet::new();
    loop {
        let batch = rt2
            .try_receive(
                &std_q,
                &ReceiveMessageReq {
                    queue_url: std_q.queue_url.clone(),
                    max_number_of_messages: Some(10),
                    visibility_timeout: Some(30),
                    ..Default::default()
                },
            )
            .unwrap();
        if batch.is_empty() {
            break;
        }
        for m in batch {
            drained.insert(m.body);
            rt2.delete_message(&std_q, &m.receipt_handle).unwrap();
        }
    }
    assert_eq!(drained.len(), 120);

    // 2. FIFO queue: 40 messages in one group under cap = 2 preserves exact FIFO order.
    let fifo_q = make_queue("bounded.fifo", true, 345_600, clock.now_ms());
    let fifo_rt = open_capped(&fifo_q);
    for i in 0..40 {
        fifo_rt
            .send_message(
                &fifo_q,
                &SendMessageReq {
                    queue_url: fifo_q.queue_url.clone(),
                    message_body: format!("fifo-{i:03}"),
                    message_group_id: Some("group-alpha".into()),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    assert!(fifo_rt.resident_message_count() <= 2);
    drop(fifo_rt);

    let fifo_rt2 = open_capped(&fifo_q);
    assert!(fifo_rt2.resident_message_count() <= 2);
    let mut got = Vec::new();
    loop {
        let batch = fifo_rt2
            .try_receive(
                &fifo_q,
                &ReceiveMessageReq {
                    queue_url: fifo_q.queue_url.clone(),
                    max_number_of_messages: Some(1),
                    visibility_timeout: Some(30),
                    ..Default::default()
                },
            )
            .unwrap();
        if batch.is_empty() {
            break;
        }
        got.push(batch[0].body.clone());
        fifo_rt2
            .delete_message(&fifo_q, &batch[0].receipt_handle)
            .unwrap();
    }
    assert_eq!(
        got,
        (0..40).map(|i| format!("fifo-{i:03}")).collect::<Vec<_>>()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_message_batch_zero_clone_preserves_large_payloads_partial_errors_and_fifo_dedup() {
    let dir = tempfile::tempdir().unwrap();
    let (_store, eng) = open_harness(&dir, Arc::new(ContentSlab::default()), 60);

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
                    id: "ok-large".into(),
                    message_body: large_body.clone(),
                    delay_seconds: Some(0),
                    message_attributes: attrs.clone(),
                    message_system_attributes: sys_attrs,
                    ..Default::default()
                },
                SendMessageBatchEntry {
                    id: "bad-delay".into(),
                    message_body: "invalid".into(),
                    delay_seconds: Some(901),
                    ..Default::default()
                },
                SendMessageBatchEntry {
                    id: "ok-small".into(),
                    message_body: "small-payload".into(),
                    ..Default::default()
                },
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

    let dup_err = eng
        .send_message_batch(&SendMessageBatchReq {
            queue_url: std_url,
            entries: vec![
                SendMessageBatchEntry {
                    id: "dup".into(),
                    message_body: "a".into(),
                    ..Default::default()
                },
                SendMessageBatchEntry {
                    id: "dup".into(),
                    message_body: "b".into(),
                    ..Default::default()
                },
            ],
        })
        .await
        .unwrap_err();
    assert_eq!(dup_err.code, SqsErrorCode::BatchEntryIdsNotDistinct);

    let fifo_url = create_q(
        &eng,
        "batch-zero-clone.fifo",
        BTreeMap::from([("FifoQueue".into(), "true".into())]),
    )
    .await
    .queue_url;
    let fifo_resp = eng
        .send_message_batch(&SendMessageBatchReq {
            queue_url: fifo_url,
            entries: vec![
                SendMessageBatchEntry {
                    id: "f1".into(),
                    message_body: "first".into(),
                    message_group_id: Some("grp-1".into()),
                    message_deduplication_id: Some("dedup-1".into()),
                    ..Default::default()
                },
                SendMessageBatchEntry {
                    id: "f2-dup".into(),
                    message_body: "first-duplicate".into(),
                    message_group_id: Some("grp-1".into()),
                    message_deduplication_id: Some("dedup-1".into()),
                    ..Default::default()
                },
                SendMessageBatchEntry {
                    id: "f3-missing-group".into(),
                    message_body: "no-group".into(),
                    message_deduplication_id: Some("dedup-3".into()),
                    ..Default::default()
                },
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
    let open_capped = |dir: &tempfile::TempDir, slab: Arc<ContentSlab>| {
        let store = open_store(
            &dir.path().join("sqs-test.img"),
            64 << 20,
            Limits::default(),
        );
        let table = Arc::new(TableEngine::new(Arc::clone(&store), slab.clone()));
        let cfg = SqsConfig {
            max_message_size_cap: cap,
            ..SqsConfig::default()
        };
        open_engine(store, slab, table, cfg)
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

    let cases = [
        (
            "200k-then-100k",
            vec![("e1", 200 * 1024, None), ("e2", 100 * 1024, None)],
            Err(SqsErrorCode::BatchRequestTooLong),
        ),
        (
            "100k-then-200k",
            vec![("e1", 100 * 1024, None), ("e2", 200 * 1024, None)],
            Err(SqsErrorCode::BatchRequestTooLong),
        ),
        (
            "one-byte-over",
            vec![("e1", 200 * 1024, None), ("e2", cap - 200 * 1024 + 1, None)],
            Err(SqsErrorCode::BatchRequestTooLong),
        ),
        (
            "dup-id-precedence",
            vec![("dup", 200 * 1024, None), ("dup", 100 * 1024, None)],
            Err(SqsErrorCode::BatchEntryIdsNotDistinct),
        ),
        (
            "exact-cap",
            vec![("e1", 200 * 1024, None), ("e2", cap - 200 * 1024, None)],
            Ok((2usize, 0usize)),
        ),
        (
            "valid-size-one-invalid-entry",
            vec![("ok", 1024, None), ("bad-delay", 1024, Some(901))],
            Ok((1usize, 1usize)),
        ),
    ];

    for (name, specs, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let slab = Arc::new(ContentSlab::default());
        let eng = open_capped(&dir, slab.clone());
        let url = create_q(&eng, &format!("preflight-{name}"), BTreeMap::new())
            .await
            .queue_url;
        let entries = specs
            .into_iter()
            .map(|(id, len, delay_seconds)| SendMessageBatchEntry {
                id: id.into(),
                message_body: "x".repeat(len),
                delay_seconds,
                ..Default::default()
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
                assert_eq!(err.code, code, "{name}");
                assert_eq!(err.code.http_status(), 400, "{name}");
                assert_eq!(err.code.fault_type(), "Sender", "{name}");
                assert!(err.code.is_sender_fault(), "{name}");
                if code == SqsErrorCode::BatchRequestTooLong {
                    assert_eq!(
                        err.code.aws_code(),
                        "AWS.SimpleQueueService.BatchRequestTooLong",
                        "{name}"
                    );
                }
                assert_eq!(slab.stats().0, 0, "{name}: slab puts");
                assert_empty(&eng, &url).await;
                eng.shutdown().await;
                drop(eng);
                let reopened = open_capped(&dir, slab);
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
                    assert_eq!(resp.failed[0].id, "bad-delay", "{name}");
                    assert!(resp.failed[0].sender_fault, "{name}");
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
async fn list_limits_move_history_and_continuation_gating() {
    use contracts::table::{
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, KeyScalar,
        PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
        TableId, TableKey, TableMetricsSnapshot, TablePort, TransactWriteReq, TransactWriteResp,
        UpdateItemReq, UpdateItemResp,
    };
    use model::time::ManualClock;
    use parking_lot::Mutex;

    struct ControlledPageTable {
        inner: Arc<dyn TablePort>,
        last_limit: Mutex<Option<usize>>,
        query_settled_calls: Mutex<usize>,
        forced_next_key: Mutex<Option<TableKey>>,
    }

    impl TablePort for ControlledPageTable {
        fn put_item(&self, req: &PutItemReq) -> model::Result<PutItemResp> {
            self.inner.put_item(req)
        }
        fn get_item(&self, req: &GetItemReq) -> model::Result<GetItemResp> {
            self.inner.get_item(req)
        }
        fn get_settled_item(&self, req: &GetItemReq) -> model::Result<GetItemResp> {
            self.inner.get_settled_item(req)
        }
        fn update_item(&self, req: &UpdateItemReq) -> model::Result<UpdateItemResp> {
            self.inner.update_item(req)
        }
        fn delete_item(&self, req: &DeleteItemReq) -> model::Result<DeleteItemResp> {
            self.inner.delete_item(req)
        }
        fn query(&self, req: &QueryReq) -> model::Result<QueryResp> {
            self.inner.query(req)
        }
        fn query_settled(&self, req: &QueryReq) -> model::Result<QueryResp> {
            *self.last_limit.lock() = Some(req.limit);
            *self.query_settled_calls.lock() += 1;
            let mut resp = self.inner.query_settled(req)?;
            if let Some(key) = self.forced_next_key.lock().clone() {
                resp.last_evaluated_key = Some(key);
            }
            Ok(resp)
        }
        fn batch_get(&self, req: &BatchGetReq) -> model::Result<BatchGetResp> {
            self.inner.batch_get(req)
        }
        fn batch_write(&self, req: &BatchWriteReq) -> model::Result<BatchWriteResp> {
            self.inner.batch_write(req)
        }
        fn transact_write(&self, req: &TransactWriteReq) -> model::Result<TransactWriteResp> {
            self.inner.transact_write(req)
        }
        fn prepare_transact_item(
            &self,
            req: &PrepareTransactReq,
        ) -> model::Result<PrepareTransactResp> {
            self.inner.prepare_transact_item(req)
        }
        fn commit_transact(&self, req: &CommitTransactReq) -> model::Result<()> {
            self.inner.commit_transact(req)
        }
        fn abort_transact(&self, req: &AbortTransactReq) -> model::Result<()> {
            self.inner.abort_transact(req)
        }
        fn table_metrics(&self, table_id: TableId) -> model::Result<TableMetricsSnapshot> {
            self.inner.table_metrics(table_id)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let store = open_store(
        &dir.path().join("sqs-limits.img"),
        64 << 20,
        Limits::default(),
    );
    let slab = Arc::new(ContentSlab::default());
    let raw_table = Arc::new(TableEngine::new(Arc::clone(&store), slab.clone()));
    let table = Arc::new(ControlledPageTable {
        inner: raw_table.clone(),
        last_limit: Mutex::new(None),
        query_settled_calls: Mutex::new(0),
        forced_next_key: Mutex::new(None),
    });
    let clock = ManualClock::arc(1_000_000);
    let engine = SqsEngine::open_with_clock(
        store,
        slab,
        table.clone(),
        raw_table,
        SqsConfig::default(),
        clock.clone(),
    );

    let dlq = create_q(&engine, "lim-dlq", BTreeMap::new()).await;
    let src_a = create_q(
        &engine,
        "lim-src-a",
        redrive_attrs(&dlq.queue_arn, 1, false),
    )
    .await;
    let src_b = create_q(
        &engine,
        "lim-src-b",
        redrive_attrs(&dlq.queue_arn, 1, false),
    )
    .await;
    let other = create_q(&engine, "other-q", BTreeMap::new()).await;

    // 1. Two persisted move tasks at distinct timestamps for the same DLQ source.
    let wait_completed = |engine: Arc<SqsEngine>, arn: String, handle: String| async move {
        for _ in 0..40 {
            let tasks = engine
                .list_message_move_tasks(&ListMessageMoveTasksReq {
                    source_arn: arn.clone(),
                    max_results: Some(10),
                })
                .await
                .unwrap();
            if tasks.results.iter().any(|t| {
                t.task_handle.as_deref() == Some(handle.as_str()) && t.status == "COMPLETED"
            }) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("move task {handle} did not complete");
    };

    let h1 = engine
        .start_message_move_task(&StartMessageMoveTaskReq {
            source_arn: dlq.queue_arn.clone(),
            destination_arn: Some(src_a.queue_arn.clone()),
            max_number_of_messages_per_second: None,
        })
        .await
        .unwrap()
        .task_handle;
    wait_completed(Arc::clone(&engine), dlq.queue_arn.clone(), h1.clone()).await;

    clock.advance_secs(10);
    let h2 = engine
        .start_message_move_task(&StartMessageMoveTaskReq {
            source_arn: dlq.queue_arn.clone(),
            destination_arn: Some(src_a.queue_arn.clone()),
            max_number_of_messages_per_second: None,
        })
        .await
        .unwrap()
        .task_handle;
    wait_completed(Arc::clone(&engine), dlq.queue_arn.clone(), h2.clone()).await;
    assert!(h2 > h1, "expected newer task handle {h2} > {h1}");

    for (max_results, expected_handles) in [
        (None, vec![h2.as_str()]),
        (Some(1), vec![h2.as_str()]),
        (Some(2), vec![h2.as_str(), h1.as_str()]),
        (Some(10), vec![h2.as_str(), h1.as_str()]),
    ] {
        let resp = engine
            .list_message_move_tasks(&ListMessageMoveTasksReq {
                source_arn: dlq.queue_arn.clone(),
                max_results,
            })
            .await
            .unwrap();
        let got: Vec<&str> = resp
            .results
            .iter()
            .map(|t| t.task_handle.as_deref().unwrap())
            .collect();
        assert_eq!(
            got, expected_handles,
            "move tasks max_results={max_results:?}"
        );
        assert!(
            resp.results
                .iter()
                .all(|t| t.source_arn.starts_with("arn:aws:sqs:")),
            "wire ARN prefix must be preserved"
        );
    }
    for bad in [0, 11] {
        let err = engine
            .list_message_move_tasks(&ListMessageMoveTasksReq {
                source_arn: dlq.queue_arn.clone(),
                max_results: Some(bad),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, SqsErrorCode::InvalidParameterValue, "bad={bad}");
    }

    // 2. ListQueues: real pagination, prefix filter, controlled continuation gate, bounds.
    let p1 = engine
        .list_queues(&ListQueuesReq {
            max_results: Some(1),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(p1.queue_urls.len(), 1);
    let q_tok = p1.next_token.expect("max_results=1 must return NextToken");
    let p2 = engine
        .list_queues(&ListQueuesReq {
            next_token: Some(q_tok),
            max_results: Some(1000),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(p2.queue_urls.len(), 3);
    assert!(p2.next_token.is_none());
    let all_q: HashSet<_> = p1.queue_urls.into_iter().chain(p2.queue_urls).collect();
    assert_eq!(
        all_q,
        HashSet::from([
            dlq.queue_url.clone(),
            src_a.queue_url.clone(),
            src_b.queue_url.clone(),
            other.queue_url.clone(),
        ])
    );
    let pfx = engine
        .list_queues(&ListQueuesReq {
            queue_name_prefix: Some("other".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(pfx.queue_urls, vec![other.queue_url.clone()]);
    assert!(pfx.next_token.is_none());

    *table.forced_next_key.lock() = Some(TableKey {
        pk: KeyScalar::String("root".into()),
        sk: Some(KeyScalar::String("lim-dlq".into())),
    });
    let omitted_q = engine.list_queues(&ListQueuesReq::default()).await.unwrap();
    assert_eq!(*table.last_limit.lock(), Some(1000));
    assert_eq!(omitted_q.queue_urls.len(), 4);
    assert!(
        omitted_q.next_token.is_none(),
        "omitted MaxResults must suppress NextToken"
    );
    let explicit_q = engine
        .list_queues(&ListQueuesReq {
            max_results: Some(1000),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(*table.last_limit.lock(), Some(1000));
    assert_eq!(explicit_q.next_token.as_deref(), Some("lim-dlq"));
    *table.forced_next_key.lock() = None;

    let before_calls = *table.query_settled_calls.lock();
    for bad in [0, 1001] {
        let err = engine
            .list_queues(&ListQueuesReq {
                max_results: Some(bad),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, SqsErrorCode::InvalidParameterValue, "bad={bad}");
    }
    assert_eq!(*table.query_settled_calls.lock(), before_calls);

    // 3. ListDeadLetterSourceQueues: real pagination, controlled continuation gate, bounds, invalid token.
    let d1 = engine
        .list_dead_letter_source_queues(&ListDeadLetterSourceQueuesReq {
            queue_url: dlq.queue_url.clone(),
            max_results: Some(1),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(d1.queue_urls.len(), 1);
    let dlq_tok = d1
        .next_token
        .expect("DLQ max_results=1 must return NextToken");
    let d2 = engine
        .list_dead_letter_source_queues(&ListDeadLetterSourceQueuesReq {
            queue_url: dlq.queue_url.clone(),
            next_token: Some(dlq_tok.clone()),
            max_results: Some(1000),
        })
        .await
        .unwrap();
    assert_eq!(d2.queue_urls.len(), 1);
    assert!(d2.next_token.is_none());
    let all_src: HashSet<_> = d1.queue_urls.into_iter().chain(d2.queue_urls).collect();
    assert_eq!(
        all_src,
        HashSet::from([src_a.queue_url.clone(), src_b.queue_url.clone()])
    );

    let raw_pos = model::hex::decode_vec(&dlq_tok).unwrap();
    *table.forced_next_key.lock() = Some(TableKey {
        pk: KeyScalar::String(dlq.queue_arn.clone()),
        sk: Some(KeyScalar::Binary(raw_pos)),
    });
    let omitted_d = engine
        .list_dead_letter_source_queues(&ListDeadLetterSourceQueuesReq {
            queue_url: dlq.queue_url.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(*table.last_limit.lock(), Some(1000));
    assert_eq!(omitted_d.queue_urls.len(), 2);
    assert!(
        omitted_d.next_token.is_none(),
        "omitted MaxResults must suppress DLQ NextToken"
    );
    let explicit_d = engine
        .list_dead_letter_source_queues(&ListDeadLetterSourceQueuesReq {
            queue_url: dlq.queue_url.clone(),
            max_results: Some(1000),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(*table.last_limit.lock(), Some(1000));
    assert_eq!(explicit_d.next_token.as_deref(), Some(dlq_tok.as_str()));
    *table.forced_next_key.lock() = None;

    let before_calls = *table.query_settled_calls.lock();
    for bad in [0, 1001] {
        let err = engine
            .list_dead_letter_source_queues(&ListDeadLetterSourceQueuesReq {
                queue_url: dlq.queue_url.clone(),
                max_results: Some(bad),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, SqsErrorCode::InvalidParameterValue, "bad={bad}");
    }
    assert_eq!(*table.query_settled_calls.lock(), before_calls);

    for bad_tok in ["", "not-hex"] {
        let err = engine
            .list_dead_letter_source_queues(&ListDeadLetterSourceQueuesReq {
                queue_url: dlq.queue_url.clone(),
                next_token: Some(bad_tok.into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            SqsErrorCode::InvalidParameterValue,
            "bad_tok={bad_tok:?}"
        );
    }

    engine.shutdown().await;
}
