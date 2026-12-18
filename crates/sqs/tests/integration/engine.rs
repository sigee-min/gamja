//! Storage-side integration tests for `crates/sqs`: Standard & FIFO lanes, 5m dedup,
//! `<4KiB` inline vs `>=4KiB` SlabPort spill + Store reopen recovery, Long Polling Notify wakeup,
//! DelaySeconds/VisibilityTimeout timing wheel, MD5 checksums, DLQ redrive & move tasks.

use crate::support::{
    create_store, make_queue as base_make_queue, open_engine_with_table, open_store,
};
use contracts::{
    sqs::{
        AddPermissionReq, CancelMessageMoveTaskReq, CreateQueueReq,
        DeleteMessageReq, GetQueueAttributesReq, GetQueueUrlReq, ListDeadLetterSourceQueuesReq,
        ListMessageMoveTasksReq, ListQueueTagsReq, ListQueuesReq, PurgeQueueReq, ReceiveMessageReq,
        RemovePermissionReq, SendMessageBatchEntry, SendMessageBatchReq, SendMessageReq,
        SetQueueAttributesReq, SqsErrorCode, SqsMessageAttributeValue, SqsPort,
        StartMessageMoveTaskReq, TagQueueReq, UntagQueueReq,
    },
    test_support::ContentSlab,
};
use sqs::{SqsConfig, SqsEngine, extended::PayloadS3Pointer};
use std::{
    collections::BTreeMap,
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
    let engine = open_engine_with_table(
        Arc::clone(&store),
        slab,
        table,
        SqsConfig {
            purge_cooldown_secs,
            ..SqsConfig::default()
        },
    );
    (store, engine)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standard_queue_crud_md5_batch_permissions_tags_and_purge() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(ContentSlab::default());
    let (_store, engine) = open_harness(&dir, slab, 60);

    let created = engine
        .create_queue(&CreateQueueReq {
            queue_name: "orders-q".into(),
            tags: BTreeMap::from([("env".into(), "dev".into())]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(created.queue_arn, "arn:gamja:sqs:us-east-1:root:orders-q");

    let got_url = engine
        .get_queue_url(&GetQueueUrlReq {
            queue_name: "orders-q".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(got_url.queue_url, created.queue_url);

    let listed = engine
        .list_queues(&ListQueuesReq {
            queue_name_prefix: Some("orders".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(listed.queue_urls, vec![created.queue_url.clone()]);

    // Tagging + Permissions
    engine
        .tag_queue(&TagQueueReq {
            queue_url: created.queue_url.clone(),
            tags: BTreeMap::from([("team".into(), "core".into())]),
        })
        .await
        .unwrap();
    engine
        .untag_queue(&UntagQueueReq {
            queue_url: created.queue_url.clone(),
            tag_keys: vec!["env".into()],
        })
        .await
        .unwrap();
    let tags = engine
        .list_queue_tags(&ListQueueTagsReq {
            queue_url: created.queue_url.clone(),
        })
        .await
        .unwrap();
    assert_eq!(tags.tags, BTreeMap::from([("team".into(), "core".into())]));

    engine
        .add_permission(&AddPermissionReq {
            queue_url: created.queue_url.clone(),
            label: "allow-send".into(),
            aws_account_ids: vec!["111122223333".into()],
            actions: vec!["SendMessage".into()],
        })
        .await
        .unwrap();
    let authz = engine
        .get_queue_authz_info(&created.queue_url)
        .await
        .unwrap();
    assert!(authz.policy_json.as_deref().unwrap().contains("allow-send"));
    engine
        .remove_permission(&RemovePermissionReq {
            queue_url: created.queue_url.clone(),
            label: "allow-send".into(),
        })
        .await
        .unwrap();
    let authz2 = engine
        .get_queue_authz_info(&created.queue_url)
        .await
        .unwrap();
    assert!(authz2.policy_json.is_none());

    // Exact MD5 check (`"hello"` = 5d41402abc4b2a76b9719d911017c592) + message attributes MD5
    let mut attrs = BTreeMap::new();
    attrs.insert(
        "k1".into(),
        SqsMessageAttributeValue {
            data_type: "String".into(),
            string_value: Some("v1".into()),
            ..Default::default()
        },
    );
    let sent = engine
        .send_message(&SendMessageReq {
            queue_url: created.queue_url.clone(),
            message_body: "hello".into(),
            message_attributes: attrs,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sent.md5_of_message_body, "5d41402abc4b2a76b9719d911017c592");
    assert!(sent.md5_of_message_attributes.is_some());

    // Batch send & receive & purge cooldown
    let batch = engine
        .send_message_batch(&SendMessageBatchReq {
            queue_url: created.queue_url.clone(),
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

    let rec = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: created.queue_url.clone(),
            max_number_of_messages: Some(10),
            attribute_names: vec!["All".into()],
            message_attribute_names: vec!["All".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rec.messages.len(), 3);
    assert_eq!(
        rec.messages[0].md5_of_message_attributes,
        sent.md5_of_message_attributes
    );

    engine
        .purge_queue(&PurgeQueueReq {
            queue_url: created.queue_url.clone(),
        })
        .await
        .unwrap();
    let err = engine
        .purge_queue(&PurgeQueueReq {
            queue_url: created.queue_url.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, SqsErrorCode::PurgeQueueInProgress);
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slab_spill_over_4kib_extended_pointer_and_store_reopen_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(ContentSlab::default());
    let url = {
        let (_store, engine) = open_harness(&dir, slab.clone(), 0);
        let q = engine
            .create_queue(&CreateQueueReq {
                queue_name: "spill-q".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let big_body = "X".repeat(16 * 1024);
        engine
            .send_message(&SendMessageReq {
                queue_url: q.queue_url.clone(),
                message_body: big_body.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        let (puts, _, _, live) = slab.stats();
        assert_eq!(puts, 1);
        assert_eq!(live, 1);

        let ptr_json = PayloadS3Pointer::new("s3-ext-bucket", "large/payload.json")
            .to_message_body()
            .unwrap();
        engine
            .send_message(&SendMessageReq {
                queue_url: q.queue_url.clone(),
                message_body: ptr_json.clone(),
                ..Default::default()
            })
            .await
            .unwrap();

        engine.shutdown().await;
        q.queue_url
    };

    // Reopen Store + SqsEngine on the same backing image & shared slab backend
    let (_store2, engine2) = open_harness(&dir, slab.clone(), 0);
    let rec = engine2
        .receive_message(&ReceiveMessageReq {
            queue_url: url.clone(),
            max_number_of_messages: Some(10),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rec.messages.len(), 2);
    assert!(rec.messages.iter().any(|m| m.body.len() == 16 * 1024));
    assert!(
        rec.messages
            .iter()
            .any(|m| m.body.contains("PayloadS3Pointer") && m.body.contains("s3-ext-bucket"))
    );
    for m in rec.messages {
        engine2
            .delete_message(&DeleteMessageReq {
                queue_url: url.clone(),
                receipt_handle: m.receipt_handle,
            })
            .await
            .unwrap();
    }
    let (_, _, releases, live_after) = slab.stats();
    assert_eq!(releases, 1);
    assert_eq!(live_after, 0);
    engine2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fifo_per_group_parallel_ordered_lanes_and_5m_dedup() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(ContentSlab::default());
    let (_store, engine) = open_harness(&dir, slab, 0);

    let q = engine
        .create_queue(&CreateQueueReq {
            queue_name: "orders.fifo".into(),
            attributes: BTreeMap::from([
                ("FifoQueue".into(), "true".into()),
                ("ContentBasedDeduplication".into(), "true".into()),
            ]),
            ..Default::default()
        })
        .await
        .unwrap();

    let s1 = engine
        .send_message(&SendMessageReq {
            queue_url: q.queue_url.clone(),
            message_body: "g1-first".into(),
            message_group_id: Some("g1".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    // ContentBasedDeduplication returns exact original MessageId + SequenceNumber
    let dup = engine
        .send_message(&SendMessageReq {
            queue_url: q.queue_url.clone(),
            message_body: "g1-first".into(),
            message_group_id: Some("g1".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(s1.message_id, dup.message_id);
    assert_eq!(s1.sequence_number, dup.sequence_number);

    let s2 = engine
        .send_message(&SendMessageReq {
            queue_url: q.queue_url.clone(),
            message_body: "g1-second".into(),
            message_group_id: Some("g1".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let s3 = engine
        .send_message(&SendMessageReq {
            queue_url: q.queue_url.clone(),
            message_body: "g2-first".into(),
            message_group_id: Some("g2".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(s2.sequence_number > s1.sequence_number);
    assert!(s3.sequence_number > s2.sequence_number);
    assert_eq!(s1.sequence_number.as_ref().unwrap().len(), 20);

    // Pop 1 message from g1; g1-second is head-of-line blocked while g2-first runs in parallel!
    let r1 = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: q.queue_url.clone(),
            max_number_of_messages: Some(1),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(r1.messages[0].body, "g1-first");

    let r2 = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: q.queue_url.clone(),
            max_number_of_messages: Some(10),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(r2.messages.len(), 1);
    assert_eq!(r2.messages[0].body, "g2-first");

    // Delete g1-first -> unblocks g1-second
    engine
        .delete_message(&DeleteMessageReq {
            queue_url: q.queue_url.clone(),
            receipt_handle: r1.messages[0].receipt_handle.clone(),
        })
        .await
        .unwrap();
    let r3 = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: q.queue_url.clone(),
            max_number_of_messages: Some(10),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(r3.messages.len(), 1);
    assert_eq!(r3.messages[0].body, "g1-second");
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dlq_redrive_and_start_message_move_task_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(ContentSlab::default());
    let (_store, engine) = open_harness(&dir, slab, 0);

    let dlq = engine
        .create_queue(&CreateQueueReq {
            queue_name: "work-dlq".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let src = engine
        .create_queue(&CreateQueueReq {
            queue_name: "work-src".into(),
            attributes: BTreeMap::from([(
                "RedrivePolicy".into(),
                serde_json::json!({
                    "deadLetterTargetArn": dlq.queue_arn,
                    "maxReceiveCount": 1
                })
                .to_string(),
            )]),
            ..Default::default()
        })
        .await
        .unwrap();

    let sources = engine
        .list_dead_letter_source_queues(&ListDeadLetterSourceQueuesReq {
            queue_url: dlq.queue_url.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sources.queue_urls, vec![src.queue_url.clone()]);

    engine
        .send_message(&SendMessageReq {
            queue_url: src.queue_url.clone(),
            message_body: "poison-payload".into(),
            ..Default::default()
        })
        .await
        .unwrap();

    // Receive once with VisibilityTimeout=1; when visibility expires, maxReceiveCount=1 moves it to DLQ!
    let rec = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: src.queue_url.clone(),
            visibility_timeout: Some(1),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rec.messages.len(), 1);

    let dlq_msg = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: dlq.queue_url.clone(),
            wait_time_seconds: Some(3),
            visibility_timeout: Some(0),
            attribute_names: vec!["All".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(dlq_msg.messages.len(), 1);
    assert_eq!(dlq_msg.messages[0].body, "poison-payload");
    assert_eq!(
        dlq_msg.messages[0]
            .attributes
            .get("DeadLetterSourceArn")
            .map(String::as_str),
        Some("arn:aws:sqs:us-east-1:000000000000:work-src")
    );

    // StartMessageMoveTask back into src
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
        .unwrap();
    assert_eq!(moved.messages.len(), 1);
    assert_eq!(moved.messages[0].body, "poison-payload");

    let cancel_after = engine
        .cancel_message_move_task(&CancelMessageMoveTaskReq {
            task_handle: mv.task_handle,
        })
        .await
        .unwrap();
    assert_eq!(cancel_after.approximate_number_of_messages_moved, 1);

    let attrs = engine
        .get_queue_attributes(&GetQueueAttributesReq {
            queue_url: dlq.queue_url.clone(),
            attribute_names: vec!["ApproximateNumberOfMessages".into()],
        })
        .await
        .unwrap();
    assert_eq!(
        attrs
            .attributes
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

/// Queues persist and resolve by canonical `arn:gamja:sqs:` ARNs, accept every AWS/Gamja
/// partition and `000000000000`/`root` account spelling on input, and render `arn:aws:sqs:` on the wire.

#[tokio::test]
async fn bounded_working_set_cold_open_demand_paging_and_fifo_order() {
    use sqs::cell::{NUM_CELLS, QueueRuntime, store::CellDurableStore, wheel::TimingWheel};

    let dir = tempfile::tempdir().unwrap();
    let store = create_store(dir.path(), "sqs-bounded.img", 64);
    let slab = Arc::new(ContentSlab::default());
    let clock: Arc<dyn model::time::Clock> = Arc::new(model::time::SystemClock);

    let make_queue = |name: &str, fifo: bool| {
        let mut q = base_make_queue(name, fifo, 345_600, clock.now_ms());
        q.content_based_dedup = fifo;
        q
    };

    // 1. Standard queue with 120 messages and resident cap = 2 per cell (max 32 resident).
    let std_queue = make_queue("bounded-std", false);
    let wheel = Arc::new(parking_lot::Mutex::new(TimingWheel::new(clock.now_ms())));
    let wake = Arc::new(tokio::sync::Notify::new());
    let durable = CellDurableStore::new(Arc::clone(&store), slab.clone());
    let rt = QueueRuntime::open_with_resident_cap(
        &std_queue,
        durable,
        Arc::clone(&wheel),
        Arc::clone(&wake),
        Arc::clone(&clock),
        2,
    )
    .unwrap();
    for i in 0..120 {
        rt.send_message(
            &std_queue,
            &SendMessageReq {
                queue_url: std_queue.queue_url.clone(),
                message_body: format!("msg-{i}"),
                ..Default::default()
            },
        )
        .unwrap();
    }
    assert!(
        rt.resident_message_count() <= NUM_CELLS * 2,
        "resident index must stay bounded during send backlog: {}",
        rt.resident_message_count()
    );
    assert_eq!(
        wheel.lock().active_count(),
        0,
        "no per-message retention timers may be scheduled in the timing wheel"
    );
    drop(rt);

    // Cold-open with cap = 2 per cell and verify resident bound + full demand-paged drain.
    let durable2 = CellDurableStore::new(Arc::clone(&store), slab.clone());
    let rt2 = QueueRuntime::open_with_resident_cap(
        &std_queue,
        durable2,
        Arc::clone(&wheel),
        Arc::clone(&wake),
        Arc::clone(&clock),
        2,
    )
    .unwrap();
    assert!(
        rt2.resident_message_count() <= NUM_CELLS * 2,
        "cold open must bound resident index: {}",
        rt2.resident_message_count()
    );
    assert_eq!(rt2.approximate_counts().0, 120);
    let mut drained = std::collections::HashSet::new();
    loop {
        let batch = rt2
            .try_receive(
                &std_queue,
                &ReceiveMessageReq {
                    queue_url: std_queue.queue_url.clone(),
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
            rt2.delete_message(&std_queue, &m.receipt_handle).unwrap();
        }
    }
    assert_eq!(drained.len(), 120);

    // 2. FIFO queue with 40 messages in one group under cap = 2 preserves exact FIFO order.
    let fifo_queue = make_queue("bounded.fifo", true);
    let durable3 = CellDurableStore::new(Arc::clone(&store), slab.clone());
    let fifo_rt = QueueRuntime::open_with_resident_cap(
        &fifo_queue,
        durable3,
        Arc::clone(&wheel),
        Arc::clone(&wake),
        Arc::clone(&clock),
        2,
    )
    .unwrap();
    for i in 0..40 {
        fifo_rt
            .send_message(
                &fifo_queue,
                &SendMessageReq {
                    queue_url: fifo_queue.queue_url.clone(),
                    message_body: format!("fifo-{i:03}"),
                    message_group_id: Some("group-alpha".into()),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    assert!(fifo_rt.resident_message_count() <= 2);
    drop(fifo_rt);

    let durable4 = CellDurableStore::new(Arc::clone(&store), slab);
    let fifo_rt2 = QueueRuntime::open_with_resident_cap(
        &fifo_queue,
        durable4,
        Arc::clone(&wheel),
        Arc::clone(&wake),
        Arc::clone(&clock),
        2,
    )
    .unwrap();
    assert!(fifo_rt2.resident_message_count() <= 2);
    let mut received_order = Vec::new();
    loop {
        let batch = fifo_rt2
            .try_receive(
                &fifo_queue,
                &ReceiveMessageReq {
                    queue_url: fifo_queue.queue_url.clone(),
                    max_number_of_messages: Some(1),
                    visibility_timeout: Some(30),
                    ..Default::default()
                },
            )
            .unwrap();
        if batch.is_empty() {
            break;
        }
        let m = &batch[0];
        received_order.push(m.body.clone());
        fifo_rt2
            .delete_message(&fifo_queue, &m.receipt_handle)
            .unwrap();
    }
    let expected: Vec<String> = (0..40).map(|i| format!("fifo-{i:03}")).collect();
    assert_eq!(received_order, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_message_batch_zero_clone_preserves_large_payloads_partial_errors_and_fifo_dedup() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(ContentSlab::default());
    let (_store, eng) = open_harness(&dir, slab, 60);

    // 1. Standard queue: large payloads + message/system attributes + partial per-entry failure.
    let std_q = eng
        .create_queue(&CreateQueueReq {
            queue_name: "batch-zero-clone-std".into(),
            ..Default::default()
        })
        .await
        .unwrap();

    let large_body = "x".repeat(48 * 1024);
    let mut attrs = BTreeMap::new();
    attrs.insert(
        "trace-id".into(),
        SqsMessageAttributeValue {
            data_type: "String".into(),
            string_value: Some("tr-674".into()),
            ..Default::default()
        },
    );
    let mut sys_attrs = BTreeMap::new();
    sys_attrs.insert(
        "AWSTraceHeader".into(),
        SqsMessageAttributeValue {
            data_type: "String".into(),
            string_value: Some("Root=1-674-abc".into()),
            ..Default::default()
        },
    );

    let batch_resp = eng
        .send_message_batch(&SendMessageBatchReq {
            queue_url: std_q.queue_url.clone(),
            entries: vec![
                SendMessageBatchEntry {
                    id: "ok-large".into(),
                    message_body: large_body.clone(),
                    delay_seconds: Some(0),
                    message_attributes: attrs.clone(),
                    message_system_attributes: sys_attrs.clone(),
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

    assert_eq!(batch_resp.successful.len(), 2);
    assert_eq!(batch_resp.failed.len(), 1);
    assert_eq!(batch_resp.failed[0].id, "bad-delay");
    assert!(batch_resp.failed[0].sender_fault);
    let large_ok = batch_resp
        .successful
        .iter()
        .find(|e| e.id == "ok-large")
        .expect("ok-large entry");
    assert!(large_ok.md5_of_message_attributes.is_some());
    assert!(large_ok.md5_of_message_system_attributes.is_some());

    let mut received = Vec::new();
    for _ in 0..4 {
        let r = eng
            .receive_message(&ReceiveMessageReq {
                queue_url: std_q.queue_url.clone(),
                max_number_of_messages: Some(10),
                message_attribute_names: vec!["All".into()],
                ..Default::default()
            })
            .await
            .unwrap();
        if r.messages.is_empty() {
            break;
        }
        received.extend(r.messages);
    }
    assert_eq!(received.len(), 2);
    let large_msg = received
        .iter()
        .find(|m| m.message_id == large_ok.message_id)
        .expect("received large message");
    assert_eq!(large_msg.body, large_body);
    assert_eq!(large_msg.message_attributes, attrs);

    // 2. Duplicate batch entry IDs must still fail closed with BatchEntryIdsNotDistinct.
    let dup_id_err = eng
        .send_message_batch(&SendMessageBatchReq {
            queue_url: std_q.queue_url.clone(),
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
    assert_eq!(dup_id_err.code, SqsErrorCode::BatchEntryIdsNotDistinct);

    // 3. FIFO queue: deduplication + missing MessageGroupId partial failure.
    let mut fifo_attrs = BTreeMap::new();
    fifo_attrs.insert("FifoQueue".into(), "true".into());
    let fifo_q = eng
        .create_queue(&CreateQueueReq {
            queue_name: "batch-zero-clone.fifo".into(),
            attributes: fifo_attrs,
            ..Default::default()
        })
        .await
        .unwrap();

    let fifo_resp = eng
        .send_message_batch(&SendMessageBatchReq {
            queue_url: fifo_q.queue_url.clone(),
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

    assert_eq!(fifo_resp.successful.len(), 2);
    assert_eq!(fifo_resp.failed.len(), 1);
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

