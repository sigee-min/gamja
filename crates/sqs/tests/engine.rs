#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Storage-side integration tests for `crates/sqs`: Standard & FIFO lanes, 5m dedup,
//! `<4KiB` inline vs `>=4KiB` SlabPort spill + Store reopen recovery, Long Polling Notify wakeup,
//! DelaySeconds/VisibilityTimeout timing wheel, MD5 checksums, DLQ redrive & move tasks.

use bytes::Bytes;
use contracts::{
    slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabPort},
    sqs::{
        AddPermissionReq, CancelMessageMoveTaskReq, ChangeMessageVisibilityReq, CreateQueueReq,
        DeleteMessageReq, GetQueueAttributesReq, GetQueueUrlReq, ListDeadLetterSourceQueuesReq,
        ListMessageMoveTasksReq, ListQueueTagsReq, ListQueuesReq, PurgeQueueReq, ReceiveMessageReq,
        RemovePermissionReq, SendMessageBatchEntry, SendMessageBatchReq, SendMessageReq,
        SetQueueAttributesReq, SqsErrorCode, SqsMessageAttributeValue, SqsPort,
        StartMessageMoveTaskReq, TagQueueReq, UntagQueueReq,
    },
    table::{
        AttributeType, AttributeValue, EnsurePlatformTableSpec, GlobalSecondaryIndex, KeyAttribute,
        KeySchema, PlatformService, PlatformTableEnsurePort, Projection, PutItemReq, ReturnValues,
        TableId, TablePort,
    },
};
use model::{Error, Result, cdc::Sketch};
use parking_lot::Mutex;
use sqs::{SqsConfig, SqsEngine, extended::PayloadS3Pointer};
use std::{
    collections::{BTreeMap, HashMap},
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

#[derive(Default)]
struct SlabState {
    blobs: HashMap<[u8; 32], (usize, Bytes)>,
    applied_tokens: std::collections::HashSet<[u8; 32]>,
    puts: usize,
    pins: usize,
    releases: usize,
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

    fn stats(&self) -> (usize, usize, usize, usize) {
        let g = self.state.lock();
        (g.puts, g.pins, g.releases, g.blobs.len())
    }
}

impl SlabPort for TestSlab {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        let cid = ContentId::from_bytes(raw);
        let mut g = self.state.lock();
        g.puts += 1;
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
        g.pins += 1;
        if let Some((rc, _)) = g.blobs.get_mut(&ptr.content_id.0) {
            *rc += 1;
            Ok(*ptr)
        } else {
            Err(Error::NotFound)
        }
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        let g = self.state.lock();
        g.blobs
            .get(&ptr.content_id.0)
            .map(|(_, b)| b.clone())
            .ok_or(Error::NotFound)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        ptrs.iter().map(|p| self.get(p)).collect()
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        let mut g = self.state.lock();
        g.releases += 1;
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
            if g.applied_tokens.insert(token) {
                g.releases += 1;
                if let Some((rc, _)) = g.blobs.get_mut(&ptr.content_id.0) {
                    if *rc <= 1 {
                        g.blobs.remove(&ptr.content_id.0);
                    } else {
                        *rc -= 1;
                    }
                }
            }
        }
        Ok(())
    }

    fn compact(&self) -> Result<CompactReport> {
        Ok(CompactReport::default())
    }
}

fn open_harness(
    dir: &tempfile::TempDir,
    slab: Arc<TestSlab>,
    purge_cooldown_secs: u64,
) -> (Arc<Store>, Arc<SqsEngine>) {
    let img = dir.path().join("sqs-test.img");
    let store = if img.exists() {
        Arc::new(Store::new(Group::open(&[img]).unwrap(), Limits::default()).unwrap())
    } else {
        Arc::new(
            Store::new(
                Group::create_image(img, 64 << 20).unwrap(),
                Limits::default(),
            )
            .unwrap(),
        )
    };
    let table = Arc::new(TableEngine::new(
        Arc::clone(&store),
        slab.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    ));
    let ensure: Arc<dyn PlatformTableEnsurePort> = table.clone();
    let table_port: Arc<dyn TablePort> = table;
    let engine = SqsEngine::open(
        Arc::clone(&store),
        slab,
        table_port,
        ensure,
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
    let slab = TestSlab::new();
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
    let slab = TestSlab::new();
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
    let slab = TestSlab::new();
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
async fn reactive_long_polling_notify_and_visibility_wheel_wakeup() {
    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
    let (_store, engine) = open_harness(&dir, slab, 0);

    let q = engine
        .create_queue(&CreateQueueReq {
            queue_name: "lp-q".into(),
            ..Default::default()
        })
        .await
        .unwrap();

    let engine_bg = Arc::clone(&engine);
    let q_url = q.queue_url.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        engine_bg
            .send_message(&SendMessageReq {
                queue_url: q_url,
                message_body: "instant-wake".into(),
                ..Default::default()
            })
            .await
            .unwrap();
    });

    let start = Instant::now();
    let rec = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: q.queue_url.clone(),
            wait_time_seconds: Some(5),
            visibility_timeout: Some(1),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rec.messages.len(), 1);
    assert_eq!(rec.messages[0].body, "instant-wake");
    assert!(start.elapsed() < Duration::from_secs(2));

    // Explicit visibility extension -> reset to 0 wakes immediately
    engine
        .change_message_visibility(&ChangeMessageVisibilityReq {
            execution: None,
            queue_url: q.queue_url.clone(),
            receipt_handle: rec.messages[0].receipt_handle.clone(),
            visibility_timeout: 0,
        })
        .await
        .unwrap();
    let rec2 = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: q.queue_url.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rec2.messages.len(), 1);
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dlq_redrive_and_start_message_move_task_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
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
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queue_arns_store_canonical_gamja_accept_both_partitions_and_render_aws_wire() {
    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
    let (_store, table, engines) = open_shared_engines(&dir, slab, 1);
    let engine = &engines[0];

    let dlq = engine
        .create_queue(&CreateQueueReq {
            queue_name: "arn-dlq".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(dlq.queue_arn, "arn:gamja:sqs:us-east-1:root:arn-dlq");
    let attrs = engine
        .get_queue_attributes(&GetQueueAttributesReq {
            queue_url: dlq.queue_url.clone(),
            attribute_names: vec!["QueueArn".into()],
        })
        .await
        .unwrap();
    assert_eq!(
        attrs.attributes.get("QueueArn").map(String::as_str),
        Some("arn:aws:sqs:us-east-1:000000000000:arn-dlq")
    );

    let spellings = [
        "arn:aws:sqs:us-east-1:000000000000:arn-dlq",
        "arn:aws:sqs:us-east-1:root:arn-dlq",
        "arn:gamja:sqs:us-east-1:000000000000:arn-dlq",
        "arn:gamja:sqs:us-east-1:root:arn-dlq",
    ];
    let mut src_urls = Vec::new();
    for (i, target) in spellings.iter().enumerate() {
        let src = engine
            .create_queue(&CreateQueueReq {
                queue_name: format!("arn-src-{i}"),
                attributes: BTreeMap::from([(
                    "RedrivePolicy".into(),
                    serde_json::json!({ "deadLetterTargetArn": target, "maxReceiveCount": 1 })
                        .to_string(),
                )]),
                ..Default::default()
            })
            .await
            .unwrap();
        let attributes = engine
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: src.queue_url.clone(),
                attribute_names: vec!["RedrivePolicy".into()],
            })
            .await
            .unwrap();
        let wire: serde_json::Value =
            serde_json::from_str(&attributes.attributes["RedrivePolicy"]).unwrap();
        assert_eq!(wire["deadLetterTargetArn"], spellings[0]);
        assert_eq!(wire["maxReceiveCount"], 1);
        let stored = read_queue_catalog_row(&table, &format!("arn-src-{i}"));
        assert_eq!(
            stored["dlq_target_arn"],
            AttributeValue::S(dlq.queue_arn.clone())
        );
        let AttributeValue::S(raw) = &stored["redrive_policy"] else {
            panic!("stored policy must be JSON")
        };
        let persisted: serde_json::Value = serde_json::from_str(raw).unwrap();
        assert_eq!(persisted["deadLetterTargetArn"], dlq.queue_arn);
        src_urls.push(src.queue_url);
    }
    // Every spelling resolves to the single canonical `dlq_target_arn` index key.
    let sources = engine
        .list_dead_letter_source_queues(&ListDeadLetterSourceQueuesReq {
            queue_url: dlq.queue_url.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut got = sources.queue_urls;
    got.sort();
    src_urls.sort();
    assert_eq!(got, src_urls);

    // Both partitions persist the same ARN and render the AWS wire spelling.
    for source in [
        "arn:aws:sqs:us-east-1:000000000000:arn-src-0",
        "arn:gamja:sqs:us-east-1:root:arn-src-0",
    ] {
        engine.set_queue_attributes(&SetQueueAttributesReq {
            queue_url: dlq.queue_url.clone(),
            attributes: BTreeMap::from([(
                "RedriveAllowPolicy".into(),
                serde_json::json!({"redrivePermission": "byQueue", "sourceQueueArns": [source]}).to_string(),
            )]),
        }).await.unwrap();
        let stored = read_queue_catalog_row(&table, "arn-dlq");
        let AttributeValue::S(raw) = &stored["redrive_allow_policy"] else {
            panic!("stored allow policy must be JSON")
        };
        let persisted: serde_json::Value = serde_json::from_str(raw).unwrap();
        assert_eq!(
            persisted["sourceQueueArns"][0],
            "arn:gamja:sqs:us-east-1:root:arn-src-0"
        );
        let attrs = engine
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: dlq.queue_url.clone(),
                attribute_names: vec!["RedriveAllowPolicy".into()],
            })
            .await
            .unwrap();
        let wire: serde_json::Value =
            serde_json::from_str(&attrs.attributes["RedriveAllowPolicy"]).unwrap();
        assert_eq!(
            wire["sourceQueueArns"][0],
            "arn:aws:sqs:us-east-1:000000000000:arn-src-0"
        );
    }
    // Malformed partitions and non-SQS ARNs fail closed.
    for bad in [
        "arn:other:sqs:us-east-1:root:arn-dlq",
        "arn:gamja:sns:us-east-1:root:arn-dlq",
    ] {
        assert!(
            engine
                .set_queue_attributes(&SetQueueAttributesReq {
                    queue_url: src_urls[0].clone(),
                    attributes: BTreeMap::from([(
                        "RedrivePolicy".into(),
                        serde_json::json!({ "deadLetterTargetArn": bad, "maxReceiveCount": 1 })
                            .to_string(),
                    )]),
                })
                .await
                .is_err(),
            "{bad}"
        );
    }

    engine
        .send_message(&SendMessageReq {
            queue_url: src_urls[0].clone(),
            message_body: "poison".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let first = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: src_urls[0].clone(),
            visibility_timeout: Some(1),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(first.messages.len(), 1);
    let redriven = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: dlq.queue_url.clone(),
            wait_time_seconds: Some(3),
            visibility_timeout: Some(0),
            attribute_names: vec!["All".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(redriven.messages.len(), 1);
    assert_eq!(
        redriven.messages[0]
            .attributes
            .get("DeadLetterSourceArn")
            .map(String::as_str),
        Some("arn:aws:sqs:us-east-1:000000000000:arn-src-0")
    );

    engine.shutdown().await;
}

fn read_queue_catalog_row(table: &TableEngine, queue_name: &str) -> contracts::table::Item {
    use contracts::table::{
        GetItemReq, KeyScalar, TableKey, TableName, platform_specs::SQS_QUEUES_TABLE,
    };
    let id = table
        .get_table_schema_by_name(&TableName::parse(SQS_QUEUES_TABLE).unwrap())
        .unwrap()
        .id;
    table
        .get_item(&GetItemReq {
            table_id: id,
            key: TableKey {
                pk: KeyScalar::String("root".into()),
                sk: Some(KeyScalar::String(queue_name.into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .unwrap()
        .item
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_queues_composite_key_prefix_pagination_and_tenant_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
    let (_store, engine) = open_harness(&dir, slab, 60);

    for (ns, name) in [
        ("tenant-a", "alpha-1"),
        ("tenant-a", "alpha-2"),
        ("tenant-a", "alpha-3"),
        ("tenant-a", "beta-1"),
        ("tenant-b", "alpha-9"),
    ] {
        engine
            .create_queue(&CreateQueueReq {
                namespace: ns.into(),
                queue_name: name.into(),
                ..Default::default()
            })
            .await
            .unwrap();
    }

    // Tenant-a prefix query with pagination (`max_results = 2`).
    let p1 = engine
        .list_queues(&ListQueuesReq {
            namespace: "tenant-a".into(),
            queue_name_prefix: Some("alpha-".into()),
            max_results: Some(2),
            next_token: None,
        })
        .await
        .unwrap();
    assert_eq!(p1.queue_urls.len(), 2);
    assert!(p1.queue_urls[0].ends_with("/tenant-a/alpha-1"));
    assert!(p1.queue_urls[1].ends_with("/tenant-a/alpha-2"));
    assert!(p1.next_token.is_some());

    let p2 = engine
        .list_queues(&ListQueuesReq {
            namespace: "tenant-a".into(),
            queue_name_prefix: Some("alpha-".into()),
            max_results: Some(2),
            next_token: p1.next_token,
        })
        .await
        .unwrap();
    assert_eq!(p2.queue_urls.len(), 1);
    assert!(p2.queue_urls[0].ends_with("/tenant-a/alpha-3"));
    assert!(p2.next_token.is_none());

    // Tenant-b sees only its own queues.
    let tb = engine
        .list_queues(&ListQueuesReq {
            namespace: "tenant-b".into(),
            queue_name_prefix: None,
            max_results: None,
            next_token: None,
        })
        .await
        .unwrap();
    assert_eq!(tb.queue_urls.len(), 1);
    assert!(tb.queue_urls[0].ends_with("/tenant-b/alpha-9"));

    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_from_pre_pr460_sqs_tables_preserves_queues_dlq_and_move_tasks() {
    check_legacy_sqs_upgrade(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_from_pre_arn_sqs_tables_preserves_queues_dlq_and_move_tasks() {
    check_legacy_sqs_upgrade(true).await;
}

async fn check_legacy_sqs_upgrade(composite: bool) {
    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
    // Real pre-upgrade rows use AWS ARN keys.
    let dlq_arn = "arn:aws:sqs:us-east-1:root:orders-dlq";
    let dlq_wire_arn = "arn:aws:sqs:us-east-1:000000000000:orders-dlq";
    let dlq_url = "http://sqs.local/000000000000/orders-dlq";
    let src_url = "http://sqs.local/000000000000/orders-src";
    let t2_url = "http://sqs.local/tenant-b/events.fifo";

    // Seed pre-PR #460 schemas (`_gamja.sqs.queues` keyed by `pk`; `_gamja.sqs.move_tasks`
    // keyed by `(source_arn, task_id)`) and persisted records on disk.
    {
        let img = dir.path().join("sqs-test.img");
        let store = Arc::new(
            Store::new(
                Group::create_image(img, 64 << 20).unwrap(),
                Limits::default(),
            )
            .unwrap(),
        );
        let table = TableEngine::new(
            Arc::clone(&store),
            slab.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );

        let mut legacy_queues = EnsurePlatformTableSpec {
            name: contracts::table::platform_specs::SQS_QUEUES_TABLE.to_owned(),
            service: PlatformService::Sqs,
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".to_owned(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: vec![
                GlobalSecondaryIndex {
                    name: "by_arn".to_owned(),
                    key_schema: KeySchema {
                        partition_key: KeyAttribute {
                            name: "queue_arn".to_owned(),
                            kind: AttributeType::String,
                        },
                        sort_key: None,
                    },
                    projection: Projection::All,
                },
                GlobalSecondaryIndex {
                    name: "by_dlq_target".to_owned(),
                    key_schema: KeySchema {
                        partition_key: KeyAttribute {
                            name: "dlq_target_arn".to_owned(),
                            kind: AttributeType::String,
                        },
                        sort_key: Some(KeyAttribute {
                            name: "pk".to_owned(),
                            kind: AttributeType::String,
                        }),
                    },
                    projection: Projection::All,
                },
            ],
            ttl: None,
        }
        .to_table_schema(TableId(1), 100)
        .unwrap();

        let mut legacy_move_tasks = EnsurePlatformTableSpec {
            name: contracts::table::platform_specs::SQS_MOVE_TASKS_TABLE.to_owned(),
            service: PlatformService::Sqs,
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "source_arn".to_owned(),
                    kind: AttributeType::String,
                },
                sort_key: Some(KeyAttribute {
                    name: "task_id".to_owned(),
                    kind: AttributeType::String,
                }),
            },
            lsis: Vec::new(),
            gsis: vec![GlobalSecondaryIndex {
                name: "by_handle".to_owned(),
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "task_handle".to_owned(),
                        kind: AttributeType::String,
                    },
                    sort_key: None,
                },
                projection: Projection::All,
            }],
            ttl: None,
        }
        .to_table_schema(TableId(2), 101)
        .unwrap();

        if composite {
            let specs = contracts::table::platform_specs::sqs_platform_table_specs();
            legacy_queues.key_schema = specs[0].key_schema.clone();
            legacy_move_tasks.key_schema = specs[1].key_schema.clone();
        }
        table.create_table(&legacy_queues).unwrap();
        table.create_table(&legacy_move_tasks).unwrap();

        let redrive_json =
            format!("{{\"deadLetterTargetArn\":\"{dlq_arn}\",\"maxReceiveCount\":1}}");
        for item in [
            BTreeMap::from([
                ("pk".into(), AttributeValue::S("root/orders-dlq".into())),
                ("namespace".into(), AttributeValue::S("root".into())),
                ("queue_name".into(), AttributeValue::S("orders-dlq".into())),
                ("queue_arn".into(), AttributeValue::S(dlq_arn.into())),
                ("queue_url".into(), AttributeValue::S(dlq_url.into())),
                (
                    "redrive_allow_policy".into(),
                    AttributeValue::S(
                        serde_json::json!({
                            "redrivePermission": "byQueue",
                            "sourceQueueArns": ["arn:aws:sqs:us-east-1:root:orders-src"],
                        })
                        .to_string(),
                    ),
                ),
                ("fifo".into(), AttributeValue::Bool(false)),
                ("content_based_dedup".into(), AttributeValue::Bool(false)),
                (
                    "tags_json".into(),
                    AttributeValue::S("{\"role\":\"dlq\"}".into()),
                ),
                ("created_ts".into(), AttributeValue::N("1700000000".into())),
                (
                    "last_modified_ts".into(),
                    AttributeValue::N("1700000000".into()),
                ),
                ("last_purge_ms".into(), AttributeValue::N("0".into())),
            ]),
            BTreeMap::from([
                ("pk".into(), AttributeValue::S("root/orders-src".into())),
                ("namespace".into(), AttributeValue::S("root".into())),
                ("queue_name".into(), AttributeValue::S("orders-src".into())),
                (
                    "queue_arn".into(),
                    AttributeValue::S("arn:aws:sqs:us-east-1:root:orders-src".into()),
                ),
                ("queue_url".into(), AttributeValue::S(src_url.into())),
                ("fifo".into(), AttributeValue::Bool(false)),
                ("content_based_dedup".into(), AttributeValue::Bool(false)),
                ("redrive_policy".into(), AttributeValue::S(redrive_json)),
                ("dlq_target_arn".into(), AttributeValue::S(dlq_arn.into())),
                ("tags_json".into(), AttributeValue::S("{}".into())),
                ("created_ts".into(), AttributeValue::N("1700000001".into())),
                (
                    "last_modified_ts".into(),
                    AttributeValue::N("1700000001".into()),
                ),
                ("last_purge_ms".into(), AttributeValue::N("0".into())),
            ]),
            BTreeMap::from([
                (
                    "pk".into(),
                    AttributeValue::S("tenant-b/events.fifo".into()),
                ),
                ("namespace".into(), AttributeValue::S("tenant-b".into())),
                ("queue_name".into(), AttributeValue::S("events.fifo".into())),
                (
                    "queue_arn".into(),
                    AttributeValue::S("arn:aws:sqs:us-east-1:tenant-b:events.fifo".into()),
                ),
                ("queue_url".into(), AttributeValue::S(t2_url.into())),
                ("fifo".into(), AttributeValue::Bool(true)),
                ("content_based_dedup".into(), AttributeValue::Bool(true)),
                (
                    "tags_json".into(),
                    AttributeValue::S("{\"tier\":\"gold\"}".into()),
                ),
                ("created_ts".into(), AttributeValue::N("1700000002".into())),
                (
                    "last_modified_ts".into(),
                    AttributeValue::N("1700000002".into()),
                ),
                ("last_purge_ms".into(), AttributeValue::N("0".into())),
            ]),
        ] {
            table
                .put_item(&PutItemReq {
                    table_id: TableId(1),
                    item,
                    condition: None,
                    return_values: ReturnValues::None,
                })
                .unwrap();
        }

        // Seed a durable message with the pre-upgrade runtime's unchanged queue identity.
        let clock: Arc<dyn model::time::Clock> = Arc::new(model::time::SystemClock);
        let queue = sqs::catalog::QueueRecord {
            storage_key: "root/orders-src".into(),
            pk: "root/orders-src".into(),
            namespace: "root".into(),
            queue_name: "orders-src".into(),
            queue_arn: "arn:aws:sqs:us-east-1:root:orders-src".into(),
            queue_url: src_url.into(),
            fifo: false,
            content_based_dedup: false,
            dedup_scope: String::new(),
            fifo_throughput_limit: String::new(),
            delay_seconds: 0,
            max_message_size: 262_144,
            message_retention_period: 345_600,
            receive_wait_time_seconds: 0,
            visibility_timeout: 30,
            policy: None,
            redrive_policy: None,
            dlq_target_arn: Some(dlq_arn.into()),
            redrive_allow_policy: None,
            tags: BTreeMap::new(),
            created_ts: 1700000001,
            last_modified_ts: 1700000001,
            last_purge_ms: 0,
            deleting: false,
            generation: 0,
            revision: 1,
        };
        let rt = sqs::cell::QueueRuntime::open_with_resident_cap(
            &queue,
            sqs::cell::store::CellDurableStore::new(Arc::clone(&store), slab.clone()),
            Arc::new(Mutex::new(sqs::cell::wheel::TimingWheel::new(
                clock.now_ms(),
            ))),
            Arc::new(tokio::sync::Notify::new()),
            clock,
            2,
        )
        .unwrap();
        rt.send_message(
            &queue,
            &SendMessageReq {
                queue_url: src_url.into(),
                message_body: "persisted-before-arn-upgrade".into(),
                ..Default::default()
            },
        )
        .unwrap();

        for mut item in [
            BTreeMap::from([
                ("source_arn".into(), AttributeValue::S(dlq_arn.into())),
                ("task_id".into(), AttributeValue::S("move-1".into())),
                (
                    "task_handle".into(),
                    AttributeValue::S("handle-move-1".into()),
                ),
                ("status".into(), AttributeValue::S("COMPLETED".into())),
                ("approx_moved".into(), AttributeValue::N("42".into())),
                (
                    "destination_arn".into(),
                    AttributeValue::S("arn:aws:sqs:us-east-1:root:orders-src".into()),
                ),
                ("started_ts".into(), AttributeValue::N("1700000100".into())),
            ]),
            BTreeMap::from([
                ("source_arn".into(), AttributeValue::S(dlq_arn.into())),
                (
                    "task_id".into(),
                    AttributeValue::S("move-2-no-handle".into()),
                ),
                ("status".into(), AttributeValue::S("COMPLETED".into())),
                ("approx_moved".into(), AttributeValue::N("7".into())),
                ("started_ts".into(), AttributeValue::N("1700000200".into())),
            ]),
        ] {
            if composite && !item.contains_key("task_handle") {
                item.insert("task_handle".into(), item["task_id"].clone());
            }
            table
                .put_item(&PutItemReq {
                    table_id: TableId(2),
                    item,
                    condition: None,
                    return_values: ReturnValues::None,
                })
                .unwrap();
        }
    }

    // Reopen with upgraded SqsEngine -> SqsCatalog::ensure_tables() migrates both tables.
    {
        let (store, engine) = open_harness(&dir, Arc::clone(&slab), 60);

        let root_queues = engine
            .list_queues(&ListQueuesReq {
                namespace: "root".into(),
                queue_name_prefix: Some("orders-".into()),
                max_results: None,
                next_token: None,
            })
            .await
            .unwrap();
        assert_eq!(
            root_queues.queue_urls,
            vec![dlq_url.to_owned(), src_url.to_owned()]
        );

        let tenant_b = engine
            .list_queues(&ListQueuesReq {
                namespace: "tenant-b".into(),
                queue_name_prefix: None,
                max_results: None,
                next_token: None,
            })
            .await
            .unwrap();
        assert_eq!(tenant_b.queue_urls, vec![t2_url.to_owned()]);

        let got_url = engine
            .get_queue_url(&GetQueueUrlReq {
                namespace: "tenant-b".into(),
                queue_name: "events.fifo".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(got_url.queue_url, t2_url);

        let tags = engine
            .list_queue_tags(&ListQueueTagsReq {
                queue_url: dlq_url.into(),
            })
            .await
            .unwrap();
        assert_eq!(tags.tags.get("role").map(String::as_str), Some("dlq"));

        let dlq_sources = engine
            .list_dead_letter_source_queues(&ListDeadLetterSourceQueuesReq {
                queue_url: dlq_url.into(),
                max_results: None,
                next_token: None,
            })
            .await
            .unwrap();
        assert_eq!(dlq_sources.queue_urls, vec![src_url.to_owned()]);

        let moves = engine
            .list_message_move_tasks(&ListMessageMoveTasksReq {
                source_arn: dlq_wire_arn.into(),
                max_results: Some(10),
            })
            .await
            .unwrap();
        assert_eq!(moves.results.len(), 2);
        assert!(moves.results.iter().all(|r| r.source_arn == dlq_wire_arn));
        let moved_counts: Vec<u64> = moves
            .results
            .iter()
            .map(|r| r.approximate_number_of_messages_moved)
            .collect();
        assert!(moved_counts.contains(&42));
        assert!(moved_counts.contains(&7));

        assert!(moves.results.iter().any(|r| r.destination_arn.as_deref()
            == Some("arn:aws:sqs:us-east-1:000000000000:orders-src")));

        let first = engine
            .receive_message(&ReceiveMessageReq {
                queue_url: src_url.into(),
                visibility_timeout: Some(1),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(first.messages[0].body, "persisted-before-arn-upgrade");
        let redriven = engine
            .receive_message(&ReceiveMessageReq {
                queue_url: dlq_url.into(),
                wait_time_seconds: Some(3),
                attribute_names: vec!["All".into()],
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(redriven.messages[0].body, "persisted-before-arn-upgrade");
        assert_eq!(
            redriven.messages[0].attributes["DeadLetterSourceArn"],
            "arn:aws:sqs:us-east-1:000000000000:orders-src"
        );
        engine
            .delete_message(&DeleteMessageReq {
                queue_url: dlq_url.into(),
                receipt_handle: redriven.messages[0].receipt_handle.clone(),
            })
            .await
            .unwrap();

        engine.shutdown().await;
        drop(engine);
        let table = TableEngine::new(
            store,
            slab.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        let src = read_queue_catalog_row(&table, "orders-src");
        let dlq = read_queue_catalog_row(&table, "orders-dlq");
        assert_eq!(
            src["dlq_target_arn"],
            AttributeValue::S("arn:gamja:sqs:us-east-1:root:orders-dlq".into())
        );
        let AttributeValue::S(raw_policy) = &src["redrive_policy"] else {
            panic!("missing stored policy")
        };
        let policy: serde_json::Value = serde_json::from_str(raw_policy).unwrap();
        assert_eq!(
            policy["deadLetterTargetArn"],
            "arn:gamja:sqs:us-east-1:root:orders-dlq"
        );
        let AttributeValue::S(raw_allow) = &dlq["redrive_allow_policy"] else {
            panic!("missing stored allow policy")
        };
        let allow: serde_json::Value = serde_json::from_str(raw_allow).unwrap();
        assert_eq!(
            allow["sourceQueueArns"][0],
            "arn:gamja:sqs:us-east-1:root:orders-src"
        );
    }

    // Second restart is completely idempotent and serves both migrated and new queues.
    {
        let (_store, engine) = open_harness(&dir, slab, 60);
        let created = engine
            .create_queue(&CreateQueueReq {
                namespace: "root".into(),
                queue_name: "orders-new".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let listed = engine
            .list_queues(&ListQueuesReq {
                namespace: "root".into(),
                queue_name_prefix: Some("orders-".into()),
                max_results: None,
                next_token: None,
            })
            .await
            .unwrap();
        assert_eq!(
            listed.queue_urls,
            vec![dlq_url.to_owned(), created.queue_url, src_url.to_owned()]
        );
        engine.shutdown().await;
    }
}

fn open_shared_engines(
    dir: &tempfile::TempDir,
    slab: Arc<TestSlab>,
    count: usize,
) -> (Arc<Store>, Arc<TableEngine>, Vec<Arc<SqsEngine>>) {
    let img = dir.path().join("sqs-shared.img");
    let store = Arc::new(
        Store::new(
            Group::create_image(img, 64 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    );
    let table = Arc::new(TableEngine::new(
        Arc::clone(&store),
        slab.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    ));
    let ensure: Arc<dyn PlatformTableEnsurePort> = table.clone();
    let table_port: Arc<dyn TablePort> = table.clone();
    let engines = (0..count)
        .map(|_| {
            SqsEngine::open(
                Arc::clone(&store),
                slab.clone(),
                Arc::clone(&table_port),
                Arc::clone(&ensure),
                SqsConfig {
                    purge_cooldown_secs: 0,
                    ..SqsConfig::default()
                },
            )
        })
        .collect();
    (store, table, engines)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifo_concurrent_queue_wide_dedup_across_separate_engines_and_slab_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
    let (store, _table, engines) = open_shared_engines(&dir, slab.clone(), 4);

    let created = engines[0]
        .create_queue(&CreateQueueReq {
            queue_name: "concurrent-qwide.fifo".into(),
            attributes: BTreeMap::from([
                ("FifoQueue".into(), "true".into()),
                ("DeduplicationScope".into(), "queue".into()),
            ]),
            ..Default::default()
        })
        .await
        .unwrap();

    // Warm all 4 separate QueueRuntime instances before synchronizing the send race.
    for eng in &engines {
        let _ = eng
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: created.queue_url.clone(),
                attribute_names: vec!["ApproximateNumberOfMessages".into()],
            })
            .await
            .unwrap();
    }

    // Use a >4 KiB body so losing writers also prove ScopedSlabWrite rollback (0 leaked extents).
    let spilled_body = "Z".repeat(8 * 1024);
    let barrier = Arc::new(tokio::sync::Barrier::new(engines.len()));
    let mut handles = Vec::new();
    for (idx, eng) in engines.iter().enumerate() {
        let eng = Arc::clone(eng);
        let url = created.queue_url.clone();
        let body = spilled_body.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            eng.send_message(&SendMessageReq {
                queue_url: url,
                message_body: body,
                // Different groups still collide under queue-wide deduplication scope.
                message_group_id: Some(format!("grp-{idx}")),
                message_deduplication_id: Some("dedup-qwide-1".into()),
                ..Default::default()
            })
            .await
            .unwrap()
        }));
    }

    let mut responses = Vec::new();
    for h in handles {
        responses.push(h.await.unwrap());
    }
    let winner = &responses[0];
    assert!(winner.sequence_number.is_some());
    for resp in &responses[1..] {
        assert_eq!(resp.message_id, winner.message_id);
        assert_eq!(resp.sequence_number, winner.sequence_number);
        assert_eq!(resp.md5_of_message_body, winner.md5_of_message_body);
    }

    // Durable store must hold exactly 1 message and 1 dedup record; SlabPort must have 1 live blob.
    let cell_store = sqs::cell::store::CellDurableStore::new(Arc::clone(&store), slab.clone());
    let qhash = sqs::cell::store::queue_hash(
        &engines[0]
            .queue_storage_key("root/concurrent-qwide.fifo")
            .unwrap(),
    );
    let (msgs, dedups) = collect_queue_records_for_test(&cell_store, &qhash);
    assert_eq!(
        msgs.len(),
        1,
        "durable store must contain exactly 1 message"
    );
    assert_eq!(msgs[0].message_id, winner.message_id);
    assert_eq!(dedups.len(), 1);
    let (_, _, _, live_blobs) = slab.stats();
    assert_eq!(
        live_blobs, 1,
        "losing writers must roll back staged slab extents"
    );

    // In-memory consistency: across all 4 engines, exactly 1 engine holds the 1 winning message
    // and the 3 losing engines hold 0 phantom messages.
    let mut received_total = Vec::new();
    let mut non_empty_engines = 0usize;
    for eng in &engines {
        let attrs = eng
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: created.queue_url.clone(),
                attribute_names: vec!["ApproximateNumberOfMessages".into()],
            })
            .await
            .unwrap();
        let rec = eng
            .receive_message(&ReceiveMessageReq {
                queue_url: created.queue_url.clone(),
                max_number_of_messages: Some(10),
                ..Default::default()
            })
            .await
            .unwrap();
        if !rec.messages.is_empty() {
            non_empty_engines += 1;
            assert_eq!(
                attrs
                    .attributes
                    .get("ApproximateNumberOfMessages")
                    .map(String::as_str),
                Some("1")
            );
            assert_eq!(rec.messages.len(), 1);
            received_total.extend(rec.messages);
        } else {
            assert_eq!(
                attrs
                    .attributes
                    .get("ApproximateNumberOfMessages")
                    .map(String::as_str),
                Some("0")
            );
        }
    }
    assert_eq!(non_empty_engines, 1);
    assert_eq!(received_total.len(), 1);
    assert_eq!(received_total[0].message_id, winner.message_id);
    assert_eq!(received_total[0].body, spilled_body);

    for eng in engines {
        eng.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifo_concurrent_message_group_dedup_and_different_group_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
    let (store, _table, engines) = open_shared_engines(&dir, slab.clone(), 4);

    let created = engines[0]
        .create_queue(&CreateQueueReq {
            queue_name: "concurrent-mgroup.fifo".into(),
            attributes: BTreeMap::from([
                ("FifoQueue".into(), "true".into()),
                ("DeduplicationScope".into(), "messageGroup".into()),
            ]),
            ..Default::default()
        })
        .await
        .unwrap();

    for eng in &engines {
        let _ = eng
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: created.queue_url.clone(),
                attribute_names: vec!["ApproximateNumberOfMessages".into()],
            })
            .await
            .unwrap();
    }

    let barrier = Arc::new(tokio::sync::Barrier::new(engines.len()));
    let mut handles = Vec::new();
    for (idx, eng) in engines.iter().enumerate() {
        let eng = Arc::clone(eng);
        let url = created.queue_url.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            eng.send_message(&SendMessageReq {
                queue_url: url,
                message_body: format!("same-group-body-{idx}"),
                message_group_id: Some("grp-A".into()),
                message_deduplication_id: Some("shared-dedup".into()),
                ..Default::default()
            })
            .await
            .unwrap()
        }));
    }

    let mut responses = Vec::new();
    for h in handles {
        responses.push(h.await.unwrap());
    }
    let winner_a = &responses[0];
    for resp in &responses[1..] {
        assert_eq!(resp.message_id, winner_a.message_id);
        assert_eq!(resp.sequence_number, winner_a.sequence_number);
    }

    // Same MessageDeduplicationId in a DIFFERENT MessageGroupId MUST succeed independently.
    let group_b = engines[0]
        .send_message(&SendMessageReq {
            queue_url: created.queue_url.clone(),
            message_body: "other-group-body".into(),
            message_group_id: Some("grp-B".into()),
            message_deduplication_id: Some("shared-dedup".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_ne!(group_b.message_id, winner_a.message_id);

    let cell_store = sqs::cell::store::CellDurableStore::new(Arc::clone(&store), slab);
    let qhash = sqs::cell::store::queue_hash(
        &engines[0]
            .queue_storage_key("root/concurrent-mgroup.fifo")
            .unwrap(),
    );
    let (msgs, dedups) = collect_queue_records_for_test(&cell_store, &qhash);
    assert_eq!(msgs.len(), 2, "one message per distinct messageGroup");
    assert_eq!(dedups.len(), 2, "one dedup key per distinct messageGroup");
    assert!(msgs.iter().any(|m| m.message_id == winner_a.message_id));
    assert!(msgs.iter().any(|m| m.message_id == group_b.message_id));

    for eng in engines {
        eng.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifo_concurrent_expired_dedup_window_replacement_across_separate_engines() {
    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
    let (store, _table, engines) = open_shared_engines(&dir, slab.clone(), 4);

    let created = engines[0]
        .create_queue(&CreateQueueReq {
            queue_name: "expired-race.fifo".into(),
            attributes: BTreeMap::from([("FifoQueue".into(), "true".into())]),
            ..Default::default()
        })
        .await
        .unwrap();

    // Warm all 4 QueueRuntimes BEFORE seeding the expired dedup record (QueueRuntime::open
    // purges expired dedup keys on startup, and warming ensures all 4 runtimes start empty).
    for eng in &engines {
        let _ = eng
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: created.queue_url.clone(),
                attribute_names: vec!["ApproximateNumberOfMessages".into()],
            })
            .await
            .unwrap();
    }

    // Seed an already-expired dedup record directly in the shared durable store.
    let qhash = sqs::cell::store::queue_hash(
        &engines[0]
            .queue_storage_key("root/expired-race.fifo")
            .unwrap(),
    );
    let dkey = sqs::cell::store::dedup_key(&qhash, "", "exp-dedup-id");
    let expired = sqs::cell::codec::CellKvRecord::Dedup(sqs::cell::codec::StoredDedupRecord {
        expires_at_ms: model::time::now_ms().saturating_sub(1),
        message_id: "expired-msg-id".into(),
        sequence_number: Some("00000000000000000001".into()),
        md5_of_body: "0".repeat(32),
        md5_of_attributes: None,
        md5_of_system_attributes: None,
    });
    let encoded = sqs::cell::codec::encode_cell_record(&expired).unwrap();
    store.put_kv(&dkey, &encoded).unwrap();

    let barrier = Arc::new(tokio::sync::Barrier::new(engines.len()));
    let mut handles = Vec::new();
    for (idx, eng) in engines.iter().enumerate() {
        let eng = Arc::clone(eng);
        let url = created.queue_url.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            eng.send_message(&SendMessageReq {
                queue_url: url,
                message_body: format!("post-expiry-body-{idx}"),
                message_group_id: Some("grp-exp".into()),
                message_deduplication_id: Some("exp-dedup-id".into()),
                ..Default::default()
            })
            .await
            .unwrap()
        }));
    }

    let mut responses = Vec::new();
    for h in handles {
        responses.push(h.await.unwrap());
    }
    let winner = &responses[0];
    assert_ne!(winner.message_id, "expired-msg-id");
    for resp in &responses[1..] {
        assert_eq!(resp.message_id, winner.message_id);
        assert_eq!(resp.sequence_number, winner.sequence_number);
    }

    let cell_store = sqs::cell::store::CellDurableStore::new(Arc::clone(&store), slab);
    let (msgs, _) = collect_queue_records_for_test(&cell_store, &qhash);
    assert_eq!(
        msgs.len(),
        1,
        "expired replacement race must enqueue exactly 1 message"
    );
    assert_eq!(msgs[0].message_id, winner.message_id);

    let live_dedup = cell_store.get_dedup(&dkey).unwrap().unwrap();
    assert_eq!(live_dedup.message_id, winner.message_id);
    assert!(live_dedup.expires_at_ms > model::time::now_ms());

    // Across all 4 engines, receiving yields only the single winning message.
    let mut total_received = 0usize;
    for eng in &engines {
        let rec = eng
            .receive_message(&ReceiveMessageReq {
                queue_url: created.queue_url.clone(),
                max_number_of_messages: Some(10),
                ..Default::default()
            })
            .await
            .unwrap();
        total_received += rec.messages.len();
    }
    assert_eq!(total_received, 1);

    for eng in engines {
        eng.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifo_concurrent_send_message_batch_deduplicates_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
    let (store, _table, engines) = open_shared_engines(&dir, slab.clone(), 2);

    let created = engines[0]
        .create_queue(&CreateQueueReq {
            queue_name: "batch-dedup.fifo".into(),
            attributes: BTreeMap::from([("FifoQueue".into(), "true".into())]),
            ..Default::default()
        })
        .await
        .unwrap();

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for eng in &engines {
        let eng = Arc::clone(eng);
        let url = created.queue_url.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            eng.send_message_batch(&SendMessageBatchReq {
                queue_url: url,
                entries: vec![
                    SendMessageBatchEntry {
                        id: "e1".into(),
                        message_body: "payload-a".into(),
                        message_group_id: Some("g1".into()),
                        message_deduplication_id: Some("batch-dup-1".into()),
                        ..Default::default()
                    },
                    SendMessageBatchEntry {
                        id: "e2".into(),
                        message_body: "payload-a-dup".into(),
                        message_group_id: Some("g1".into()),
                        message_deduplication_id: Some("batch-dup-1".into()),
                        ..Default::default()
                    },
                ],
            })
            .await
            .unwrap()
        }));
    }

    let b0 = handles.remove(0).await.unwrap();
    let b1 = handles.remove(0).await.unwrap();
    assert!(b0.failed.is_empty());
    assert!(b1.failed.is_empty());
    assert_eq!(b0.successful.len(), 2);
    assert_eq!(b1.successful.len(), 2);

    let win_id = &b0.successful[0].message_id;
    let win_seq = &b0.successful[0].sequence_number;
    for entry in b0.successful.iter().chain(b1.successful.iter()) {
        assert_eq!(&entry.message_id, win_id);
        assert_eq!(&entry.sequence_number, win_seq);
    }

    let cell_store = sqs::cell::store::CellDurableStore::new(Arc::clone(&store), slab);
    let qhash = sqs::cell::store::queue_hash(
        &engines[0]
            .queue_storage_key("root/batch-dedup.fifo")
            .unwrap(),
    );
    let (msgs, _) = collect_queue_records_for_test(&cell_store, &qhash);
    assert_eq!(msgs.len(), 1);
    assert_eq!(&msgs[0].message_id, win_id);

    for eng in engines {
        eng.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifo_concurrent_distinct_dedup_same_group_across_separate_engines_preserves_all_messages()
{
    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
    let (store, table, engines) = open_shared_engines(&dir, slab.clone(), 4);

    let created = engines[0]
        .create_queue(&CreateQueueReq {
            queue_name: "distinct-same-group.fifo".into(),
            attributes: BTreeMap::from([("FifoQueue".into(), "true".into())]),
            ..Default::default()
        })
        .await
        .unwrap();

    // Warm all 4 separate QueueRuntime instances at the exact same initial queue state
    // (all start with next_seq = 1, next_fifo_seq = 1).
    for eng in &engines {
        let _ = eng
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: created.queue_url.clone(),
                attribute_names: vec!["ApproximateNumberOfMessages".into()],
            })
            .await
            .unwrap();
    }

    let barrier = Arc::new(tokio::sync::Barrier::new(engines.len()));
    let mut handles = Vec::new();
    for (idx, eng) in engines.iter().enumerate() {
        let eng = Arc::clone(eng);
        let url = created.queue_url.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            eng.send_message(&SendMessageReq {
                queue_url: url,
                message_body: format!("distinct-body-{idx}"),
                message_group_id: Some("grp-same".into()),
                message_deduplication_id: Some(format!("distinct-dedup-{idx}")),
                ..Default::default()
            })
            .await
            .unwrap()
        }));
    }

    let mut msg_ids = std::collections::HashSet::new();
    let mut seq_nums = std::collections::HashSet::new();
    for h in handles {
        let resp = h.await.unwrap();
        assert!(
            msg_ids.insert(resp.message_id),
            "MessageIds must be distinct"
        );
        assert!(
            seq_nums.insert(resp.sequence_number.unwrap()),
            "SequenceNumbers must be distinct"
        );
    }
    assert_eq!(msg_ids.len(), 4);
    assert_eq!(seq_nums.len(), 4);

    // Durable store must retain all 4 messages and all 4 dedup records (zero overwrites).
    let cell_store = sqs::cell::store::CellDurableStore::new(Arc::clone(&store), slab.clone());
    let qhash = sqs::cell::store::queue_hash(
        &engines[0]
            .queue_storage_key("root/distinct-same-group.fifo")
            .unwrap(),
    );
    let (msgs, dedups) = collect_queue_records_for_test(&cell_store, &qhash);
    assert_eq!(
        msgs.len(),
        4,
        "all 4 distinct messages must survive in store"
    );
    assert_eq!(dedups.len(), 4, "all 4 dedup keys must survive in store");

    // Reopen a fresh SqsEngine on the shared store and drain all 4 FIFO messages in order.
    let ensure: Arc<dyn PlatformTableEnsurePort> = table.clone();
    let table_port: Arc<dyn TablePort> = table;
    let reader = SqsEngine::open(
        Arc::clone(&store),
        slab,
        table_port,
        ensure,
        SqsConfig {
            purge_cooldown_secs: 0,
            ..SqsConfig::default()
        },
    );
    let mut bodies = std::collections::HashSet::new();
    for _ in 0..4 {
        let rec = reader
            .receive_message(&ReceiveMessageReq {
                queue_url: created.queue_url.clone(),
                max_number_of_messages: Some(1),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(rec.messages.len(), 1);
        let msg = &rec.messages[0];
        bodies.insert(msg.body.clone());
        reader
            .delete_message(&DeleteMessageReq {
                queue_url: created.queue_url.clone(),
                receipt_handle: msg.receipt_handle.clone(),
            })
            .await
            .unwrap();
    }
    assert_eq!(bodies.len(), 4);
    for idx in 0..4 {
        assert!(bodies.contains(&format!("distinct-body-{idx}")));
    }

    reader.shutdown().await;
    for eng in engines {
        eng.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifo_concurrent_dedup_via_replicated_durability_port_enforces_commit_order() {
    use contracts::storage::{
        KvBatchOp, KvCommitStatus, KvDurabilityPort, Tkv1Limits, decode_tkv1_ops,
    };
    use sqs::SqsStoreRouter;
    use std::sync::atomic::AtomicBool;
    use volume::{KvGuard, KvOp};

    struct ReplicatedTestDurability {
        primary: Arc<Store>,
        follower: Arc<Store>,
        writable: Arc<AtomicBool>,
        commit_order_lock: Mutex<()>,
    }

    impl ReplicatedTestDurability {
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

    impl KvDurabilityPort for ReplicatedTestDurability {
        fn before_write(&self, _scope_id: u64) -> Result<()> {
            if !self.writable.load(Ordering::Acquire) {
                return Err(Error::Conflict(
                    "Tier 1 replica is a Follower; writes must route to the active Primary".into(),
                ));
            }
            Ok(())
        }

        fn commit_kv_ops(&self, _scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
            let _g = self.commit_order_lock.lock();
            self.before_write(0)?;
            let _ = Self::apply_tkv1(&self.primary, encoded_ops)?;
            let _ = Self::apply_tkv1(&self.follower, encoded_ops)?;
            Ok(true)
        }

        fn commit_conditional_kv_ops(
            &self,
            _scope_id: u64,
            encoded_ops: &[u8],
        ) -> Result<KvCommitStatus> {
            let _g = self.commit_order_lock.lock();
            self.before_write(0)?;
            let p_applied = Self::apply_tkv1(&self.primary, encoded_ops)?;
            let f_applied = Self::apply_tkv1(&self.follower, encoded_ops)?;
            assert_eq!(
                p_applied, f_applied,
                "primary and follower must evaluate conditional TKV1 identically in commit order"
            );
            Ok(if p_applied {
                KvCommitStatus::Committed
            } else {
                KvCommitStatus::ConditionFailed
            })
        }
    }

    struct ReplicatedTestRouter {
        store: Arc<Store>,
        durability: Arc<dyn KvDurabilityPort>,
    }

    impl SqsStoreRouter for ReplicatedTestRouter {
        fn open_queue_handles(
            &self,
            _shard_key: &[u8],
        ) -> Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
            Ok((Arc::clone(&self.store), Arc::clone(&self.durability)))
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
    let primary = Arc::new(
        Store::new(
            Group::create_image(dir.path().join("rep-primary.img"), 64 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    );
    let follower = Arc::new(
        Store::new(
            Group::create_image(dir.path().join("rep-follower.img"), 64 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    );
    let writable = Arc::new(AtomicBool::new(true));
    let durability: Arc<dyn KvDurabilityPort> = Arc::new(ReplicatedTestDurability {
        primary: Arc::clone(&primary),
        follower: Arc::clone(&follower),
        writable: Arc::clone(&writable),
        commit_order_lock: Mutex::new(()),
    });
    let table = Arc::new(TableEngine::new(
        Arc::clone(&primary),
        slab.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    ));
    let ensure: Arc<dyn PlatformTableEnsurePort> = table.clone();
    let table_port: Arc<dyn TablePort> = table;

    let engines: Vec<Arc<SqsEngine>> = (0..4)
        .map(|_| {
            let router: Arc<dyn SqsStoreRouter> = Arc::new(ReplicatedTestRouter {
                store: Arc::clone(&primary),
                durability: Arc::clone(&durability),
            });
            SqsEngine::open_with_router(
                router,
                slab.clone(),
                Arc::clone(&table_port),
                Arc::clone(&ensure),
                SqsConfig {
                    purge_cooldown_secs: 0,
                    ..SqsConfig::default()
                },
            )
        })
        .collect();

    let created = engines[0]
        .create_queue(&CreateQueueReq {
            queue_name: "replicated-dedup.fifo".into(),
            attributes: BTreeMap::from([("FifoQueue".into(), "true".into())]),
            ..Default::default()
        })
        .await
        .unwrap();

    for eng in &engines {
        let _ = eng
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: created.queue_url.clone(),
                attribute_names: vec!["ApproximateNumberOfMessages".into()],
            })
            .await
            .unwrap();
    }

    let barrier = Arc::new(tokio::sync::Barrier::new(engines.len()));
    let mut handles = Vec::new();
    for (idx, eng) in engines.iter().enumerate() {
        let eng = Arc::clone(eng);
        let url = created.queue_url.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            eng.send_message(&SendMessageReq {
                queue_url: url,
                message_body: format!("replicated-body-{idx}"),
                message_group_id: Some("grp-rep".into()),
                message_deduplication_id: Some("rep-dedup-1".into()),
                ..Default::default()
            })
            .await
            .unwrap()
        }));
    }

    let mut responses = Vec::new();
    for h in handles {
        responses.push(h.await.unwrap());
    }
    let winner = &responses[0];
    for resp in &responses[1..] {
        assert_eq!(resp.message_id, winner.message_id);
        assert_eq!(resp.sequence_number, winner.sequence_number);
    }

    // Both primary AND follower stores must hold the exact single winning message and dedup record.
    let qhash = sqs::cell::store::queue_hash(
        &engines[0]
            .queue_storage_key("root/replicated-dedup.fifo")
            .unwrap(),
    );
    for store in [&primary, &follower] {
        let cs = sqs::cell::store::CellDurableStore::new(Arc::clone(store), slab.clone());
        let (msgs, dedups) = collect_queue_records_for_test(&cs, &qhash);
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].message_id, winner.message_id);
        assert_eq!(dedups.len(), 1);
    }

    // Simulate primary demotion / failover fencing: a new dedup write on the demoted replica
    // MUST fail closed with an error rather than being treated as a dedup conflict.
    writable.store(false, Ordering::Release);
    let err = engines[0]
        .send_message(&SendMessageReq {
            queue_url: created.queue_url.clone(),
            message_body: "fenced-write".into(),
            message_group_id: Some("grp-rep".into()),
            message_deduplication_id: Some("rep-dedup-new".into()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(
        err.message.contains("Follower"),
        "expected follower fencing error, got: {err:?}"
    );

    for eng in engines {
        eng.shutdown().await;
    }
}

#[tokio::test]
async fn sqs_engine_open_with_clock_is_deterministic_across_instances() {
    struct FixedClock(u64);
    impl model::time::Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }

    const FIXED_MS: u64 = 1_700_000_001_000;
    let mut snapshots = Vec::new();

    for _ in 0..2 {
        let dir = tempfile::tempdir().unwrap();
        let group = Group::create_image(dir.path().join("sqs-det.img"), 16 << 20).unwrap();
        let store = Arc::new(Store::new(group, Limits::default()).unwrap());
        let slab = TestSlab::new();
        let table = Arc::new(TableEngine::new(
            Arc::clone(&store),
            slab.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
        let ensure: Arc<dyn PlatformTableEnsurePort> = table.clone();
        let table_port: Arc<dyn TablePort> = table;
        let clock: Arc<dyn model::time::Clock> = Arc::new(FixedClock(FIXED_MS));
        let engine = SqsEngine::open_with_clock(
            store,
            slab,
            table_port,
            ensure,
            SqsConfig::default(),
            clock,
        );

        let created = engine
            .create_queue(&CreateQueueReq {
                queue_name: "deterministic-q".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let attrs = engine
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: created.queue_url.clone(),
                attribute_names: vec!["CreatedTimestamp".into(), "LastModifiedTimestamp".into()],
            })
            .await
            .unwrap();
        assert_eq!(
            attrs.attributes.get("CreatedTimestamp").map(String::as_str),
            Some("1700000001")
        );
        assert_eq!(
            attrs
                .attributes
                .get("LastModifiedTimestamp")
                .map(String::as_str),
            Some("1700000001")
        );

        let mut ids = Vec::new();
        for i in 0..4 {
            let sent = engine
                .send_message(&SendMessageReq {
                    queue_url: created.queue_url.clone(),
                    message_body: format!("msg-{i}"),
                    ..Default::default()
                })
                .await
                .unwrap();
            ids.push(sent.message_id);
        }

        let recvd = engine
            .receive_message(&ReceiveMessageReq {
                queue_url: created.queue_url.clone(),
                max_number_of_messages: Some(4),
                attribute_names: vec!["All".into()],
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(recvd.messages.len(), 4);
        for m in &recvd.messages {
            assert_eq!(
                m.attributes.get("SentTimestamp").map(String::as_str),
                Some("1700000001000")
            );
            assert_eq!(
                m.attributes
                    .get("ApproximateFirstReceiveTimestamp")
                    .map(String::as_str),
                Some("1700000001000")
            );
        }
        let receipts: Vec<_> = recvd
            .messages
            .into_iter()
            .map(|m| (m.message_id, m.receipt_handle))
            .collect();
        snapshots.push((ids, receipts));
        engine.shutdown().await;
    }

    assert_eq!(snapshots[0], snapshots[1]);
}

fn collect_queue_records_for_test(
    cell_store: &sqs::cell::store::CellDurableStore,
    qhash: &[u8; 8],
) -> (
    Vec<sqs::cell::codec::StoredMessageRecord>,
    Vec<(Vec<u8>, sqs::cell::codec::StoredDedupRecord)>,
) {
    let mut msgs = Vec::new();
    cell_store
        .visit_queue_messages(qhash, |m| {
            msgs.push(m);
            Ok(())
        })
        .unwrap();
    let mut dedups = Vec::new();
    cell_store
        .visit_queue_dedups(qhash, |k, d| {
            dedups.push((k.to_vec(), d));
            Ok(())
        })
        .unwrap();
    (msgs, dedups)
}

#[tokio::test]
async fn bounded_working_set_cold_open_demand_paging_and_fifo_order() {
    use sqs::cell::{NUM_CELLS, QueueRuntime, store::CellDurableStore, wheel::TimingWheel};

    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("sqs-bounded.img");
    let store = Arc::new(
        Store::new(
            Group::create_image(img, 64 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    );
    let slab = TestSlab::new();
    let clock: Arc<dyn model::time::Clock> = Arc::new(model::time::SystemClock);

    let make_queue = |name: &str, fifo: bool| sqs::catalog::QueueRecord {
        storage_key: format!("root/{name}"),
        pk: format!("root/{name}"),
        namespace: "root".into(),
        queue_name: name.into(),
        queue_arn: format!("arn:aws:sqs:us-east-1:000000000000:{name}"),
        queue_url: format!("https://sqs.us-east-1.gamja.local/root/{name}"),
        fifo,
        content_based_dedup: fifo,
        dedup_scope: "queue".into(),
        fifo_throughput_limit: "perQueue".into(),
        delay_seconds: 0,
        max_message_size: 262_144,
        message_retention_period: 345_600,
        receive_wait_time_seconds: 0,
        visibility_timeout: 30,
        policy: None,
        redrive_policy: None,
        dlq_target_arn: None,
        redrive_allow_policy: None,
        tags: std::collections::BTreeMap::new(),
        created_ts: clock.now_ms() / 1000,
        last_modified_ts: clock.now_ms() / 1000,
        last_purge_ms: 0,
        deleting: false,
        generation: 1,
        revision: 1,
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
    let slab = TestSlab::new();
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

#[test]
fn dlq_pages_keep_namespace_and_queue_name_across_deleting_rows() {
    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
    let (store, _engine) = open_harness(&dir, slab.clone(), 60);
    let table = Arc::new(TableEngine::new(
        store,
        slab,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    ));
    let catalog =
        sqs::catalog::SqsCatalog::new(table.clone(), table, "us-east-1", "https://sqs.test");
    let arn = "arn:gamja:sqs:us-east-1:root:target";
    let mut expected = Vec::new();
    for (ns, name) in [("alpha", "one"), ("alpha", "two"), ("beta", "one")] {
        let (queue, _) = catalog
            .create_queue(&CreateQueueReq {
                namespace: ns.into(),
                queue_name: name.into(),
                attributes: BTreeMap::from([(
                    "RedrivePolicy".into(),
                    serde_json::json!({
                        "deadLetterTargetArn": arn, "maxReceiveCount": 3
                    })
                    .to_string(),
                )]),
                ..Default::default()
            })
            .unwrap();
        if name == "two" {
            catalog
                .mark_queue_deleting_by_url(&queue.queue_url, ns)
                .unwrap();
        } else {
            expected.push(queue.queue_url);
        }
    }
    let page = |token: Option<&str>| catalog.list_dlq_source_queues(arn, token, Some(1)).unwrap();
    let (first, token) = page(None);
    assert_eq!(first, expected[..1]);
    let token = token.unwrap();
    for (target, bad) in [
        (arn, "alpha/one"),
        (arn, "deadbeef"),
        ("arn:gamja:sqs:us-east-1:root:other", token.as_str()),
    ] {
        assert_eq!(
            catalog
                .list_dlq_source_queues(target, Some(bad), Some(1))
                .unwrap_err()
                .code,
            SqsErrorCode::InvalidParameterValue
        );
    }
    let (empty, next) = page(Some(&token));
    assert!(empty.is_empty());
    let (last, end) = page(Some(&next.unwrap()));
    assert_eq!(last, expected[1..]);
    assert!(end.is_none());
}
