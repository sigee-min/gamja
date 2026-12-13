#![allow(clippy::unwrap_used, clippy::expect_used)]
//! End-to-end regression tests verifying that `SqsEngine` enforces the canonical SSOT
//! `ReceiveResponseBudget` before persisting `receive_count`, so stored attribute-heavy
//! and extended-payload batches always decode cleanly through the real `SqsRpcClient`
//! bounded RPC decoder (`decode_rpc_response`) without advancing deferred messages
//! toward redrive/DLQ on `maxReceiveCount=1` queues.

use bytes::Bytes;
use contracts::{
    slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabPort},
    sqs::{
        CreateQueueReq, DeleteMessageReq, EXTENDED_MAX_MESSAGE_SIZE, MAX_SQS_DECODED_BYTES,
        MAX_SQS_WIRE_FRAME_BYTES, ReceiveMessageReq, ReceiveMessageResp, SendMessageReq,
        SqsMessageAttributeValue, SqsPort, estimate_receive_response_decoded_bytes,
    },
};
use model::{Error, Result, cdc::Sketch, time::Clock};
use parking_lot::Mutex;
use sqs::{
    SqsConfig, SqsEngine, SqsRpcExtension,
    catalog::QueueRecord,
    cell::{QueueRuntime, store::CellDurableStore, wheel::TimingWheel},
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use table::engine::TableEngine;
use transport::{
    ClientConfig, MultiplexServices, ServerConfig, ServerHandle, SqsRpcClient, start_multiplex,
};
use volume::{Limits, Store, device::Group};

#[derive(Default)]
struct MemSlab {
    next_id: AtomicU64,
    blobs: Mutex<HashMap<[u8; 32], (usize, Bytes)>>,
}

impl SlabPort for MemSlab {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        let cid = ContentId::from_bytes(raw);
        let mut blobs = self.blobs.lock();
        blobs
            .entry(cid.0)
            .and_modify(|(rc, _)| *rc += 1)
            .or_insert_with(|| (1, Bytes::copy_from_slice(raw)));
        Ok(ExtentPtr {
            content_id: cid,
            slab_id: SlabId(self.next_id.fetch_add(1, Ordering::Relaxed) + 1),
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
        let mut blobs = self.blobs.lock();
        if let Some((rc, _)) = blobs.get_mut(&ptr.content_id.0) {
            *rc += 1;
            Ok(*ptr)
        } else {
            Err(Error::NotFound)
        }
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.blobs
            .lock()
            .get(&ptr.content_id.0)
            .map(|(_, b)| b.clone())
            .ok_or(Error::NotFound)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        ptrs.iter().map(|p| self.get(p)).collect()
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        let mut blobs = self.blobs.lock();
        if let Some((rc, _)) = blobs.get_mut(&ptr.content_id.0) {
            if *rc <= 1 {
                blobs.remove(&ptr.content_id.0);
            } else {
                *rc -= 1;
            }
        }
        Ok(())
    }

    fn compact(&self) -> Result<CompactReport> {
        Ok(CompactReport::default())
    }
}

struct ManualClock(AtomicU64);

impl ManualClock {
    fn new(start_ms: u64) -> Self {
        Self(AtomicU64::new(start_ms))
    }

    fn advance_secs(&self, secs: u64) {
        self.0
            .fetch_add(secs.saturating_mul(1_000), Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn start_real_sqs_rpc_harness() -> (
    tempfile::TempDir,
    Arc<ManualClock>,
    Arc<SqsEngine>,
    ServerHandle,
    SqsRpcClient,
) {
    let dir = tempfile::tempdir().unwrap();
    let group = Group::create_image(dir.path().join("sqs.img"), 64 << 20).unwrap();
    let store = Arc::new(Store::new(group, Limits::default()).unwrap());
    let slab: Arc<dyn SlabPort> = Arc::new(MemSlab::default());
    let tables = Arc::new(TableEngine::new(
        store.clone(),
        slab.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    ));
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let engine = SqsEngine::open_with_clock(
        store,
        slab,
        tables.clone(),
        tables,
        SqsConfig::default(),
        Arc::clone(&clock) as Arc<dyn Clock>,
    );

    const TOKEN: &str = "test-sqs-real-rpc-token-0123456789abcdef";
    let services = MultiplexServices::default()
        .with_extension(&SqsRpcExtension::new(Arc::clone(&engine)))
        .expect("register SqsRpcExtension");
    let server = start_multiplex(ServerConfig::loopback(0, TOKEN), services)
        .expect("start loopback multiplex RPC server");
    let client = SqsRpcClient::with_config(ClientConfig::new(server.address(), TOKEN)).unwrap();
    (dir, clock, engine, server, client)
}

fn heavy_message_attributes(
    str_list_len: usize,
    bin_list_len: usize,
) -> BTreeMap<String, SqsMessageAttributeValue> {
    BTreeMap::from([(
        "heavy".into(),
        SqsMessageAttributeValue {
            data_type: "String.List".into(),
            string_list_values: vec![String::new(); str_list_len],
            binary_list_values: vec![Vec::new(); bin_list_len],
            ..Default::default()
        },
    )])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redrive_max_receive_count_one_attribute_heavy_messages_through_real_bounded_decoder() {
    let (_dir, clock, engine, _server, client) = start_real_sqs_rpc_harness();
    // Stop the background timing-wheel driver so redrive is driven synchronously via ManualClock.
    // The driver task holds the only extra `Weak<SqsEngine>`: `shutdown()` must join it (its
    // future dropped) before returning, so this test exclusively owns the wheel from here on.
    let weak_before = Arc::weak_count(&engine);
    engine.shutdown().await;
    assert_eq!(
        Arc::weak_count(&engine),
        weak_before - 1,
        "shutdown must join the wheel driver instead of detaching it"
    );

    let dlq = client
        .create_queue(&CreateQueueReq {
            queue_name: "attr-heavy-dlq".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let src = client
        .create_queue(&CreateQueueReq {
            queue_name: "attr-heavy-src".into(),
            attributes: BTreeMap::from([
                (
                    "MaximumMessageSize".into(),
                    EXTENDED_MAX_MESSAGE_SIZE.to_string(),
                ),
                ("VisibilityTimeout".into(), "30".into()),
                (
                    "RedrivePolicy".into(),
                    serde_json::json!({
                        "deadLetterTargetArn": dlq.queue_arn,
                        "maxReceiveCount": 1
                    })
                    .to_string(),
                ),
            ]),
            ..Default::default()
        })
        .await
        .unwrap();

    // 10 stored attribute-heavy messages: each carries 16,385 StringList + 2,049 BinaryList
    // entries (~55 KiB, within the 64 KiB KV record cap, expanding to ~900 KiB decoded slots)
    // plus a 3 MiB body so a 10-message batch exceeds the RPC admissibility cap and must be
    // split BEFORE persisting receive_count.
    let total_msgs = 10usize;
    let body_pad = "x".repeat(3 * 1024 * 1024);
    let mut sent_ids = HashSet::new();
    for i in 0..total_msgs {
        let sent = engine
            .send_message(&SendMessageReq {
                queue_url: src.queue_url.clone(),
                message_body: format!("heavy-msg-{i}:{body_pad}"),
                message_attributes: heavy_message_attributes(16_385, 2_049),
                ..Default::default()
            })
            .await
            .unwrap();
        sent_ids.insert(sent.message_id);
    }

    // Receive with MaxNumberOfMessages=10 through the REAL SqsRpcClient bounded decoder.
    // The backend must split the batch BEFORE persisting receive_count so the first RPC
    // succeeds with a strict prefix and leaves deferred messages at receive_count == 0.
    let mut delivered_ids = HashSet::new();
    let mut batches = 0usize;
    while delivered_ids.len() < total_msgs {
        batches += 1;
        assert!(batches <= total_msgs, "receive loop did not make progress");
        let resp = client
            .receive_message(&ReceiveMessageReq {
                queue_url: src.queue_url.clone(),
                max_number_of_messages: Some(10),
                visibility_timeout: Some(30),
                attribute_names: vec!["All".into()],
                message_attribute_names: vec!["All".into()],
                ..Default::default()
            })
            .await
            .expect("real bounded RPC decoder must accept backend-admitted batch");
        assert!(
            !resp.messages.is_empty(),
            "expected remaining deferred messages to be immediately receivable"
        );
        if batches == 1 {
            assert!(
                resp.messages.len() < total_msgs,
                "backend must split 10 attribute-heavy messages under 72 MiB decoded budget"
            );
        }
        assert!(
            estimate_receive_response_decoded_bytes(&resp) <= MAX_SQS_DECODED_BYTES,
            "delivered batch must obey canonical SSOT decoded budget"
        );
        for msg in resp.messages {
            assert_eq!(
                msg.attributes
                    .get("ApproximateReceiveCount")
                    .map(String::as_str),
                Some("1"),
                "deferred messages must not have receive_count incremented prior to delivery"
            );
            assert!(delivered_ids.insert(msg.message_id.clone()));
            client
                .delete_message(&DeleteMessageReq {
                    queue_url: src.queue_url.clone(),
                    receipt_handle: msg.receipt_handle,
                })
                .await
                .unwrap();
        }
    }
    assert_eq!(delivered_ids, sent_ids);
    assert!(
        batches >= 2,
        "10 attribute-heavy messages must require at least 2 bounded batches"
    );

    // No message should have been redriven to the DLQ.
    let dlq_check = client
        .receive_message(&ReceiveMessageReq {
            queue_url: dlq.queue_url.clone(),
            max_number_of_messages: Some(10),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        dlq_check.messages.is_empty(),
        "no message may be redriven to DLQ when deferred by receive admissibility"
    );

    // Confirm redrive is genuinely active: leave 1 delivered message un-deleted, advance the
    // injectable clock past its 30s visibility timeout, and verify it moves to the DLQ.
    let poison = client
        .send_message(&SendMessageReq {
            queue_url: src.queue_url.clone(),
            message_body: "actual-poison".into(),
            message_attributes: heavy_message_attributes(1_000, 1_000),
            ..Default::default()
        })
        .await
        .unwrap();
    let rec = client
        .receive_message(&ReceiveMessageReq {
            queue_url: src.queue_url.clone(),
            visibility_timeout: Some(30),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rec.messages.len(), 1);
    assert_eq!(rec.messages[0].message_id, poison.message_id);

    clock.advance_secs(31);
    engine.drive_wheel_once();

    let dlq_resp = client
        .receive_message(&ReceiveMessageReq {
            queue_url: dlq.queue_url.clone(),
            visibility_timeout: Some(0),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(dlq_resp.messages.len(), 1);
    assert_eq!(dlq_resp.messages[0].body, "actual-poison");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redrive_max_receive_count_one_wire_cap_preserves_deferred_messages() {
    let (_dir, _clock, engine, _server, client) = start_real_sqs_rpc_harness();

    let dlq = client
        .create_queue(&CreateQueueReq {
            queue_name: "wire-cap-dlq".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let src = client
        .create_queue(&CreateQueueReq {
            queue_name: "wire-cap-src".into(),
            attributes: BTreeMap::from([
                (
                    "MaximumMessageSize".into(),
                    EXTENDED_MAX_MESSAGE_SIZE.to_string(),
                ),
                ("VisibilityTimeout".into(), "30".into()),
                (
                    "RedrivePolicy".into(),
                    serde_json::json!({
                        "deadLetterTargetArn": dlq.queue_arn,
                        "maxReceiveCount": 1
                    })
                    .to_string(),
                ),
            ]),
            ..Default::default()
        })
        .await
        .unwrap();

    // 3 messages x 10 MiB = 30 MiB > 24 MiB wire frame cap; 2 messages = 20 MiB < 24 MiB.
    let body = "a".repeat(10 * 1024 * 1024);
    for _ in 0..3 {
        engine
            .send_message(&SendMessageReq {
                queue_url: src.queue_url.clone(),
                message_body: body.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
    }

    let first = client
        .receive_message(&ReceiveMessageReq {
            queue_url: src.queue_url.clone(),
            max_number_of_messages: Some(10),
            visibility_timeout: Some(30),
            attribute_names: vec!["All".into()],
            ..Default::default()
        })
        .await
        .expect("first batch must fit under 24 MiB wire cap");
    assert_eq!(first.messages.len(), 2);
    assert!(
        serde_json::to_vec(&ReceiveMessageResp {
            messages: first.messages.clone(),
        })
        .unwrap()
        .len()
            < MAX_SQS_WIRE_FRAME_BYTES
    );
    for msg in first.messages {
        assert_eq!(
            msg.attributes
                .get("ApproximateReceiveCount")
                .map(String::as_str),
            Some("1")
        );
        client
            .delete_message(&DeleteMessageReq {
                queue_url: src.queue_url.clone(),
                receipt_handle: msg.receipt_handle,
            })
            .await
            .unwrap();
    }

    // Remaining 1 message must remain Ready with receive_count == 0 and deliver cleanly next.
    let second = client
        .receive_message(&ReceiveMessageReq {
            queue_url: src.queue_url.clone(),
            max_number_of_messages: Some(10),
            visibility_timeout: Some(30),
            attribute_names: vec!["All".into()],
            ..Default::default()
        })
        .await
        .expect("deferred message must deliver cleanly");
    assert_eq!(second.messages.len(), 1);
    for msg in second.messages {
        assert_eq!(
            msg.attributes
                .get("ApproximateReceiveCount")
                .map(String::as_str),
            Some("1")
        );
        client
            .delete_message(&DeleteMessageReq {
                queue_url: src.queue_url.clone(),
                receipt_handle: msg.receipt_handle,
            })
            .await
            .unwrap();
    }

    let dlq_check = client
        .receive_message(&ReceiveMessageReq {
            queue_url: dlq.queue_url.clone(),
            max_number_of_messages: Some(10),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(dlq_check.messages.is_empty());
}

#[test]
fn fifo_full_working_set_spill_and_budget_deferral_respects_resident_cap() {
    let dir = tempfile::tempdir().unwrap();
    let group = Group::create_image(dir.path().join("sqs-cap.img"), 64 << 20).unwrap();
    let store = Arc::new(Store::new(group, Limits::default()).unwrap());
    let slab: Arc<dyn SlabPort> = Arc::new(MemSlab::default());
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(1_700_000_000_000));
    let now_ms = clock.now_ms();
    let wheel = Arc::new(Mutex::new(TimingWheel::new(now_ms)));
    let wake = Arc::new(tokio::sync::Notify::new());

    let queue = QueueRecord {
        storage_key: "root/cap-budget.fifo".into(),
        pk: "root/cap-budget.fifo".into(),
        namespace: "root".into(),
        queue_name: "cap-budget.fifo".into(),
        queue_arn: "arn:aws:sqs:us-east-1:000000000000:cap-budget.fifo".into(),
        queue_url: "https://sqs.us-east-1.gamja.local/root/cap-budget.fifo".into(),
        fifo: true,
        content_based_dedup: true,
        dedup_scope: "queue".into(),
        fifo_throughput_limit: "perQueue".into(),
        delay_seconds: 0,
        max_message_size: EXTENDED_MAX_MESSAGE_SIZE,
        message_retention_period: 300,
        receive_wait_time_seconds: 0,
        visibility_timeout: 30,
        policy: None,
        redrive_policy: Some(
            serde_json::json!({
                "deadLetterTargetArn": "arn:aws:sqs:us-east-1:000000000000:cap-budget-dlq.fifo",
                "maxReceiveCount": 1
            })
            .to_string(),
        ),
        dlq_target_arn: Some("arn:aws:sqs:us-east-1:000000000000:cap-budget-dlq.fifo".into()),
        redrive_allow_policy: None,
        tags: BTreeMap::new(),
        created_ts: now_ms / 1000,
        last_modified_ts: now_ms / 1000,
        last_purge_ms: 0,
        deleting: false,
        generation: 1,
        revision: 1,
    };

    const CAP: usize = 2;
    const TOTAL: usize = 5;
    let durable = CellDurableStore::new(Arc::clone(&store), Arc::clone(&slab));
    let rt = QueueRuntime::open_with_resident_cap(
        &queue,
        durable,
        Arc::clone(&wheel),
        Arc::clone(&wake),
        Arc::clone(&clock),
        CAP,
    )
    .unwrap();

    // Each 13 MiB message fits alone under the 24 MiB wire budget, while 2 messages (26 MiB)
    // exceed it, forcing `try_receive(max=4)` to defer the 2nd candidate via `requeue_uncommitted`.
    let pad = "x".repeat(13 * 1024 * 1024);
    for i in 0..TOTAL {
        rt.send_message(
            &queue,
            &SendMessageReq {
                queue_url: queue.queue_url.clone(),
                message_body: format!("fifo-{i}:{pad}"),
                message_group_id: Some("group-cap".into()),
                ..Default::default()
            },
        )
        .unwrap();
    }

    assert_eq!(rt.resident_non_inflight_count(), CAP);
    assert_eq!(rt.resident_message_count(), CAP);
    assert_eq!(rt.approximate_counts(), (TOTAL, 0, 0));

    // Drain all 5 messages with `max_number_of_messages = 4 > CAP`:
    // - Iteration 0 exercises full working set (2/2) + durable spill + budget deferral.
    // - Iterations 1..4 exercise partial working set (1/2) + live refill + budget deferral.
    for expected_idx in 0..TOTAL {
        let batch = rt
            .try_receive(
                &queue,
                &ReceiveMessageReq {
                    queue_url: queue.queue_url.clone(),
                    max_number_of_messages: Some(4),
                    visibility_timeout: Some(30),
                    attribute_names: vec!["All".into()],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(batch.len(), 1, "wire budget must admit exactly 1 message");
        assert!(
            batch[0].body.starts_with(&format!("fifo-{expected_idx}:")),
            "FIFO order violated at index {expected_idx}"
        );
        assert_eq!(
            batch[0]
                .attributes
                .get("ApproximateReceiveCount")
                .map(String::as_str),
            Some("1"),
            "deferred message must not advance receive_count toward maxReceiveCount=1 redrive"
        );
        assert!(
            rt.resident_non_inflight_count() <= CAP,
            "resident non-inflight count {} exceeded cap {CAP} after budget deferral at idx {expected_idx}",
            rt.resident_non_inflight_count()
        );

        rt.delete_message(&queue, &batch[0].receipt_handle).unwrap();
        assert!(
            rt.resident_non_inflight_count() <= CAP,
            "resident non-inflight count {} exceeded cap {CAP} after delete at idx {expected_idx}",
            rt.resident_non_inflight_count()
        );
        assert!(
            rt.resident_message_count() <= CAP,
            "resident message count {} exceeded cap {CAP} after delete at idx {expected_idx}",
            rt.resident_message_count()
        );
    }

    assert_eq!(rt.approximate_counts(), (0, 0, 0));
    assert_eq!(rt.resident_non_inflight_count(), 0);
    assert_eq!(rt.resident_message_count(), 0);
    assert_eq!(wheel.lock().active_count(), 0);
}
