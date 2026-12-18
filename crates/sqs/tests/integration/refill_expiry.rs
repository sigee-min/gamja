use crate::support::create_store;
use contracts::{
    sqs::ReceiveMessageReq,
    test_support::ContentSlab,
};
use model::time::{Clock, ManualClock};
use parking_lot::Mutex;
use sqs::{
    catalog::QueueRecord,
    cell::{
        NUM_CELLS, QueueRuntime,
        codec::{MoveClaim, PayloadStorage, StoredMessageRecord},
        store::{CellDurableStore, queue_hash},
        wheel::TimingWheel,
    },
};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};
use volume::Store;

fn make_queue(name: &str, fifo: bool, retention_secs: u32, now_ms: u64) -> QueueRecord {
    let mut q = crate::support::make_queue(name, fifo, retention_secs, now_ms);
    q.content_based_dedup = fifo;
    q
}

fn open_test_store(dir: &tempfile::TempDir, name: &str) -> Arc<Store> {
    create_store(dir.path(), name, 32)
}

#[tokio::test]
async fn immediately_visible_standard_message_behind_full_delayed_working_set() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(&dir, "delayed-head-of-line.img");
    let slab = Arc::new(ContentSlab::default());
    let clock = ManualClock::arc(1_000_000);
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let queue = make_queue("std-delayed-hol", false, 3600, clock.now_ms());
    let wheel = Arc::new(Mutex::new(TimingWheel::new(clock.now_ms())));
    let wake = Arc::new(tokio::sync::Notify::new());

    let cap = 2usize;
    let durable = CellDurableStore::new(Arc::clone(&store), slab);
    let live = durable.open_generation(queue_hash(&queue.pk)).unwrap();
    let now_ms = clock.now_ms();
    // Seed >16 scan pages (16 * 32 = 512) of delayed records in cell 0 ahead of immediately
    // visible messages so refill must advance forward scan progress past the delayed prefix.
    let delayed_total = 540usize;
    for i in 0..delayed_total {
        let body = format!("delayed-{i}");
        durable
            .put_message(
                &live,
                &StoredMessageRecord {
                    seq: (i + 1) as u64,
                    cell: 0,
                    message_id: format!("delayed-id-{i}"),
                    sent_ts_ms: now_ms,
                    visible_at_ms: now_ms + 60_000,
                    receive_count: 0,
                    first_receive_ts_ms: None,
                    last_receive_ts_ms: None,
                    receipt_gen: 1,
                    move_claim: MoveClaim::None,
                    execution: None,
                    group_id: None,
                    dedup_id: None,
                    sequence_number: None,
                    md5_of_body: "0".repeat(32),
                    md5_of_attributes: None,
                    md5_of_system_attributes: None,
                    message_attributes: BTreeMap::new(),
                    message_system_attributes: BTreeMap::new(),
                    payload: PayloadStorage::Inline(body.into_bytes()),
                },
            )
            .unwrap();
    }
    let immediate_total = 4usize;
    for i in 0..immediate_total {
        let body = format!("immediate-{i}");
        durable
            .put_message(
                &live,
                &StoredMessageRecord {
                    seq: (delayed_total + i + 1) as u64,
                    cell: 0,
                    message_id: format!("immediate-id-{i}"),
                    sent_ts_ms: now_ms,
                    visible_at_ms: now_ms,
                    receive_count: 0,
                    first_receive_ts_ms: None,
                    last_receive_ts_ms: None,
                    receipt_gen: 1,
                    move_claim: MoveClaim::None,
                    execution: None,
                    group_id: None,
                    dedup_id: None,
                    sequence_number: None,
                    md5_of_body: "0".repeat(32),
                    md5_of_attributes: None,
                    md5_of_system_attributes: None,
                    message_attributes: BTreeMap::new(),
                    message_system_attributes: BTreeMap::new(),
                    payload: PayloadStorage::Inline(body.into_bytes()),
                },
            )
            .unwrap();
    }

    let rt = QueueRuntime::open_with_resident_cap(
        &queue,
        durable,
        Arc::clone(&wheel),
        Arc::clone(&wake),
        clock_dyn,
        cap,
    )
    .unwrap();
    assert_eq!(rt.resident_message_count(), cap);

    // Subsequent receives must advance past the >16-page delayed prefix and deliver all ready
    // messages without waiting for delays.
    let mut got_immediate = HashSet::new();
    for _ in 0..16 {
        let batch = rt
            .try_receive(
                &queue,
                &ReceiveMessageReq {
                    queue_url: queue.queue_url.clone(),
                    max_number_of_messages: Some(10),
                    visibility_timeout: Some(30),
                    ..Default::default()
                },
            )
            .unwrap();
        for msg in batch {
            assert!(
                msg.body.starts_with("immediate-"),
                "delayed message received early: {}",
                msg.body
            );
            got_immediate.insert(msg.body);
            rt.delete_message(&queue, &msg.receipt_handle).unwrap();
        }
        if got_immediate.len() == immediate_total {
            break;
        }
    }
    assert_eq!(got_immediate.len(), immediate_total);
    assert!(rt.resident_message_count() <= cap * NUM_CELLS);

    // Advance past the 60s delay and fire due wheel timers: all delayed messages (including
    // those skipped past the scan window and evicted during refill) must become receivable.
    clock.advance_ms(61_000);
    let due = wheel.lock().advance(clock.now_ms());
    for entry in &due {
        rt.handle_timer_event(&queue, entry).unwrap();
    }

    let mut got_delayed = HashSet::new();
    for _ in 0..600 {
        let batch = rt
            .try_receive(
                &queue,
                &ReceiveMessageReq {
                    queue_url: queue.queue_url.clone(),
                    max_number_of_messages: Some(10),
                    visibility_timeout: Some(30),
                    ..Default::default()
                },
            )
            .unwrap();
        if batch.is_empty() {
            break;
        }
        for msg in batch {
            got_delayed.insert(msg.body);
            rt.delete_message(&queue, &msg.receipt_handle).unwrap();
        }
    }
    assert_eq!(got_delayed.len(), delayed_total);
}

