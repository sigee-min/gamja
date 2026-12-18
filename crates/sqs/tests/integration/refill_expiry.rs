use crate::support::{create_store, make_queue};
use contracts::{sqs::ReceiveMessageReq, test_support::ContentSlab};
use model::time::{Clock, ManualClock};
use parking_lot::Mutex;
use sqs::cell::{
    NUM_CELLS, QueueRuntime,
    codec::{MoveClaim, PayloadStorage, StoredMessageRecord},
    store::{CellDurableStore, queue_hash},
    wheel::TimingWheel,
};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};

fn stored_rec(
    seq: u64,
    id: String,
    now_ms: u64,
    visible_at_ms: u64,
    body: String,
) -> StoredMessageRecord {
    StoredMessageRecord {
        seq,
        cell: 0,
        message_id: id,
        sent_ts_ms: now_ms,
        visible_at_ms,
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
    }
}

#[tokio::test]
async fn immediately_visible_standard_message_behind_full_delayed_working_set() {
    let dir = tempfile::tempdir().unwrap();
    let store = create_store(dir.path(), "delayed-head-of-line.img", 32);
    let clock = ManualClock::arc(1_000_000);
    let now_ms = clock.now_ms();
    let queue = make_queue("std-delayed-hol", false, 3600, now_ms);
    let wheel = Arc::new(Mutex::new(TimingWheel::new(now_ms)));

    let (cap, delayed_total, immediate_total) = (2usize, 540usize, 4usize);
    let durable = CellDurableStore::new(store, Arc::new(ContentSlab::default()));
    let live = durable.open_generation(queue_hash(&queue.pk)).unwrap();
    for i in 0..delayed_total {
        durable
            .put_message(
                &live,
                &stored_rec(
                    (i + 1) as u64,
                    format!("delayed-id-{i}"),
                    now_ms,
                    now_ms + 60_000,
                    format!("delayed-{i}"),
                ),
            )
            .unwrap();
    }
    for i in 0..immediate_total {
        durable
            .put_message(
                &live,
                &stored_rec(
                    (delayed_total + i + 1) as u64,
                    format!("immediate-id-{i}"),
                    now_ms,
                    now_ms,
                    format!("immediate-{i}"),
                ),
            )
            .unwrap();
    }

    let rt = QueueRuntime::open_with_resident_cap(
        &queue,
        durable,
        Arc::clone(&wheel),
        Arc::new(tokio::sync::Notify::new()),
        clock.clone() as Arc<dyn Clock>,
        cap,
    )
    .unwrap();
    assert_eq!(rt.resident_message_count(), cap);

    let recv = || {
        rt.try_receive(
            &queue,
            &ReceiveMessageReq {
                queue_url: queue.queue_url.clone(),
                max_number_of_messages: Some(10),
                visibility_timeout: Some(30),
                ..Default::default()
            },
        )
        .unwrap()
    };

    let mut got_immediate = HashSet::new();
    for _ in 0..16 {
        for msg in recv() {
            assert!(
                msg.body.starts_with("immediate-"),
                "delayed early: {}",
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

    clock.advance_ms(61_000);
    for entry in wheel.lock().advance(clock.now_ms()) {
        rt.handle_timer_event(&queue, &entry).unwrap();
    }

    let mut got_delayed = HashSet::new();
    for _ in 0..600 {
        let batch = recv();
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
