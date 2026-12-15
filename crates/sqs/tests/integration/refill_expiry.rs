#![allow(clippy::unwrap_used, clippy::expect_used)]

use contracts::sqs::{ReceiveMessageReq, SendMessageReq};
use model::time::Clock;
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
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use volume::{Limits, Store, device::Group};

struct ManualClock(AtomicU64);

impl ManualClock {
    fn new(now_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(now_ms)))
    }

    fn advance_ms(&self, delta: u64) {
        self.0.fetch_add(delta, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

use contracts::test_support::ContentSlab;

use contracts::test_support::LocalDurability;

fn make_queue(name: &str, fifo: bool, retention_secs: u32, now_ms: u64) -> QueueRecord {
    QueueRecord {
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
        message_retention_period: retention_secs,
        receive_wait_time_seconds: 0,
        visibility_timeout: 30,
        policy: None,
        redrive_policy: None,
        dlq_target_arn: None,
        redrive_allow_policy: None,
        tags: BTreeMap::new(),
        created_ts: now_ms / 1000,
        last_modified_ts: now_ms / 1000,
        last_purge_ms: 0,
        deleting: false,
        generation: 1,
        revision: 1,
    }
}

fn open_test_store(dir: &tempfile::TempDir, name: &str) -> Arc<Store> {
    Arc::new(
        Store::new(
            Group::create_image(dir.path().join(name), 32 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    )
}

#[tokio::test]
async fn immediately_visible_standard_message_behind_full_delayed_working_set() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(&dir, "delayed-head-of-line.img");
    let slab = Arc::new(ContentSlab::default());
    let clock = ManualClock::new(1_000_000);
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

#[tokio::test]
async fn refill_expiry_partial_chunk_failure_releases_confirmed_chunk_only() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(&dir, "refill-expiry-partial-chunk.img");
    let slab = Arc::new(ContentSlab::default());
    let durability = Arc::new(LocalDurability::default());
    let clock = ManualClock::new(1_000_000);
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let queue = make_queue("refill-partial-chunk.fifo", true, 60, clock.now_ms());
    let wheel = Arc::new(Mutex::new(TimingWheel::new(clock.now_ms())));
    let wake = Arc::new(tokio::sync::Notify::new());

    let durable =
        CellDurableStore::with_durability(Arc::clone(&store), slab.clone(), durability.clone());
    let rt = QueueRuntime::open_with_resident_cap(
        &queue,
        durable,
        Arc::clone(&wheel),
        Arc::clone(&wake),
        clock_dyn,
        1,
    )
    .unwrap();

    // Send 1 resident + 300 spilled slab-backed messages in the same FIFO group (same cell):
    // 300 > 256-key delete chunk so refill expiry commits chunk 0 (256) then chunk 1 (44).
    let spilled_total = 300usize;
    let pad = "z".repeat(5 * 1024);
    for idx in 1..=(spilled_total + 1) {
        rt.send_message(
            &queue,
            &SendMessageReq {
                queue_url: queue.queue_url.clone(),
                message_body: format!("chunk-msg-{idx}:{pad}"),
                message_group_id: Some("g1".into()),
                message_deduplication_id: Some(format!("dedup-{idx}")),
                ..Default::default()
            },
        )
        .unwrap();
    }
    assert_eq!(slab.live(), spilled_total + 1);

    // Pop msg 1 into Inflight so the cell has a free non-inflight slot for refill.
    let first = rt
        .try_receive(
            &queue,
            &ReceiveMessageReq {
                queue_url: queue.queue_url.clone(),
                max_number_of_messages: Some(1),
                visibility_timeout: Some(300),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(first.len(), 1);

    // Expire all 300 spilled messages; allow chunk 0 (256 keys) to commit and fail chunk 1 (44 keys).
    clock.advance_ms(61_000);
    durability
        .before
        .fail_io_after(1, "injected durable delete failure");
    let err = rt.try_receive(
        &queue,
        &ReceiveMessageReq {
            queue_url: queue.queue_url.clone(),
            max_number_of_messages: Some(1),
            visibility_timeout: Some(30),
            ..Default::default()
        },
    );
    assert!(err.is_err(), "chunk 1 failure must surface to caller");
    assert_eq!(
        slab.releases(),
        256,
        "confirmed chunk 0 slab payloads must be released immediately"
    );
    assert_eq!(
        slab.live(),
        1 + (spilled_total - 256),
        "uncommitted chunk 1 slab payloads must remain live"
    );

    // Clear failure and retry: refill must resume at chunk 1, delete it, and release its 44 slabs.
    durability.before.clear();
    let retry = rt
        .try_receive(
            &queue,
            &ReceiveMessageReq {
                queue_url: queue.queue_url.clone(),
                max_number_of_messages: Some(1),
                visibility_timeout: Some(30),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(retry.is_empty());
    assert_eq!(slab.releases(), spilled_total);
    assert_eq!(slab.live(), 1);
}

#[tokio::test]
async fn refill_expiry_failed_delete_preserves_slab_and_retry_state() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(&dir, "refill-expiry-fail.img");
    let slab = Arc::new(ContentSlab::default());
    let durability = Arc::new(LocalDurability::default());
    let clock = ManualClock::new(1_000_000);
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let queue = make_queue("refill-fail.fifo", true, 60, clock.now_ms());
    let wheel = Arc::new(Mutex::new(TimingWheel::new(clock.now_ms())));
    let wake = Arc::new(tokio::sync::Notify::new());

    let durable =
        CellDurableStore::with_durability(Arc::clone(&store), slab.clone(), durability.clone());
    let rt = QueueRuntime::open_with_resident_cap(
        &queue,
        durable,
        Arc::clone(&wheel),
        Arc::clone(&wake),
        clock_dyn,
        1,
    )
    .unwrap();

    // Send two slab-spilled (>4 KiB) FIFO messages in the same group (same cell, cap = 1):
    // seq 1 is resident, seq 2 is spilled in durable KV.
    let big_body = "x".repeat(5 * 1024);
    for idx in 1..=2 {
        rt.send_message(
            &queue,
            &SendMessageReq {
                queue_url: queue.queue_url.clone(),
                message_body: format!("m{idx}:{big_body}"),
                message_group_id: Some("g1".into()),
                message_deduplication_id: Some(format!("dedup-{idx}")),
                ..Default::default()
            },
        )
        .unwrap();
    }
    assert_eq!(slab.live(), 2);

    // Pop msg 1 into Inflight so the cell has a free non-inflight slot while msg 2 is spilled.
    let first = rt
        .try_receive(
            &queue,
            &ReceiveMessageReq {
                queue_url: queue.queue_url.clone(),
                max_number_of_messages: Some(1),
                visibility_timeout: Some(300),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(first.len(), 1);

    // Expire msg 2 and inject durable delete failure during refill.
    clock.advance_ms(61_000);
    durability
        .before
        .fail_io_after(0, "injected durable delete failure");
    let err = rt.try_receive(
        &queue,
        &ReceiveMessageReq {
            queue_url: queue.queue_url.clone(),
            max_number_of_messages: Some(1),
            visibility_timeout: Some(30),
            ..Default::default()
        },
    );
    assert!(
        err.is_err(),
        "refill expiry must surface durable delete failure"
    );
    assert_eq!(
        slab.releases(),
        0,
        "slab payload must NOT be released when durable delete fails"
    );
    assert_eq!(slab.live(), 2);

    // Clear failure and retry: refill must revisit the preserved spill cursor, delete KV, and release slab.
    durability.before.clear();
    let retry = rt
        .try_receive(
            &queue,
            &ReceiveMessageReq {
                queue_url: queue.queue_url.clone(),
                max_number_of_messages: Some(1),
                visibility_timeout: Some(30),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(retry.is_empty());
    assert_eq!(slab.releases(), 1);
    assert_eq!(slab.live(), 1);
}

#[tokio::test]
async fn cold_open_expiry_failed_delete_preserves_slab_and_retry_state() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(&dir, "cold-open-expiry-fail.img");
    let slab = Arc::new(ContentSlab::default());
    let durability = Arc::new(LocalDurability::default());
    let clock = ManualClock::new(1_000_000);
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let queue = make_queue("cold-open-fail.fifo", true, 60, clock.now_ms());
    let wheel = Arc::new(Mutex::new(TimingWheel::new(clock.now_ms())));
    let wake = Arc::new(tokio::sync::Notify::new());

    let durable1 =
        CellDurableStore::with_durability(Arc::clone(&store), slab.clone(), durability.clone());
    let rt1 = QueueRuntime::open_with_resident_cap(
        &queue,
        durable1,
        Arc::clone(&wheel),
        Arc::clone(&wake),
        Arc::clone(&clock_dyn),
        4,
    )
    .unwrap();
    rt1.send_message(
        &queue,
        &SendMessageReq {
            queue_url: queue.queue_url.clone(),
            message_body: "y".repeat(5 * 1024),
            message_group_id: Some("g1".into()),
            message_deduplication_id: Some("dedup-1".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(slab.live(), 1);
    drop(rt1);

    // Expire message and inject durable delete failure during cold open.
    clock.advance_ms(61_000);
    durability
        .before
        .fail_io_after(0, "injected durable delete failure");
    let durable2 =
        CellDurableStore::with_durability(Arc::clone(&store), slab.clone(), durability.clone());
    let rt2 = QueueRuntime::open_with_resident_cap(
        &queue,
        durable2,
        Arc::clone(&wheel),
        Arc::clone(&wake),
        clock_dyn,
        4,
    )
    .unwrap();
    assert_eq!(
        slab.releases(),
        0,
        "cold open must NOT release slab payload on failed durable delete"
    );
    assert_eq!(slab.live(), 1);

    // Clear failure and trigger receive/refill: retry state must delete KV and release slab.
    durability.before.clear();
    let batch = rt2
        .try_receive(
            &queue,
            &ReceiveMessageReq {
                queue_url: queue.queue_url.clone(),
                max_number_of_messages: Some(1),
                visibility_timeout: Some(30),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(batch.is_empty());
    assert_eq!(slab.releases(), 1);
    assert_eq!(slab.live(), 0);
}

#[tokio::test]
async fn receive_expiry_failed_delete_preserves_slab_and_retry_state() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(&dir, "receive-expiry-fail.img");
    let slab = Arc::new(ContentSlab::default());
    let durability = Arc::new(LocalDurability::default());
    let clock = ManualClock::new(1_000_000);
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let queue = make_queue("recv-fail.fifo", true, 60, clock.now_ms());
    let wheel = Arc::new(Mutex::new(TimingWheel::new(clock.now_ms())));
    let wake = Arc::new(tokio::sync::Notify::new());

    let durable =
        CellDurableStore::with_durability(Arc::clone(&store), slab.clone(), durability.clone());
    let rt = QueueRuntime::open_with_resident_cap(
        &queue,
        durable,
        Arc::clone(&wheel),
        Arc::clone(&wake),
        clock_dyn,
        4,
    )
    .unwrap();
    rt.send_message(
        &queue,
        &SendMessageReq {
            queue_url: queue.queue_url.clone(),
            message_body: "z".repeat(5 * 1024),
            message_group_id: Some("g1".into()),
            message_deduplication_id: Some("dedup-1".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(slab.live(), 1);

    // Expire the resident Ready message and inject durable delete failure at receive time.
    clock.advance_ms(61_000);
    durability
        .before
        .fail_io_after(0, "injected durable delete failure");
    let err = rt.try_receive(
        &queue,
        &ReceiveMessageReq {
            queue_url: queue.queue_url.clone(),
            max_number_of_messages: Some(1),
            visibility_timeout: Some(30),
            ..Default::default()
        },
    );
    assert!(
        err.is_err(),
        "receive expiry must surface durable delete failure"
    );
    assert_eq!(
        slab.releases(),
        0,
        "receive expiry must NOT release slab payload on failed durable delete"
    );
    assert_eq!(slab.live(), 1);

    // Clear failure and retry receive: restored Ready entry must delete KV and release slab.
    durability.before.clear();
    let batch = rt
        .try_receive(
            &queue,
            &ReceiveMessageReq {
                queue_url: queue.queue_url.clone(),
                max_number_of_messages: Some(1),
                visibility_timeout: Some(30),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(batch.is_empty());
    assert_eq!(slab.releases(), 1);
    assert_eq!(slab.live(), 0);
}
