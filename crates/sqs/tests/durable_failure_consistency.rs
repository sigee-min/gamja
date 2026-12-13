#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Deterministic fault-injection regressions for #516: ReceiveMessage, DeleteMessage and
//! ChangeMessageVisibility publish runtime state (indexes, counters, visibility timers) only after
//! their durable write commits. A storage failure leaves the runtime exactly as before, a retry
//! re-attempts the durable operation, and a restarted runtime agrees with the persisted record.

use bytes::Bytes;
use contracts::{
    slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabPort},
    sqs::{ReceiveMessageReq, SendMessageReq, SqsErrorCode, SqsMessage, SqsResult},
    storage::KvDurabilityPort,
};
use model::{
    Error, Result as ModelResult,
    binary::{Endian, seal_versioned_frame},
    cdc::Sketch,
    time::Clock,
};
use parking_lot::Mutex;
use sqs::{
    catalog::QueueRecord,
    cell::{
        QueueRuntime,
        codec::{MoveClaim, SQS_CELL_RECORD_MAGIC},
        store::{CellDurableStore, msg_key, queue_hash},
        wheel::TimingWheel,
    },
};
use std::{
    collections::{BTreeMap, HashMap},
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;
use volume::{KvOp, Limits, Store, device::Group};

const VIS_SECS: u32 = 30;
/// Large enough to spill to `SlabPort`, so payload release and read failures are observable.
const BODY_BYTES: usize = 5 * 1024;

struct ManualClock(AtomicU64);

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Refcounted slab whose reads can be failed on demand.
#[derive(Default)]
struct FaultySlab {
    blobs: Mutex<HashMap<[u8; 32], (usize, Bytes)>>,
    next_id: AtomicU64,
    releases: AtomicUsize,
    fail_get: AtomicBool,
}

impl FaultySlab {
    fn live(&self) -> usize {
        self.blobs.lock().len()
    }

    fn drop_ref(&self, cid: &[u8; 32]) {
        let mut g = self.blobs.lock();
        if let Some((rc, _)) = g.get_mut(cid) {
            if *rc <= 1 {
                g.remove(cid);
            } else {
                *rc -= 1;
            }
        }
    }
}

impl SlabPort for FaultySlab {
    fn put(&self, raw: &[u8]) -> ModelResult<ExtentPtr> {
        let cid = ContentId::from_bytes(raw);
        self.blobs
            .lock()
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

    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> ModelResult<Vec<ExtentPtr>> {
        chunks.iter().map(|(raw, _)| self.put(raw)).collect()
    }

    fn put_stream(&self, input: &mut dyn Read) -> ModelResult<Vec<ExtentPtr>> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        Ok(vec![self.put(&buf)?])
    }

    fn put_aligned(&self, raw: &[u8], _frame_bytes: usize) -> ModelResult<Vec<ExtentPtr>> {
        Ok(vec![self.put(raw)?])
    }

    fn pin(&self, ptr: &ExtentPtr) -> ModelResult<ExtentPtr> {
        let mut g = self.blobs.lock();
        let (rc, _) = g.get_mut(&ptr.content_id.0).ok_or(Error::NotFound)?;
        *rc += 1;
        Ok(*ptr)
    }

    fn get(&self, ptr: &ExtentPtr) -> ModelResult<Bytes> {
        if self.fail_get.load(Ordering::SeqCst) {
            return Err(Error::Io(std::io::Error::other(
                "injected slab read failure",
            )));
        }
        self.blobs
            .lock()
            .get(&ptr.content_id.0)
            .map(|(_, b)| b.clone())
            .ok_or(Error::NotFound)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> ModelResult<Vec<Bytes>> {
        ptrs.iter().map(|p| self.get(p)).collect()
    }

    fn release(&self, ptr: &ExtentPtr) -> ModelResult<()> {
        self.releases.fetch_add(1, Ordering::SeqCst);
        self.drop_ref(&ptr.content_id.0);
        Ok(())
    }

    fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> ModelResult<()> {
        for (_, ptr) in items {
            self.release(ptr)?;
        }
        Ok(())
    }

    fn compact(&self) -> ModelResult<CompactReport> {
        Ok(CompactReport::default())
    }
}

/// Durability port failing every write (`before_write`) while armed.
#[derive(Default)]
struct FaultyWrites(AtomicBool);

impl FaultyWrites {
    fn arm(&self, fail: bool) {
        self.0.store(fail, Ordering::SeqCst);
    }
}

impl KvDurabilityPort for FaultyWrites {
    fn before_write(&self, _scope_id: u64) -> ModelResult<()> {
        if self.0.load(Ordering::SeqCst) {
            return Err(Error::Io(std::io::Error::other(
                "injected durable write failure",
            )));
        }
        Ok(())
    }

    fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> ModelResult<bool> {
        Ok(false)
    }

    fn after_commit(&self, _scope_id: u64, _generation: u64) -> ModelResult<()> {
        Ok(())
    }
}

struct Harness {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    slab: Arc<FaultySlab>,
    writes: Arc<FaultyWrites>,
    clock: Arc<ManualClock>,
    queue: QueueRecord,
}

impl Harness {
    fn new(name: &str, fifo: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            Store::new(
                Group::create_image(dir.path().join("sqs.img"), 32 << 20).unwrap(),
                Limits::default(),
            )
            .unwrap(),
        );
        let now = 1_000_000;
        Self {
            _dir: dir,
            store,
            slab: Arc::new(FaultySlab::default()),
            writes: Arc::new(FaultyWrites::default()),
            clock: Arc::new(ManualClock(AtomicU64::new(now))),
            queue: make_queue(name, fifo, now),
        }
    }

    /// Open a runtime (a fresh open models a process restart) with its own timing wheel.
    fn open(&self) -> (QueueRuntime, Arc<Mutex<TimingWheel>>) {
        let wheel = Arc::new(Mutex::new(TimingWheel::new(self.clock.now_ms())));
        let durable = CellDurableStore::with_durability(
            Arc::clone(&self.store),
            self.slab.clone(),
            self.writes.clone(),
        );
        let clock: Arc<dyn Clock> = self.clock.clone();
        let rt = QueueRuntime::open(
            &self.queue,
            durable,
            Arc::clone(&wheel),
            Arc::new(Notify::new()),
            clock,
        )
        .unwrap();
        (rt, wheel)
    }

    fn send(&self, rt: &QueueRuntime, body: &str, group: Option<&str>) {
        rt.send_message(
            &self.queue,
            &SendMessageReq {
                queue_url: self.queue.queue_url.clone(),
                message_body: body.to_owned(),
                message_group_id: group.map(str::to_owned),
                message_deduplication_id: group.map(|_| body[..8].to_owned()),
                ..Default::default()
            },
        )
        .unwrap();
    }

    fn receive(&self, rt: &QueueRuntime, max: u32) -> SqsResult<Vec<SqsMessage>> {
        rt.try_receive(
            &self.queue,
            &ReceiveMessageReq {
                queue_url: self.queue.queue_url.clone(),
                max_number_of_messages: Some(max),
                visibility_timeout: Some(VIS_SECS),
                attribute_names: vec!["ApproximateReceiveCount".into()],
                ..Default::default()
            },
        )
    }

    fn advance_secs(&self, secs: u64) {
        self.clock.0.fetch_add(secs * 1000, Ordering::SeqCst);
    }

    /// Fire every due timer of `wheel` against `rt`, returning how many fired.
    fn fire_due(&self, rt: &QueueRuntime, wheel: &Mutex<TimingWheel>) -> usize {
        let due = wheel.lock().advance(self.clock.now_ms());
        for entry in &due {
            rt.handle_timer_event(&self.queue, entry).unwrap();
        }
        due.len()
    }
}

fn make_queue(name: &str, fifo: bool, now_ms: u64) -> QueueRecord {
    QueueRecord {
        storage_key: format!("root/{name}"),
        pk: format!("root/{name}"),
        namespace: "root".into(),
        queue_name: name.into(),
        queue_arn: format!("arn:aws:sqs:us-east-1:000000000000:{name}"),
        queue_url: format!("https://sqs.us-east-1.gamja.local/root/{name}"),
        fifo,
        content_based_dedup: false,
        dedup_scope: "queue".into(),
        fifo_throughput_limit: "perQueue".into(),
        delay_seconds: 0,
        max_message_size: 262_144,
        message_retention_period: 345_600,
        receive_wait_time_seconds: 0,
        visibility_timeout: VIS_SECS,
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

fn body(tag: char) -> String {
    std::iter::repeat_n(tag, BODY_BYTES).collect()
}

fn receive_count(msg: &SqsMessage) -> &str {
    msg.attributes["ApproximateReceiveCount"].as_str()
}

#[test]
fn failed_receive_commit_leaves_fifo_messages_ready_in_order() {
    let h = Harness::new("recv-commit.fifo", true);
    let (rt, wheel) = h.open();
    h.send(&rt, &body('a'), Some("g"));
    h.send(&rt, &body('b'), Some("g"));

    h.writes.arm(true);
    assert!(h.receive(&rt, 10).is_err());
    assert_eq!(
        rt.approximate_counts(),
        (2, 0, 0),
        "nothing published inflight"
    );
    assert_eq!(
        wheel.lock().active_count(),
        0,
        "no visibility timer without a commit"
    );

    h.writes.arm(false);
    let batch = h.receive(&rt, 10).unwrap();
    let bodies: Vec<char> = batch
        .iter()
        .map(|m| m.body.chars().next().unwrap())
        .collect();
    assert_eq!(
        bodies,
        ['a', 'b'],
        "group order survives the failed receive"
    );
    assert!(
        batch.iter().all(|m| receive_count(m) == "1"),
        "failed receive never counted"
    );
    assert_eq!(rt.approximate_counts(), (0, 2, 0));
    assert_eq!(wheel.lock().active_count(), 2);
}

#[test]
fn failed_receive_payload_read_leaves_message_ready() {
    let h = Harness::new("recv-read", false);
    let (rt, wheel) = h.open();
    h.send(&rt, &body('r'), None);

    h.slab.fail_get.store(true, Ordering::SeqCst);
    assert!(h.receive(&rt, 1).is_err());
    assert_eq!(rt.approximate_counts(), (1, 0, 0));
    assert_eq!(wheel.lock().active_count(), 0);
    assert_eq!(
        rt.resident_non_inflight_count(),
        1,
        "tentative reservation released"
    );

    h.slab.fail_get.store(false, Ordering::SeqCst);
    let batch = h.receive(&rt, 1).unwrap();
    assert_eq!(batch.len(), 1);
    assert_eq!(receive_count(&batch[0]), "1");
}

#[test]
fn failed_delete_keeps_receipt_retryable_and_restart_agrees_with_store() {
    let h = Harness::new("delete-fail", false);
    let (rt, wheel) = h.open();
    h.send(&rt, &body('d'), None);
    let receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;

    h.writes.arm(true);
    assert!(rt.delete_message(&h.queue, &receipt).is_err());
    assert!(
        rt.delete_message(&h.queue, &receipt).is_err(),
        "a retry must re-attempt the durable delete, never report success"
    );
    assert_eq!(rt.approximate_counts(), (0, 1, 0));
    assert_eq!(wheel.lock().active_count(), 1, "visibility timer kept");
    assert_eq!(
        (h.slab.live(), h.slab.releases.load(Ordering::SeqCst)),
        (1, 0)
    );

    // A restart after the failed delete still owns the durable inflight message.
    let (restarted, _) = h.open();
    assert_eq!(restarted.approximate_counts(), (0, 1, 0));
    drop(restarted);

    h.writes.arm(false);
    rt.delete_message(&h.queue, &receipt).unwrap();
    rt.delete_message(&h.queue, &receipt).unwrap();
    assert_eq!(rt.approximate_counts(), (0, 0, 0));
    assert_eq!(
        wheel.lock().active_count(),
        0,
        "timer cancelled after the commit"
    );
    assert_eq!(
        (h.slab.live(), h.slab.releases.load(Ordering::SeqCst)),
        (0, 1),
        "payload released exactly once"
    );

    h.advance_secs(u64::from(VIS_SECS) + 1);
    let (restarted, _) = h.open();
    assert_eq!(restarted.approximate_counts(), (0, 0, 0));
    assert!(
        h.receive(&restarted, 10).unwrap().is_empty(),
        "deleted message never reappears"
    );
}

#[test]
fn failed_change_visibility_preserves_prior_timer_and_durable_deadline() {
    let h = Harness::new("visibility-fail", false);
    let (rt, wheel) = h.open();
    h.send(&rt, &body('v'), None);
    let receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;

    h.writes.arm(true);
    assert!(rt.change_visibility(&h.queue, &receipt, 600).is_err());
    assert!(rt.change_visibility(&h.queue, &receipt, 0).is_err());
    assert_eq!(rt.approximate_counts(), (0, 1, 0));
    assert_eq!(
        wheel.lock().active_count(),
        1,
        "prior visibility timer kept"
    );
    h.writes.arm(false);

    // A restart reloads the original durable deadline, not the failed extension.
    let (restarted, restarted_wheel) = h.open();
    h.advance_secs(u64::from(VIS_SECS) + 1);
    assert_eq!(h.fire_due(&restarted, &restarted_wheel), 1);
    assert_eq!(restarted.approximate_counts(), (1, 0, 0));
    drop(restarted);

    // The live runtime's original timer still makes the message visible again.
    assert_eq!(h.fire_due(&rt, &wheel), 1);
    assert_eq!(rt.approximate_counts(), (1, 0, 0));
    let again = h.receive(&rt, 1).unwrap();
    assert_eq!(receive_count(&again[0]), "2");
    let stale = rt.change_visibility(&h.queue, &receipt, 60).unwrap_err();
    assert_eq!(stale.code, SqsErrorCode::MessageNotInflight);
}

#[test]
fn committed_change_visibility_swaps_timer_and_zero_timeout_requeues() {
    let h = Harness::new("visibility-ok", false);
    let (rt, wheel) = h.open();
    h.send(&rt, &body('s'), None);
    let receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;

    rt.change_visibility(&h.queue, &receipt, 600).unwrap();
    assert_eq!(
        wheel.lock().active_count(),
        1,
        "old timer replaced, not duplicated"
    );
    h.advance_secs(u64::from(VIS_SECS) + 1);
    assert_eq!(
        h.fire_due(&rt, &wheel),
        0,
        "extended deadline is authoritative"
    );
    assert_eq!(rt.approximate_counts(), (0, 1, 0));

    rt.change_visibility(&h.queue, &receipt, 0).unwrap();
    assert_eq!(wheel.lock().active_count(), 0);
    assert_eq!(rt.approximate_counts(), (1, 0, 0));
    assert_eq!(receive_count(&h.receive(&rt, 1).unwrap()[0]), "2");
}

#[test]
fn standard_sends_ignore_the_public_deduplication_id() {
    let h = Harness::new("std-public-dedup", false);
    let (rt, _) = h.open();
    let mut req = SendMessageReq {
        queue_url: h.queue.queue_url.clone(),
        message_body: body('a'),
        message_deduplication_id: Some("redrive:_gamja/_gamja.function.dlq.acct:msg-1".into()),
        ..Default::default()
    };

    let first = rt.send_message(&h.queue, &req).unwrap();
    req.message_body = body('b');
    let second = rt.send_message(&h.queue, &req).unwrap();
    assert_ne!(first.message_id, second.message_id);
    drop(rt);

    let (reopened, _) = h.open();
    let mut received = h.receive(&reopened, 2).unwrap();
    received.sort_by(|a, b| a.body.cmp(&b.body));
    assert_eq!(received.len(), 2);
    assert_eq!(
        (&received[0].message_id, &received[0].body),
        (&first.message_id, &body('a'))
    );
    assert_eq!(
        (&received[1].message_id, &received[1].body),
        (&second.message_id, &body('b'))
    );
    for message in received {
        reopened
            .delete_message(&h.queue, &message.receipt_handle)
            .unwrap();
    }
    assert_eq!(reopened.approximate_counts(), (0, 0, 0));
    assert_eq!(h.slab.live(), 0);
}

#[test]
fn opens_prior_v1_message_and_accepts_its_active_receipt() {
    let h = Harness::new("legacy-v1-receipt", false);
    // The prior v1 JSON layout omitted receipt_gen and move_claim, including for inflight rows.
    let payload = br#"{"Message":{
        "seq":42,"cell":3,"message_id":"legacy-message","sent_ts_ms":1000000,
        "visible_at_ms":1030000,"receive_count":1,
        "first_receive_ts_ms":1000000,"last_receive_ts_ms":1000000,
        "group_id":null,"dedup_id":null,"sequence_number":null,
        "md5_of_body":"5d41402abc4b2a76b9719d911017c592","md5_of_attributes":null,
        "md5_of_system_attributes":null,"message_attributes":{},"message_system_attributes":{},
        "payload":{"Inline":[104,101,108,108,111]}
    }}"#;
    let frame = seal_versioned_frame(
        SQS_CELL_RECORD_MAGIC,
        1,
        Endian::Big,
        payload.len() + 4,
        |w| w.write_bytes_u32(payload, 512 * 1024, "sqs_cell", Endian::Big),
    )
    .unwrap();
    let qhash = queue_hash(&h.queue.pk);
    let key = msg_key(&qhash, 3, 42);
    h.store
        .commit_kv_ops(&[KvOp::Put(&key, &frame)], Duration::from_secs(5))
        .unwrap();

    let (reopened, wheel) = h.open();
    assert_eq!(reopened.approximate_counts(), (0, 1, 0));
    assert_eq!(wheel.lock().active_count(), 1);

    let legacy_receipt = format!("{}:3:42:1", model::hex::encode(h.queue.pk.as_bytes()));
    reopened
        .change_visibility(&h.queue, &legacy_receipt, 60)
        .unwrap();
    let durable = CellDurableStore::new(h.store.clone(), h.slab.clone());
    let updated = durable.get_message(&qhash, 3, 42).unwrap().unwrap();
    assert_eq!(updated.receipt_gen, 1);
    assert_eq!(updated.move_claim, MoveClaim::None);
    assert_eq!(updated.visible_at_ms, 1_060_000);
    reopened.delete_message(&h.queue, &legacy_receipt).unwrap();
    assert_eq!(reopened.approximate_counts(), (0, 0, 0));
    assert!(durable.get_message(&qhash, 3, 42).unwrap().is_none());
}

#[test]
fn persisted_receipt_gen_preserves_active_receipt_and_fences_prior_receipt_across_restart() {
    let h = Harness::new("receipt-gen-restart", false);
    let (rt, wheel) = h.open();
    h.send(&rt, &body('g'), None);

    let first_receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;
    h.advance_secs(u64::from(VIS_SECS) + 1);
    assert_eq!(h.fire_due(&rt, &wheel), 1);

    // Second delivery advances the durable receipt generation.
    let second_receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;
    assert_ne!(first_receipt, second_receipt);
    drop(rt);

    let (restarted, restarted_wheel) = h.open();
    assert_eq!(restarted.approximate_counts(), (0, 1, 0));
    assert_eq!(restarted_wheel.lock().active_count(), 1);

    // Prior receipt stays fenced across restart.
    assert_eq!(
        restarted
            .change_visibility(&h.queue, &first_receipt, 60)
            .unwrap_err()
            .code,
        SqsErrorCode::MessageNotInflight
    );
    assert_eq!(
        restarted
            .delete_message(&h.queue, &first_receipt)
            .unwrap_err()
            .code,
        SqsErrorCode::ReceiptHandleIsInvalid
    );

    // Current active receipt survives restart for renewal and deletion.
    restarted
        .change_visibility(&h.queue, &second_receipt, 120)
        .unwrap();
    restarted.delete_message(&h.queue, &second_receipt).unwrap();
    assert_eq!(restarted.approximate_counts(), (0, 0, 0));
    assert_eq!(h.slab.live(), 0);
}
