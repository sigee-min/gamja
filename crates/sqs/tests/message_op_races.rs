#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Deterministic barrier/hook concurrency regressions for the per-message operation gate:
//! 1. `delete_message` vs `handle_visibility_expire` + `try_receive` / DLQ redrive
//!    (no resurrection, no double slab release, no ghost Ready count or wedged FIFO lane).
//! 2. `change_visibility` vs `handle_visibility_expire` (no durable future `visible_at_ms`
//!    after expiry, and no stale popped timer expiring a freshly extended receipt).
//! 3. Concurrent `change_visibility` calls on the same receipt (KV commit order and runtime
//!    timer/Ready publish order always agree).

use bytes::Bytes;
use contracts::{
    slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabPort},
    sqs::{ReceiveMessageReq, SendMessageReq, SqsErrorCode, SqsMessage, SqsResult},
    storage::KvDurabilityPort,
};
use model::{Error, Result as ModelResult, cdc::Sketch, time::Clock};
use parking_lot::Mutex;
use sqs::{
    catalog::QueueRecord,
    cell::{
        QueueRuntime,
        codec::StoredMessageRecord,
        store::{CellDurableStore, msg_key},
        wheel::TimingWheel,
    },
};
use std::{
    collections::{BTreeMap, HashMap},
    io::Read,
    sync::{
        Arc, Barrier,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use tokio::sync::Notify;
use volume::{KvOp, Limits, Store, device::Group};

const VIS_SECS: u32 = 30;
const BODY_BYTES: usize = 5 * 1024;
type WriteHook = Box<dyn Fn() + Send + Sync>;

struct ManualClock(AtomicU64);

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
struct TrackingSlab {
    blobs: Mutex<HashMap<[u8; 32], (usize, Bytes)>>,
    next_id: AtomicU64,
    releases: AtomicUsize,
}

impl TrackingSlab {
    fn live(&self) -> usize {
        self.blobs.lock().len()
    }

    fn releases(&self) -> usize {
        self.releases.load(Ordering::SeqCst)
    }
}

impl SlabPort for TrackingSlab {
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
        let mut g = self.blobs.lock();
        if let Some((rc, _)) = g.get_mut(&ptr.content_id.0) {
            if *rc <= 1 {
                g.remove(&ptr.content_id.0);
            } else {
                *rc -= 1;
            }
        }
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

#[derive(Default)]
struct HookedDurability {
    before_calls: AtomicUsize,
    on_before_once: Mutex<Option<WriteHook>>,
    on_after_once: Mutex<Option<WriteHook>>,
}

impl HookedDurability {
    fn set_before_once(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.on_before_once.lock() = Some(Box::new(hook));
    }

    fn set_after_once(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.on_after_once.lock() = Some(Box::new(hook));
    }
}

impl KvDurabilityPort for HookedDurability {
    fn before_write(&self, _scope_id: u64) -> ModelResult<()> {
        self.before_calls.fetch_add(1, Ordering::SeqCst);
        let hook = self.on_before_once.lock().take();
        if let Some(f) = hook {
            f();
        }
        Ok(())
    }

    fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> ModelResult<bool> {
        Ok(false)
    }

    fn after_commit(&self, _scope_id: u64, _generation: u64) -> ModelResult<()> {
        let hook = self.on_after_once.lock().take();
        if let Some(f) = hook {
            f();
        }
        Ok(())
    }
}

struct Harness {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    slab: Arc<TrackingSlab>,
    durability: Arc<HookedDurability>,
    clock: Arc<ManualClock>,
    queue: QueueRecord,
}

impl Harness {
    fn new(name: &str, fifo: bool, redrive_policy: Option<String>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            Store::new(
                Group::create_image(dir.path().join("sqs.img"), 16 << 20).unwrap(),
                Limits::default(),
            )
            .unwrap(),
        );
        let now = 1_000_000;
        let mut queue = make_queue(name, fifo, now);
        queue.redrive_policy = redrive_policy;
        Self {
            _dir: dir,
            store,
            slab: Arc::new(TrackingSlab::default()),
            durability: Arc::new(HookedDurability::default()),
            clock: Arc::new(ManualClock(AtomicU64::new(now))),
            queue,
        }
    }

    fn open(&self) -> (Arc<QueueRuntime>, Arc<Mutex<TimingWheel>>) {
        let wheel = Arc::new(Mutex::new(TimingWheel::new(self.clock.now_ms())));
        let durable = CellDurableStore::with_durability(
            Arc::clone(&self.store),
            self.slab.clone(),
            self.durability.clone(),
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
        (Arc::new(rt), wheel)
    }

    fn durable(&self) -> CellDurableStore {
        CellDurableStore::new(Arc::clone(&self.store), self.slab.clone())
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

    fn all_durable_messages(&self, rt: &QueueRuntime) -> Vec<StoredMessageRecord> {
        let mut out = Vec::new();
        self.durable()
            .visit_queue_messages(&rt.qhash, |m| {
                out.push(m);
                Ok(())
            })
            .unwrap();
        out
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

fn run_delete_vs_expire_receive_round(fifo: bool, hook_delete_before: bool) {
    let name = if fifo { "del-exp.fifo" } else { "del-exp" };
    let h = Harness::new(name, fifo, None);
    let (rt, wheel) = h.open();
    let group = fifo.then_some("g1");
    h.send(&rt, &body('a'), group);
    if fifo {
        h.send(&rt, &body('b'), group);
    }
    let received = h.receive(&rt, 1).unwrap();
    assert_eq!(received.len(), 1);
    let receipt = received[0].receipt_handle.clone();

    h.advance_secs(u64::from(VIS_SECS) + 1);
    let due = wheel.lock().advance(h.clock.now_ms());
    assert_eq!(due.len(), 1);
    let entry = due.into_iter().next().unwrap();

    let start = Arc::new(Barrier::new(2));
    if hook_delete_before {
        let release_expire = Arc::clone(&start);
        h.durability.set_before_once(move || {
            release_expire.wait();
            for _ in 0..8 {
                std::thread::yield_now();
            }
        });
    }

    let (del_res, recv_res) = std::thread::scope(|s| {
        let rt_del = Arc::clone(&rt);
        let q_del = &h.queue;
        let rc_del = receipt.as_str();
        let start_del = Arc::clone(&start);
        let t_del = s.spawn(move || {
            if !hook_delete_before {
                start_del.wait();
            }
            rt_del.delete_message(q_del, rc_del)
        });

        let rt_exp = Arc::clone(&rt);
        let q_exp = &h.queue;
        let start_exp = Arc::clone(&start);
        let h_ref = &h;
        let t_exp = s.spawn(move || {
            start_exp.wait();
            let _ = rt_exp.handle_timer_event(q_exp, &entry).unwrap();
            h_ref.receive(&rt_exp, 1).unwrap()
        });

        (t_del.join().unwrap(), t_exp.join().unwrap())
    });

    let durable_msgs = h.all_durable_messages(&rt);
    let expected_trailing = usize::from(fifo);
    match del_res {
        Ok(()) => {
            // Delete won: message 'a' is gone everywhere with exactly one release.
            assert_eq!(h.slab.releases(), 1, "no double release");
            assert_eq!(h.slab.live(), expected_trailing);
            assert_eq!(durable_msgs.len(), expected_trailing, "no KV resurrection");
            if fifo {
                // FIFO trailing message 'b' must be unblocked and deliverable (not 'a').
                assert!(
                    recv_res.is_empty() || recv_res[0].body == body('b'),
                    "deleted message 'a' must never be delivered"
                );
                let expected_counts = if recv_res.is_empty() {
                    (1, 0, 0)
                } else {
                    (0, 1, 0)
                };
                assert_eq!(rt.approximate_counts(), expected_counts);
                let (restarted, _) = h.open();
                assert_eq!(restarted.approximate_counts(), expected_counts);
            } else {
                assert!(recv_res.is_empty(), "no ghost receive after delete");
                assert_eq!(rt.approximate_counts(), (0, 0, 0), "no ghost Ready count");
                assert_eq!(wheel.lock().active_count(), 0);
                let (restarted, _) = h.open();
                assert_eq!(restarted.approximate_counts(), (0, 0, 0));
                assert!(h.receive(&restarted, 10).unwrap().is_empty());
            }
        }
        Err(err) => {
            // Expire won: stale receipt rejected, receive delivered 'a' with intact payload.
            assert_eq!(err.code, SqsErrorCode::ReceiptHandleIsInvalid);
            assert_eq!(h.slab.releases(), 0, "live payload never released");
            assert_eq!(h.slab.live(), 1 + expected_trailing);
            assert_eq!(recv_res.len(), 1);
            assert_eq!(recv_res[0].body, body('a'));
            assert_eq!(recv_res[0].attributes["ApproximateReceiveCount"], "2");
            assert_eq!(durable_msgs.len(), 1 + expected_trailing);
            assert_eq!(rt.approximate_counts(), (expected_trailing, 1, 0));
            assert_eq!(wheel.lock().active_count(), 1);
            let (restarted, _) = h.open();
            assert_eq!(restarted.approximate_counts(), (expected_trailing, 1, 0));
        }
    }
}

#[test]
fn delete_vs_expire_and_receive_no_resurrection_double_release_or_ghost_ready() {
    for _ in 0..8 {
        run_delete_vs_expire_receive_round(false, true);
        run_delete_vs_expire_receive_round(false, false);
        run_delete_vs_expire_receive_round(true, true);
        run_delete_vs_expire_receive_round(true, false);
    }
}

#[test]
fn try_receive_guarded_update_never_resurrects_deleted_record() {
    let h = Harness::new("recv-cas-no-resurrect", false, None);
    let (rt, wheel) = h.open();
    h.send(&rt, &body('z'), None);

    let msg = h.all_durable_messages(&rt).remove(0);
    let key = msg_key(&rt.qhash, msg.cell, msg.seq);
    let store = Arc::clone(&h.store);
    // Simulate an external writer deleting the KV record right after try_receive reads it
    // and right before update_message_if_eq commits.
    h.durability.set_before_once(move || {
        store
            .commit_kv_ops(&[KvOp::Delete(&key)], std::time::Duration::from_secs(5))
            .unwrap();
    });

    let batch = h.receive(&rt, 1).unwrap();
    assert!(
        batch.is_empty(),
        "must not deliver externally deleted record"
    );
    assert!(
        h.all_durable_messages(&rt).is_empty(),
        "guarded update must never resurrect deleted KV record"
    );
    assert_eq!(rt.approximate_counts(), (0, 0, 0));
    assert_eq!(rt.resident_message_count(), 0);
    assert_eq!(rt.resident_non_inflight_count(), 0);
    assert_eq!(wheel.lock().active_count(), 0);
    let (restarted, _) = h.open();
    assert_eq!(restarted.approximate_counts(), (0, 0, 0));
}

#[test]
fn delete_vs_expire_dlq_redrive_no_load_failure_or_double_release() {
    let dlq_arn = "arn:aws:sqs:us-east-1:000000000000:race-dlq";
    let rp = format!(r#"{{"deadLetterTargetArn":"{dlq_arn}","maxReceiveCount":1}}"#);

    // 1. After expiry claims DLQ ownership, stale delete fails closed so load_dlq_payload
    //    succeeds and remove_after_dlq_move releases the slab payload exactly once.
    {
        let h = Harness::new("dlq-claimed", false, Some(rp.clone()));
        let (rt, wheel) = h.open();
        h.send(&rt, &body('p'), None);
        let receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;

        h.advance_secs(u64::from(VIS_SECS) + 1);
        let entry = wheel.lock().advance(h.clock.now_ms()).remove(0);
        let cand = rt.handle_timer_event(&h.queue, &entry).unwrap().unwrap();

        let err = rt.delete_message(&h.queue, &receipt).unwrap_err();
        assert_eq!(err.code, SqsErrorCode::ReceiptHandleIsInvalid);
        assert_eq!((h.slab.live(), h.slab.releases()), (1, 0));

        let loaded = rt.load_dlq_payload(&cand).unwrap().unwrap();
        assert_eq!(loaded, body('p'));
        rt.remove_after_dlq_move(&h.queue, &cand).unwrap();
        // Repeated removal (e.g. concurrent purge) must never double-release.
        rt.remove_after_dlq_move(&h.queue, &cand).unwrap();
        assert_eq!((h.slab.live(), h.slab.releases()), (0, 1));
        assert_eq!(rt.approximate_counts(), (0, 0, 0));
        assert!(h.all_durable_messages(&rt).is_empty());
    }

    // 2. Concurrent delete vs expiry DLQ claim across the operation gate.
    for _ in 0..8 {
        let h = Harness::new("dlq-race", false, Some(rp.clone()));
        let (rt, wheel) = h.open();
        h.send(&rt, &body('q'), None);
        let receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;

        h.advance_secs(u64::from(VIS_SECS) + 1);
        let entry = wheel.lock().advance(h.clock.now_ms()).remove(0);

        let barrier = Arc::new(Barrier::new(2));
        let release_exp = Arc::clone(&barrier);
        h.durability.set_before_once(move || {
            release_exp.wait();
            for _ in 0..8 {
                std::thread::yield_now();
            }
        });

        let (del_res, exp_res) = std::thread::scope(|s| {
            let rt1 = Arc::clone(&rt);
            let q = &h.queue;
            let rc = receipt.as_str();
            let t1 = s.spawn(move || rt1.delete_message(q, rc));

            let rt2 = Arc::clone(&rt);
            let b = Arc::clone(&barrier);
            let t2 = s.spawn(move || {
                b.wait();
                rt2.handle_timer_event(q, &entry).unwrap()
            });
            (t1.join().unwrap(), t2.join().unwrap())
        });

        match (del_res, exp_res) {
            (Ok(()), None) => {
                assert_eq!((h.slab.live(), h.slab.releases()), (0, 1));
                assert_eq!(rt.approximate_counts(), (0, 0, 0));
                assert!(h.all_durable_messages(&rt).is_empty());
            }
            (Err(err), Some(cand)) => {
                assert_eq!(err.code, SqsErrorCode::ReceiptHandleIsInvalid);
                assert_eq!(rt.load_dlq_payload(&cand).unwrap().unwrap(), body('q'));
                rt.remove_after_dlq_move(&h.queue, &cand).unwrap();
                assert_eq!((h.slab.live(), h.slab.releases()), (0, 1));
                assert_eq!(rt.approximate_counts(), (0, 0, 0));
                assert!(h.all_durable_messages(&rt).is_empty());
            }
            (del, exp) => panic!("impossible split outcome: del={del:?}, exp={exp:?}"),
        }
    }
}

#[test]
fn expired_change_visibility_never_commits_future_deadline() {
    // 1. After expiry completes, change_visibility rejects before touching KV.
    {
        let h = Harness::new("vis-expired", false, None);
        let (rt, wheel) = h.open();
        h.send(&rt, &body('e'), None);
        let receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;

        h.advance_secs(u64::from(VIS_SECS) + 1);
        let now = h.clock.now_ms();
        let entry = wheel.lock().advance(now).remove(0);
        rt.handle_timer_event(&h.queue, &entry).unwrap();

        let writes_before = h.durability.before_calls.load(Ordering::SeqCst);
        let err = rt.change_visibility(&h.queue, &receipt, 600).unwrap_err();
        assert_eq!(err.code, SqsErrorCode::MessageNotInflight);
        assert_eq!(
            h.durability.before_calls.load(Ordering::SeqCst),
            writes_before,
            "expired receipt must never attempt a durable KV write"
        );
        let stored = h.all_durable_messages(&rt).remove(0);
        assert!(
            stored.visible_at_ms <= now,
            "durable visible_at_ms must not move into the future"
        );
        let (restarted, _) = h.open();
        assert_eq!(restarted.approximate_counts(), (1, 0, 0));
    }

    // 2. Stale popped timer delivered after change_visibility extended the receipt must not expire it.
    {
        let h = Harness::new("vis-popped-timer", false, None);
        let (rt, wheel) = h.open();
        h.send(&rt, &body('t'), None);
        let receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;

        h.advance_secs(u64::from(VIS_SECS) + 1);
        let now = h.clock.now_ms();
        let stale_entry = wheel.lock().advance(now).remove(0);

        rt.change_visibility(&h.queue, &receipt, 600).unwrap();
        rt.handle_timer_event(&h.queue, &stale_entry).unwrap();

        assert_eq!(rt.approximate_counts(), (0, 1, 0));
        assert_eq!(wheel.lock().active_count(), 1);
        let expected_deadline = now + 600_000;
        assert_eq!(wheel.lock().next_deadline_ms(), Some(expected_deadline));
        assert_eq!(
            h.all_durable_messages(&rt)[0].visible_at_ms,
            expected_deadline
        );
        let (restarted, _) = h.open();
        assert_eq!(restarted.approximate_counts(), (0, 1, 0));
    }

    // 3. Concurrent race between change_visibility(+600s) and handle_visibility_expire.
    for hook_before in [true, false] {
        for _ in 0..8 {
            let h = Harness::new("vis-exp-race", false, None);
            let (rt, wheel) = h.open();
            h.send(&rt, &body('x'), None);
            let receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;

            h.advance_secs(u64::from(VIS_SECS) + 1);
            let now = h.clock.now_ms();
            let entry = wheel.lock().advance(now).remove(0);

            let barrier = Arc::new(Barrier::new(2));
            if hook_before {
                let release_exp = Arc::clone(&barrier);
                h.durability.set_before_once(move || {
                    release_exp.wait();
                    for _ in 0..8 {
                        std::thread::yield_now();
                    }
                });
            }

            let cv_res = std::thread::scope(|s| {
                let rt1 = Arc::clone(&rt);
                let q = &h.queue;
                let rc = receipt.as_str();
                let b1 = Arc::clone(&barrier);
                let t1 = s.spawn(move || {
                    if !hook_before {
                        b1.wait();
                    }
                    rt1.change_visibility(q, rc, 600)
                });

                let rt2 = Arc::clone(&rt);
                let b2 = Arc::clone(&barrier);
                let t2 = s.spawn(move || {
                    b2.wait();
                    rt2.handle_timer_event(q, &entry).unwrap();
                });

                t2.join().unwrap();
                t1.join().unwrap()
            });

            let stored = h.all_durable_messages(&rt).remove(0);
            let (restarted, _) = h.open();
            match cv_res {
                Ok(()) => {
                    assert_eq!(rt.approximate_counts(), (0, 1, 0));
                    assert_eq!(restarted.approximate_counts(), (0, 1, 0));
                    assert_eq!(wheel.lock().active_count(), 1);
                    assert_eq!(stored.visible_at_ms, now + 600_000);
                    assert_eq!(wheel.lock().next_deadline_ms(), Some(now + 600_000));
                }
                Err(err) => {
                    assert_eq!(err.code, SqsErrorCode::MessageNotInflight);
                    assert_eq!(rt.approximate_counts(), (1, 0, 0));
                    assert_eq!(restarted.approximate_counts(), (1, 0, 0));
                    assert_eq!(wheel.lock().active_count(), 0);
                    assert!(
                        stored.visible_at_ms <= now,
                        "rejected change_visibility must never leave durable future visible_at_ms"
                    );
                }
            }
        }
    }
}

#[test]
fn concurrent_change_visibility_kv_and_runtime_order_agree() {
    // 1. Two concurrent non-zero extensions (120s vs 600s): live timer deadline must match KV.
    for _ in 0..12 {
        let h = Harness::new("vis-two-ext", false, None);
        let (rt, wheel) = h.open();
        h.send(&rt, &body('m'), None);
        let receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;
        let now = h.clock.now_ms();

        // Pause the first committer in after_commit (before publish_visibility) until the second
        // thread starts its change_visibility call; without the per-message gate the second call
        // could commit in KV and publish its timer before the first call overwrites the timer.
        let gate = Arc::new(Barrier::new(2));
        let release_second = Arc::clone(&gate);
        h.durability.set_after_once(move || {
            release_second.wait();
            for _ in 0..8 {
                std::thread::yield_now();
            }
        });

        let (r1, r2) = std::thread::scope(|s| {
            let rt1 = Arc::clone(&rt);
            let q = &h.queue;
            let rc = receipt.as_str();
            let t1 = s.spawn(move || rt1.change_visibility(q, rc, 120));

            let rt2 = Arc::clone(&rt);
            let g2 = Arc::clone(&gate);
            let t2 = s.spawn(move || {
                g2.wait();
                rt2.change_visibility(q, rc, 600)
            });

            (t1.join().unwrap(), t2.join().unwrap())
        });
        r1.unwrap();
        r2.unwrap();

        let durable_deadline = h.all_durable_messages(&rt)[0].visible_at_ms;
        assert!(
            durable_deadline == now + 120_000 || durable_deadline == now + 600_000,
            "unexpected deadline {durable_deadline}"
        );
        assert_eq!(wheel.lock().active_count(), 1);
        assert_eq!(
            wheel.lock().next_deadline_ms(),
            Some(durable_deadline),
            "live visibility timer must match durable KV visible_at_ms"
        );

        // Verify live and restarted runtimes agree at +121s.
        h.advance_secs(121);
        let live_due = wheel.lock().advance(h.clock.now_ms());
        for entry in &live_due {
            rt.handle_timer_event(&h.queue, entry).unwrap();
        }
        let (restarted, restarted_wheel) = h.open();
        let restart_due = restarted_wheel.lock().advance(h.clock.now_ms());
        for entry in &restart_due {
            restarted.handle_timer_event(&h.queue, entry).unwrap();
        }
        let expected = if durable_deadline == now + 120_000 {
            (1, 0, 0)
        } else {
            (0, 1, 0)
        };
        assert_eq!(rt.approximate_counts(), expected);
        assert_eq!(restarted.approximate_counts(), expected);
    }

    // 2. Concurrent change_visibility(600) vs change_visibility(0) on the same receipt.
    for first_zero in [false, true] {
        for _ in 0..8 {
            let h = Harness::new("vis-ext-vs-zero", false, None);
            let (rt, wheel) = h.open();
            h.send(&rt, &body('n'), None);
            let receipt = h.receive(&rt, 1).unwrap().remove(0).receipt_handle;
            let now = h.clock.now_ms();

            let gate = Arc::new(Barrier::new(2));
            let release_other = Arc::clone(&gate);
            h.durability.set_after_once(move || {
                release_other.wait();
                for _ in 0..8 {
                    std::thread::yield_now();
                }
            });

            let (r_ext, r_zero) = std::thread::scope(|s| {
                let rt1 = Arc::clone(&rt);
                let rt2 = Arc::clone(&rt);
                let q = &h.queue;
                let rc = receipt.as_str();
                let g = Arc::clone(&gate);
                if first_zero {
                    let t_zero = s.spawn(move || rt1.change_visibility(q, rc, 0));
                    let t_ext = s.spawn(move || {
                        g.wait();
                        rt2.change_visibility(q, rc, 600)
                    });
                    (t_ext.join().unwrap(), t_zero.join().unwrap())
                } else {
                    let t_ext = s.spawn(move || rt1.change_visibility(q, rc, 600));
                    let t_zero = s.spawn(move || {
                        g.wait();
                        rt2.change_visibility(q, rc, 0)
                    });
                    (t_ext.join().unwrap(), t_zero.join().unwrap())
                }
            });

            r_zero.unwrap();
            if let Err(err) = r_ext {
                assert_eq!(err.code, SqsErrorCode::MessageNotInflight);
            }
            assert_eq!(rt.approximate_counts(), (1, 0, 0));
            assert_eq!(wheel.lock().active_count(), 0);
            assert_eq!(
                h.all_durable_messages(&rt)[0].visible_at_ms,
                now,
                "durable visible_at_ms must agree with Ready runtime state"
            );
            let (restarted, _) = h.open();
            assert_eq!(restarted.approximate_counts(), (1, 0, 0));
        }
    }
}
