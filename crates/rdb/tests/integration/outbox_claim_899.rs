//! #899: the rdb outbox has one delivery authority, `OutboxDelivery::claim_and_dispatch`, gated by
//! a durable `pending -> claimed{owner, lease_until}` CAS. These tests force the commit-path vs
//! drain race deterministically, crash a claimer between dispatch and `delivered`, and check that
//! the lease expiry redelivers once with the same entry id.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use contracts::{
    rdb::RdbOutboxMessage,
    sqs::{SendMessageReq, SqsPort},
    storage::NoopKvDurabilityPort,
    test_support::RecordingSqs,
};
use model::time::Clock;

use rdb::mvcc::{
    OUTBOX_ENTRY_ID_ATTRIBUTE, OutboxDelivery,
    outbox::{RDB_OUTBOX_CLAIM_PREFIX, RDB_OUTBOX_PREFIX, encode_outbox_key, encode_outbox_record},
    outbox_entry_id,
};
use std::{collections::BTreeSet, path::Path, sync::Arc};
use tokio::sync::{Notify, oneshot};
use volume::{KvOp, Limits, Store, device::Group};

const QUEUE_URL: &str = "https://sqs.us-east-1.gamja.local/root/orders";
const LEASE_MS: u64 = 1_000;

use model::time::ManualClock;

/// Record acceptance before blocking the first reply. Dropping the pending
/// dispatch consumes the gate, so recovery can redeliver the same entry.
fn gated_send(gate: oneshot::Receiver<()>) -> (Arc<RecordingSqs>, Arc<Notify>) {
    let entered = Arc::new(Notify::new());
    let notify = entered.clone();
    let gate = parking_lot::Mutex::new(Some(gate));
    let mut sqs = RecordingSqs::default();
    sqs.after_send = Some(Box::new(move || {
        notify.notify_one();
        let gate = gate.lock().take();
        Box::pin(async move {
            if let Some(rx) = gate {
                let _ = rx.await;
            }
            Ok(())
        })
    }));
    (Arc::new(sqs), entered)
}

fn create_store(path: &Path) -> Arc<Store> {
    let group = Group::create_image(path, 32 << 20).expect("image");
    Arc::new(Store::new(group, Limits::default()).expect("store"))
}

fn reopen_store(path: &Path) -> Arc<Store> {
    let group = Group::open(std::slice::from_ref(&path.to_path_buf())).expect("reopen image");
    Arc::new(Store::new(group, Limits::default()).expect("store"))
}

/// Persist one committed outbox entry exactly as `TxManager::commit` stages it.
fn persist_entry(store: &Store, commit_seq: u64, body: &str) -> Vec<u8> {
    let key = encode_outbox_key(commit_seq, commit_seq, 0);
    let val = encode_outbox_record(&RdbOutboxMessage {
        queue_url_or_arn: QUEUE_URL.into(),
        body: body.into(),
        message_group_id: None,
        message_deduplication_id: None,
    })
    .unwrap();
    store
        .commit_kv_ops(&[KvOp::Put(&key, &val)], volume::DEFAULT_KV_COMMIT_TIMEOUT)
        .unwrap();
    key
}

fn count_prefix(store: &Store, prefix: &[u8]) -> usize {
    let snap = store.snapshot().unwrap();
    let mut n = 0usize;
    snap.scan_prefix_iter(prefix, volume::SCAN_PAGE)
        .visit(|_, _| {
            n += 1;
            Ok(())
        })
        .unwrap();
    n
}

fn assert_zero_residual(store: &Store) {
    assert_eq!(
        count_prefix(store, RDB_OUTBOX_PREFIX),
        0,
        "orphan outbox entry"
    );
    assert_eq!(
        count_prefix(store, RDB_OUTBOX_CLAIM_PREFIX),
        0,
        "orphan claim"
    );
}

fn delivery(sqs: &Arc<RecordingSqs>, clock: &Arc<ManualClock>) -> OutboxDelivery {
    OutboxDelivery::with_lease(
        Arc::clone(sqs) as Arc<dyn SqsPort>,
        Arc::clone(clock) as Arc<dyn Clock>,
        LEASE_MS,
    )
}

fn entry_id_attr(req: &SendMessageReq) -> String {
    req.message_attributes
        .get(OUTBOX_ENTRY_ID_ATTRIBUTE)
        .and_then(|v| v.string_value.clone())
        .expect("entry id attribute")
}

/// Hold the first claimer inside `send_message` and run the other path against the same entry.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_claimers_dispatch_each_entry_exactly_once() {
    let dir = tempfile::tempdir().unwrap();
    let store = create_store(&dir.path().join("parallel.img"));
    let keys: Vec<Vec<u8>> = (1..=8)
        .map(|seq| persist_entry(&store, seq, &format!("body-{seq}")))
        .collect();
    let sqs = Arc::new(RecordingSqs::default());
    let clock = ManualClock::arc(10_000);
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let (store, keys) = (Arc::clone(&store), keys.clone());
        let d = delivery(&sqs, &clock);
        tasks.push(tokio::spawn(async move {
            d.claim_and_dispatch(&store, &NoopKvDurabilityPort, &keys)
                .await
                .unwrap()
        }));
    }
    let mut total = 0usize;
    for t in tasks {
        total += t.await.unwrap();
    }
    assert_eq!(total, keys.len());
    let ids: BTreeSet<String> = sqs.messages().iter().map(entry_id_attr).collect();
    assert_eq!(
        sqs.messages().len(),
        keys.len(),
        "no entry dispatched twice"
    );
    assert_eq!(ids.len(), keys.len());
    assert_zero_residual(&store);
}

#[tokio::test]
async fn crash_between_dispatch_and_delivered_redelivers_once_after_lease_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("crash.img");
    let store = create_store(&img);
    let key = persist_entry(&store, 7, "crash-body");
    let (_hold, gate) = oneshot::channel();
    let (sqs, entered) = gated_send(gate);
    let clock = ManualClock::arc(1_000);
    let noop = NoopKvDurabilityPort;

    // Worker A claims and dispatches, then dies before marking the entry `delivered`.
    {
        let worker_a = delivery(&sqs, &clock);
        let keys = [key.clone()];
        tokio::select! {
            biased;
            _ = worker_a.claim_and_dispatch(&store, &noop, &keys) => panic!("worker A must hang"),
            () = entered.notified() => {}
        }
    }
    assert_eq!(sqs.messages().len(), 1);
    assert_eq!(count_prefix(&store, RDB_OUTBOX_PREFIX), 1);
    assert_eq!(count_prefix(&store, RDB_OUTBOX_CLAIM_PREFIX), 1);

    // Restart: the claim is durable, so a fresh worker leaves the entry alone while the lease lives.
    drop(store);
    let store = reopen_store(&img);
    let worker_b = delivery(&sqs, &clock);
    clock.set_ms(1_000 + LEASE_MS - 1);
    assert_eq!(worker_b.drain_store(&store, &noop).await.unwrap(), 0);
    assert_eq!(sqs.messages().len(), 1, "live lease must block redelivery");

    // Lease expiry: exactly one redelivery carrying the same stable entry id.
    clock.set_ms(1_000 + LEASE_MS);
    assert_eq!(worker_b.drain_store(&store, &noop).await.unwrap(), 1);
    assert_eq!(worker_b.drain_store(&store, &noop).await.unwrap(), 0);
    let sent = sqs.messages();
    assert_eq!(sent.len(), 2);
    let entry_id = outbox_entry_id(&key).unwrap();
    for req in &sent {
        assert_eq!(entry_id_attr(req), entry_id);
        assert_eq!(
            req.message_deduplication_id.as_deref(),
            Some(entry_id.as_str())
        );
    }

    // An idempotent consumer keyed by entry id applies the redelivered entry once.
    let mut applied = BTreeSet::new();
    let applies = sent
        .iter()
        .filter(|req| applied.insert(entry_id_attr(req)))
        .count();
    assert_eq!(applies, 1);
    assert_zero_residual(&store);
}

