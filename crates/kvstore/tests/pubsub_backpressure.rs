//! Deterministic regression tests for Pub/Sub activation back-pressure retries (#1462).
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{InMemoryTablePort, MockClock};
use contracts::table::{
    AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
    CommitTransactReq, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, PrepareTransactReq,
    PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp, TableId,
    TableMetricsSnapshot, TablePort, TransactWriteReq, TransactWriteResp, UpdateItemReq,
    UpdateItemResp,
};
use kvstore::pubsub::{PubSubBroker, PubSubConfig, PubSubScope, channel_stripe, pubsub_pk};
use kvstore::resp::RespValue;
use model::{Error, Result};
use tokio::sync::oneshot;

const TABLE_ID: TableId = TableId(9004);
const T0: u64 = 1_700_000_000_000;

const MODE_OK: u8 = 0;
const MODE_RESOURCE_EXHAUSTED_N: u8 = 1;
const MODE_ALWAYS_RESOURCE_EXHAUSTED: u8 = 2;
const MODE_BACKEND_ERROR: u8 = 3;
const MODE_INVALID_ARG: u8 = 4;
const MODE_MIXED_STRIPES: u8 = 5;

struct FaultingTablePort {
    inner: InMemoryTablePort,
    mode: AtomicU8,
    fail_remaining: AtomicUsize,
    query_attempts: AtomicUsize,
    query_gate: Option<tokio::sync::mpsc::Sender<oneshot::Sender<()>>>,
}

impl FaultingTablePort {
    fn new(mode: u8, fail_count: usize) -> Self {
        Self {
            inner: InMemoryTablePort::new(),
            mode: AtomicU8::new(mode),
            fail_remaining: AtomicUsize::new(fail_count),
            query_attempts: AtomicUsize::new(0),
            query_gate: None,
        }
    }

    fn set_mode(&self, mode: u8, fail_count: usize) {
        self.fail_remaining.store(fail_count, Ordering::SeqCst);
        self.mode.store(mode, Ordering::SeqCst);
    }

    fn query_attempts(&self) -> usize {
        self.query_attempts.load(Ordering::SeqCst)
    }
}

impl TablePort for FaultingTablePort {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.inner.put_item(req)
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.inner.get_item(req)
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.inner.delete_item(req)
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.inner.update_item(req)
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        let previous = self.query_attempts.fetch_add(1, Ordering::SeqCst);
        if previous > 0
            && let Some(gate) = &self.query_gate
        {
            let (release, wait) = oneshot::channel();
            if gate.blocking_send(release).is_ok() {
                let _ = wait.blocking_recv();
            }
        }
        let mode = match self.mode.load(Ordering::SeqCst) {
            MODE_MIXED_STRIPES => {
                let pk = req.key_condition.expr_attr_values.get(":pk");
                if pk == Some(&AttributeValue::S(pubsub_pk("tenant-a", "default", 0))) {
                    MODE_ALWAYS_RESOURCE_EXHAUSTED
                } else if pk == Some(&AttributeValue::S(pubsub_pk("tenant-a", "default", 1))) {
                    MODE_BACKEND_ERROR
                } else {
                    MODE_OK
                }
            }
            mode => mode,
        };
        match mode {
            MODE_OK => self.inner.query(req),
            MODE_RESOURCE_EXHAUSTED_N => {
                let prev =
                    self.fail_remaining
                        .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1));
                if prev.is_ok() {
                    Err(Error::ResourceExhausted("RPC workers are busy".into()))
                } else {
                    self.inner.query(req)
                }
            }
            MODE_ALWAYS_RESOURCE_EXHAUSTED => {
                Err(Error::ResourceExhausted("RPC workers are busy".into()))
            }
            MODE_BACKEND_ERROR => Err(Error::backend_message("storage engine failure")),
            MODE_INVALID_ARG => Err(Error::InvalidArgument("bad key expression".into())),
            _ => self.inner.query(req),
        }
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.inner.batch_get(req)
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.inner.batch_write(req)
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.inner.transact_write(req)
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.inner.prepare_transact_item(req)
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.inner.commit_transact(req)
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.inner.abort_transact(req)
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.inner.table_metrics(table_id)
    }
}

fn broker_with(
    table: &Arc<FaultingTablePort>,
    clock: &Arc<MockClock>,
    tune: impl FnOnce(&mut PubSubConfig),
) -> Arc<PubSubBroker> {
    let mut cfg = PubSubConfig::new("pod-a".parse().expect("valid test origin"), TABLE_ID);
    cfg.poll_interval = Duration::from_millis(20);
    cfg.poll_jitter_bps = 2_000;
    tune(&mut cfg);
    PubSubBroker::new(cfg, Arc::clone(table) as _, Arc::clone(clock) as _)
}

#[tokio::test]
async fn activation_retries_resource_exhausted_and_counts_exact_retries() {
    const N: usize = 5;
    let table = Arc::new(FaultingTablePort::new(MODE_RESOURCE_EXHAUSTED_N, N));
    let clock = Arc::new(MockClock::new(T0));
    let broker = broker_with(&table, &clock, |cfg| {
        cfg.activation_timeout = Duration::from_secs(2);
    });

    let scope = PubSubScope::new("tenant-a", "default");
    let sub = broker.register_subscriber(scope).await.unwrap();
    let acks = broker
        .subscribe(sub.id(), &[Bytes::from_static(b"orders")])
        .await
        .expect("activation must succeed after N back-pressure retries");
    assert_eq!(acks.len(), 1);
    assert_eq!(broker.counters().activation_backpressure_retries, N as u64);
    assert!(
        table.query_attempts() > N,
        "expected more than {N} query attempts, got {}",
        table.query_attempts()
    );

    broker.shutdown().await;
}

#[tokio::test]
async fn activation_non_backpressure_error_fails_immediately_without_retry() {
    for mode in [MODE_BACKEND_ERROR, MODE_INVALID_ARG] {
        let table = Arc::new(FaultingTablePort::new(mode, 0));
        let clock = Arc::new(MockClock::new(T0));
        let broker = broker_with(&table, &clock, |cfg| {
            cfg.activation_timeout = Duration::from_secs(2);
        });

        let scope = PubSubScope::new("tenant-a", "default");
        let sub = broker.register_subscriber(scope).await.unwrap();
        let err = broker
            .subscribe(sub.id(), &[Bytes::from_static(b"orders")])
            .await
            .unwrap_err();
        assert_eq!(
            err,
            RespValue::error("ERR pubsub subscription activation failed; retry"),
            "non-back-pressure error (mode={mode}) must fail with QueryFailed"
        );
        assert_eq!(
            table.query_attempts(),
            1,
            "non-back-pressure error must not retry"
        );
        assert_eq!(broker.counters().activation_backpressure_retries, 0);
        assert_eq!(broker.subscription_count(sub.id()).await, Some(0));

        broker.shutdown().await;
    }
}

#[tokio::test]
async fn activation_persistent_resource_exhausted_times_out_within_deadline() {
    let timeout = Duration::from_millis(120);
    let max_backoff_step = Duration::from_millis(200);
    let table = Arc::new(FaultingTablePort::new(MODE_ALWAYS_RESOURCE_EXHAUSTED, 0));
    let clock = Arc::new(MockClock::new(T0));
    let broker = broker_with(&table, &clock, |cfg| {
        cfg.activation_timeout = timeout;
    });

    let scope = PubSubScope::new("tenant-a", "default");
    let sub = broker.register_subscriber(scope).await.unwrap();
    let started = Instant::now();
    let err = broker
        .subscribe(sub.id(), &[Bytes::from_static(b"orders")])
        .await
        .unwrap_err();
    let elapsed = started.elapsed();

    assert_eq!(
        err,
        RespValue::error("ERR pubsub subscription activation timed out; retry")
    );
    assert!(
        elapsed <= timeout + max_backoff_step,
        "activation timeout took {elapsed:?}, exceeding {:?} + {:?}",
        timeout,
        max_backoff_step
    );
    assert!(
        broker.counters().activation_backpressure_retries >= 1,
        "expected at least one back-pressure retry before timeout"
    );
    assert_eq!(broker.subscription_count(sub.id()).await, Some(0));

    broker.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn shared_stripe_deadline_prevents_a_retry_after_backoff() {
    let timeout = Duration::from_millis(100);
    let table = Arc::new(FaultingTablePort::new(MODE_ALWAYS_RESOURCE_EXHAUSTED, 0));
    let clock = Arc::new(MockClock::new(T0));
    let broker = broker_with(&table, &clock, |cfg| {
        cfg.activation_timeout = timeout;
        cfg.poll_jitter_bps = 0;
    });
    let scope = PubSubScope::new("tenant-a", "default");
    let first = broker.register_subscriber(scope.clone()).await.unwrap();
    let second = broker.register_subscriber(scope).await.unwrap();
    let channel = [Bytes::from_static(b"orders")];
    let deadline = tokio::time::Instant::now() + timeout;
    let first_task = tokio::spawn({
        let broker = Arc::clone(&broker);
        async move {
            broker
                .subscribe(first.id(), &[Bytes::from_static(b"orders")])
                .await
        }
    });

    // Drive the first four backoffs explicitly. The fifth (80 ms) exceeds the
    // remaining activation budget. Keep virtual time fixed while queries finish.
    for (delay, retries) in [(0, 1), (6, 2), (11, 3), (21, 4), (41, 5)] {
        tokio::time::advance(Duration::from_millis(delay)).await;
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while broker.counters().activation_backpressure_retries < retries {
            assert!(
                Instant::now() < wait_deadline,
                "retry {retries} never started"
            );
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(table.query_attempts(), 5);

    let second_activation = broker.subscribe(second.id(), &channel);
    tokio::pin!(second_activation);
    tokio::select! {
        biased;
        result = &mut second_activation => panic!("shared stripe still priming: {result:?}"),
        () = std::future::ready(()) => {}
    }
    assert_eq!(broker.subscription_count(second.id()).await, Some(1));
    assert_eq!(broker.active_poller_count().await, 1);
    // If the final clamped delay were allowed to start a query at the deadline,
    // this now-healthy backend would publish a late Ready to the second subscriber.
    table.set_mode(MODE_OK, 0);
    tokio::time::advance(deadline - tokio::time::Instant::now() + Duration::from_millis(1)).await;
    let timed_out = RespValue::error("ERR pubsub subscription activation timed out; retry");
    assert_eq!(first_task.await.unwrap().unwrap_err(), timed_out);
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(20), &mut second_activation)
            .await
            .expect("the shared poller deadline must precede the second subscriber's")
            .unwrap_err(),
        timed_out,
    );
    assert_eq!(table.query_attempts(), 5, "no new query after the deadline");
    assert_eq!(broker.subscription_count(second.id()).await, Some(0));
    assert_eq!(broker.active_poller_count().await, 0);
    broker.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn shared_stripe_deadline_expires_while_retry_query_is_still_running() {
    let timeout = Duration::from_secs(10);
    let table = Arc::new(FaultingTablePort::new(MODE_RESOURCE_EXHAUSTED_N, 1));
    let clock = Arc::new(MockClock::new(T0));
    let broker = broker_with(&table, &clock, |cfg| {
        cfg.activation_timeout = timeout;
        cfg.poll_jitter_bps = 0;
        cfg.max_inflight_polls = 1;
    });
    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    // The first query backpressures; the retry will succeed, but only after
    // we release the blocking TablePort call.
    table.inner.set_before_query_hook(Box::new(move || {
        entered_tx.send(()).unwrap();
        let _ = release_rx.blocking_recv();
    }));

    let scope = PubSubScope::new("tenant-a", "default");
    let first = broker.register_subscriber(scope.clone()).await.unwrap();
    let second = broker.register_subscriber(scope).await.unwrap();
    let channel = [Bytes::from_static(b"orders")];
    let first_task = tokio::spawn({
        let broker = Arc::clone(&broker);
        async move {
            broker
                .subscribe(first.id(), &[Bytes::from_static(b"orders")])
                .await
        }
    });
    entered_rx.await.unwrap();
    assert_eq!(table.query_attempts(), 2);
    assert_eq!(broker.counters().activation_backpressure_retries, 1);

    tokio::time::advance(timeout / 2).await;
    let second_activation = broker.subscribe(second.id(), &channel);
    tokio::pin!(second_activation);
    // Reserve the second membership now, giving it its own later outer deadline.
    tokio::select! {
        biased;
        result = &mut second_activation => panic!("shared stripe still priming: {result:?}"),
        () = std::future::ready(()) => {}
    }
    assert_eq!(broker.subscription_count(second.id()).await, Some(1));
    assert_eq!(broker.active_poller_count().await, 1);

    tokio::time::advance(timeout / 2 + Duration::from_millis(1)).await;
    let timed_out = RespValue::error("ERR pubsub subscription activation timed out; retry");
    assert_eq!(first_task.await.unwrap().unwrap_err(), timed_out);

    // The second activation still has roughly half its outer budget left.
    // It must observe the shared poller's deadline while the RPC remains blocked,
    // rather than waiting for its own deadline or accepting a late success.
    tokio::time::resume();
    let err = tokio::time::timeout(Duration::from_secs(1), &mut second_activation)
        .await
        .expect("shared poller must time out independently of the second subscriber")
        .unwrap_err();
    assert_eq!(err, timed_out);
    assert_eq!(broker.subscription_count(second.id()).await, Some(0));
    assert_eq!(broker.active_poller_count().await, 0);
    assert_eq!(
        broker.inflight_poll_queries(),
        1,
        "the unfinished RPC owns its permit"
    );
    assert_eq!(table.query_attempts(), 2);

    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while broker.inflight_poll_queries() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("expired poller's blocking RPC must release its permit on completion");
    assert_eq!(
        table.query_attempts(),
        2,
        "no new query after activation expiry"
    );
    broker.shutdown().await;
}

#[tokio::test]
async fn pattern_activation_does_not_hide_later_stripe_query_failure() {
    let table = Arc::new(FaultingTablePort::new(MODE_MIXED_STRIPES, 0));
    let clock = Arc::new(MockClock::new(T0));
    let broker = broker_with(&table, &clock, |cfg| {
        cfg.activation_timeout = Duration::from_secs(10);
    });

    let scope = PubSubScope::new("tenant-a", "default");
    let first = broker.register_subscriber(scope.clone()).await.unwrap();
    let pattern = broker.register_subscriber(scope).await.unwrap();
    let first_id = first.id();
    let channel = (0..100)
        .map(|i| format!("channel-{i}"))
        .find(|name| channel_stripe(name.as_bytes()) == 0)
        .expect("channel on stripe zero");
    let first_task = tokio::spawn({
        let broker = Arc::clone(&broker);
        async move { broker.subscribe(first_id, &[Bytes::from(channel)]).await }
    });
    // Ensure stripe 0 is already retrying before PSUBSCRIBE needs it and stripe 1
    // (whose query fails definitively) together.
    tokio::time::timeout(Duration::from_secs(2), async {
        while broker.counters().activation_backpressure_retries == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("stripe zero never entered back-pressure retry");

    let err = tokio::time::timeout(
        Duration::from_secs(2),
        broker.psubscribe(pattern.id(), &[Bytes::from_static(b"*")]),
    )
    .await
    .expect("stripe one's definitive failure must interrupt stripe zero's retry wait")
    .unwrap_err();
    assert_eq!(
        err,
        RespValue::error("ERR pubsub subscription activation failed; retry")
    );
    assert_eq!(broker.subscription_count(pattern.id()).await, Some(0));
    assert_eq!(pattern.queued_frames(), 0);
    assert_eq!(broker.subscription_count(first_id).await, Some(1));
    assert_eq!(
        broker.active_poller_count().await,
        1,
        "roll back all pattern-only stripes"
    );
    broker.disconnect(first_id).await;
    assert!(first_task.await.unwrap().is_err());
    assert_eq!(broker.active_poller_count().await, 0);
    broker.shutdown().await;
}

#[tokio::test]
async fn steady_state_backpressure_skips_tick_without_incrementing_activation_counter() {
    let table = Arc::new(FaultingTablePort::new(MODE_OK, 0));
    let clock = Arc::new(MockClock::new(T0));
    let broker = broker_with(&table, &clock, |cfg| {
        cfg.poll_interval = Duration::from_millis(10);
        cfg.poll_jitter_bps = 0;
    });

    let scope = PubSubScope::new("tenant-a", "default");
    let sub = broker.register_subscriber(scope).await.unwrap();
    broker
        .subscribe(sub.id(), &[Bytes::from_static(b"orders")])
        .await
        .unwrap();
    assert_eq!(broker.counters().activation_backpressure_retries, 0);

    let before = table.query_attempts();
    table.set_mode(MODE_RESOURCE_EXHAUSTED_N, 3);

    // Wait for at least 4 steady-state ticks (3 back-pressure skips + 1 recovery).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while table.query_attempts() < before + 4 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "steady-state poller did not advance past back-pressure ticks"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    assert!(!sub.is_disconnected());
    assert_eq!(
        broker.counters().activation_backpressure_retries,
        0,
        "steady-state back-pressure must not increment activation_backpressure_retries"
    );

    broker.shutdown().await;
}

#[tokio::test]
async fn pattern_activation_and_steady_polls_share_a_bound_during_publish() {
    use kvstore::pubsub::{DEFAULT_MAX_INFLIGHT_POLLS, PUBSUB_STRIPES};

    async fn next_query(
        rx: &mut tokio::sync::mpsc::Receiver<oneshot::Sender<()>>,
    ) -> oneshot::Sender<()> {
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap()
    }

    let (entered, mut queries) = tokio::sync::mpsc::channel(usize::from(PUBSUB_STRIPES));
    let mut table = FaultingTablePort::new(MODE_OK, 0);
    table.query_gate = Some(entered);
    let table = Arc::new(table);
    let broker = broker_with(&table, &Arc::new(MockClock::new(T0)), |_| {});
    let scope = PubSubScope::new("tenant-a", "default");
    let exact = broker.register_subscriber(scope.clone()).await.unwrap();
    let pattern = broker
        .register_subscriber(PubSubScope::new("tenant-b", "default"))
        .await
        .unwrap();

    // The gate skips the exact baseline. Hold the next steady poll throughout activation.
    let exact_id = exact.id();
    broker
        .subscribe(exact_id, &[Bytes::from_static(b"news")])
        .await
        .unwrap();
    let steady = next_query(&mut queries).await;
    let pattern_id = pattern.id();
    let activating = tokio::spawn({
        let broker = Arc::clone(&broker);
        async move {
            broker
                .psubscribe(pattern_id, &[Bytes::from_static(b"*")])
                .await
        }
    });
    let mut held = vec![steady];
    for _ in 1..DEFAULT_MAX_INFLIGHT_POLLS {
        held.push(next_query(&mut queries).await);
    }
    assert_eq!(
        broker.active_poller_count().await,
        usize::from(PUBSUB_STRIPES) + 1
    );
    assert_eq!(
        common::publish_on_test_worker(&broker, &scope, b"news", b"live")
            .await
            .unwrap(),
        1
    );
    assert_eq!(exact.queued_frames(), 1);
    let peak = broker.inflight_poll_queries();
    assert_eq!(peak, DEFAULT_MAX_INFLIGHT_POLLS);
    const PODS: usize = 2;
    const AGENT_WORKERS: usize = 8;
    assert!(
        PODS * peak < AGENT_WORKERS,
        "two brokers must leave foreground capacity, peak per broker {peak}"
    );

    drop(queries);
    drop(held);
    assert_eq!(activating.await.unwrap().unwrap().len(), 1);
    assert_eq!(broker.counters().activation_backpressure_retries, 0);
    broker.disconnect(pattern_id).await;
    broker.disconnect(exact_id).await;
    assert_eq!(broker.active_poller_count().await, 0);
    broker.shutdown().await;
}
