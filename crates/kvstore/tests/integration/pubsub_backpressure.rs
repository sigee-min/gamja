//! Deterministic regression tests for Pub/Sub activation back-pressure retries (#1462).
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
use crate::common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{MockClock, RealKvTable};
use contracts::table::{AttributeValue, TableId, TablePort};
use contracts_test_support::HookedTable;
use kvstore::pubsub::{PubSubBroker, PubSubConfig, PubSubScope, pubsub_pk};
use kvstore::resp::RespValue;
use model::Error;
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
    inner: Arc<RealKvTable>,
    mode: AtomicU8,
    fail_remaining: AtomicUsize,
    query_attempts: AtomicUsize,
    query_gate: Option<tokio::sync::mpsc::Sender<oneshot::Sender<()>>>,
}

impl FaultingTablePort {
    fn new(mode: u8, fail_count: usize) -> Self {
        Self {
            inner: Arc::new(RealKvTable::new()),
            mode: AtomicU8::new(mode),
            fail_remaining: AtomicUsize::new(fail_count),
            query_attempts: AtomicUsize::new(0),
            query_gate: None,
        }
    }

    fn query_attempts(&self) -> usize {
        self.query_attempts.load(Ordering::SeqCst)
    }

    fn table_port(self: &Arc<Self>) -> Arc<dyn TablePort> {
        let s = Arc::clone(self);
        Arc::new(
            HookedTable::new(self.inner.clone()).on_query(move |port, req| {
                let previous = s.query_attempts.fetch_add(1, Ordering::SeqCst);
                if previous > 0
                    && let Some(gate) = &s.query_gate
                {
                    let (release, wait) = oneshot::channel();
                    if gate.blocking_send(release).is_ok() {
                        let _ = wait.blocking_recv();
                    }
                }
                let mode = match s.mode.load(Ordering::SeqCst) {
                    MODE_MIXED_STRIPES => {
                        let pk = req.key_condition.expr_attr_values.get(":pk");
                        if pk == Some(&AttributeValue::S(pubsub_pk("tenant-a", "default", 0, 0))) {
                            MODE_ALWAYS_RESOURCE_EXHAUSTED
                        } else if pk
                            == Some(&AttributeValue::S(pubsub_pk("tenant-a", "default", 0, 1)))
                        {
                            MODE_BACKEND_ERROR
                        } else {
                            MODE_OK
                        }
                    }
                    mode => mode,
                };
                match mode {
                    MODE_OK => port.query(req),
                    MODE_RESOURCE_EXHAUSTED_N => {
                        let prev =
                            s.fail_remaining
                                .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                                    v.checked_sub(1)
                                });
                        if prev.is_ok() {
                            Err(Error::ResourceExhausted("RPC workers are busy".into()))
                        } else {
                            port.query(req)
                        }
                    }
                    MODE_ALWAYS_RESOURCE_EXHAUSTED => {
                        Err(Error::ResourceExhausted("RPC workers are busy".into()))
                    }
                    MODE_BACKEND_ERROR => Err(Error::backend_message("storage engine failure")),
                    MODE_INVALID_ARG => Err(Error::InvalidArgument("bad key expression".into())),
                    _ => port.query(req),
                }
            }),
        )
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
    PubSubBroker::new(cfg, table.table_port(), Arc::clone(clock) as _)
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
