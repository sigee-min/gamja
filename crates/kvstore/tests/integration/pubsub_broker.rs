//! Deterministic unit & multi-pod simulation tests for `kvstore::pubsub` (`PubSubBroker`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::{MockClock, RealKvTable, publish_on_test_worker};
use contracts::table::{AttributeValue, TableId};
use kvstore::pubsub::{
    ATTR_CH, ATTR_PAYLOAD, ATTR_PK, ATTR_SK, ATTR_TTL_SECS, MAX_SUBSCRIPTIONS_PER_CONN,
    PUBSUB_TTL_SECS, PubSubBroker, PubSubConfig, PubSubScope, channel_stripe, parse_origin_pod,
    pubsub_pk,
};
use kvstore::resp::{RespValue, RespVersion, encode_to_bytes};
use model::time::Clock;

const PUBSUB_TABLE_ID: TableId = TableId(9002);

fn make_broker(
    pod_id: &str,
    table: Arc<RealKvTable>,
    clock: Arc<MockClock>,
    max_msgs: usize,
    max_bytes: usize,
) -> Arc<PubSubBroker> {
    let mut cfg = PubSubConfig::new(pod_id.parse().expect("valid test origin"), PUBSUB_TABLE_ID);
    cfg.max_subscriber_queue_msgs = max_msgs;
    cfg.max_subscriber_queue_bytes = max_bytes;
    cfg.poll_interval = Duration::from_millis(10);
    cfg.poll_jitter_bps = 0;
    PubSubBroker::new(cfg, table, clock)
}

#[tokio::test]
async fn local_exact_and_pattern_pubsub_and_resp2_vs_resp3_encoding() {
    let table = Arc::new(RealKvTable::new());
    let clock = Arc::new(MockClock::new(1_700_000_000_000));
    let broker = make_broker("pod-a", table, clock, 256, 256 * 1024);
    let scope = PubSubScope::new("tenant-a", "default");

    let mut exact_sub = broker.register_subscriber(scope.clone()).await.unwrap();
    let mut pat_sub = broker.register_subscriber(scope.clone()).await.unwrap();

    let ack = broker
        .subscribe(exact_sub.id(), &[Bytes::from_static(b"orders.created")])
        .await
        .unwrap();
    assert_eq!(ack.len(), 1);
    assert_eq!(
        encode_to_bytes(&ack[0], RespVersion::Resp2),
        Bytes::from_static(b"*3\r\n$9\r\nsubscribe\r\n$14\r\norders.created\r\n:1\r\n")
    );
    assert_eq!(
        encode_to_bytes(&ack[0], RespVersion::Resp3),
        Bytes::from_static(b">3\r\n$9\r\nsubscribe\r\n$14\r\norders.created\r\n:1\r\n")
    );

    let pack = broker
        .psubscribe(pat_sub.id(), &[Bytes::from_static(b"orders.*")])
        .await
        .unwrap();
    assert_eq!(pack.len(), 1);
    assert_eq!(
        encode_to_bytes(&pack[0], RespVersion::Resp3),
        Bytes::from_static(b">3\r\n$10\r\npsubscribe\r\n$8\r\norders.*\r\n:1\r\n")
    );

    let delivered = publish_on_test_worker(&broker, &scope, b"orders.created", b"{\"id\":42}")
        .await
        .unwrap();
    assert_eq!(delivered, 2);

    let msg = tokio::time::timeout(Duration::from_secs(1), exact_sub.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        msg,
        RespValue::Push(vec![
            RespValue::bulk("message"),
            RespValue::bulk("orders.created"),
            RespValue::bulk("{\"id\":42}"),
        ])
    );

    let pmsg = tokio::time::timeout(Duration::from_secs(1), pat_sub.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        pmsg,
        RespValue::Push(vec![
            RespValue::bulk("pmessage"),
            RespValue::bulk("orders.*"),
            RespValue::bulk("orders.created"),
            RespValue::bulk("{\"id\":42}"),
        ])
    );

    let unsub = broker.unsubscribe(exact_sub.id(), &[]).await.unwrap();
    assert_eq!(
        unsub[0],
        RespValue::Push(vec![
            RespValue::bulk("unsubscribe"),
            RespValue::bulk("orders.created"),
            RespValue::integer(0),
        ])
    );

    let punsub = broker.punsubscribe(pat_sub.id(), &[]).await.unwrap();
    assert_eq!(
        punsub[0],
        RespValue::Push(vec![
            RespValue::bulk("punsubscribe"),
            RespValue::bulk("orders.*"),
            RespValue::integer(0),
        ])
    );

    broker.shutdown().await;
}

#[tokio::test]
async fn cross_pod_fanout_row_format_zero_local_echo_and_tenant_isolation() {
    let table = Arc::new(RealKvTable::new());
    let clock = Arc::new(MockClock::new(1_700_000_010_000));
    let pod_a = make_broker(
        "pod-a",
        Arc::clone(&table),
        Arc::clone(&clock),
        256,
        256 * 1024,
    );
    let pod_b = make_broker(
        "pod-b",
        Arc::clone(&table),
        Arc::clone(&clock),
        256,
        256 * 1024,
    );

    let scope_a = PubSubScope::new("tenant-a", "prod");
    let scope_b = PubSubScope::new("tenant-b", "prod");

    let mut sub_a_local = pod_a.register_subscriber(scope_a.clone()).await.unwrap();
    let mut sub_b_remote = pod_b.register_subscriber(scope_a.clone()).await.unwrap();
    let mut sub_b_pattern = pod_b.register_subscriber(scope_a.clone()).await.unwrap();
    let mut sub_other_tenant = pod_b.register_subscriber(scope_b.clone()).await.unwrap();

    pod_a
        .subscribe(sub_a_local.id(), &[Bytes::from_static(b"chat.room1")])
        .await
        .unwrap();
    pod_b
        .subscribe(sub_b_remote.id(), &[Bytes::from_static(b"chat.room1")])
        .await
        .unwrap();
    pod_b
        .psubscribe(sub_b_pattern.id(), &[Bytes::from_static(b"chat.*")])
        .await
        .unwrap();
    pod_b
        .subscribe(sub_other_tenant.id(), &[Bytes::from_static(b"chat.room1")])
        .await
        .unwrap();

    // Advance 1ms and publish on Pod A.
    clock.advance_ms(1);
    let delivered = publish_on_test_worker(&pod_a, &scope_a, b"chat.room1", b"hello-world")
        .await
        .unwrap();
    assert_eq!(delivered, 1);

    // Verify exact `_gamja.kvstore.pubsub` row format and 30s TTL.
    let expected_stripe = channel_stripe(b"chat.room1");
    let expected_pk = pubsub_pk("tenant-a", "prod", 0, expected_stripe);
    assert_eq!(
        expected_pk,
        format!("P:tenant-a:prod:0:{expected_stripe:02}")
    );
    assert_eq!(
        pubsub_pk("tenant-a", "prod", 12, 3),
        "P:tenant-a:prod:12:03"
    );
    assert_eq!(table.row_count(), 1);
    let rows = table.rows_for_pk(&expected_pk);
    assert_eq!(rows.len(), 1);
    let (sk, item) = rows.into_iter().next().unwrap();
    assert_eq!(parse_origin_pod(&sk), Some("pod-a"));
    assert_eq!(item.get(ATTR_PK), Some(&AttributeValue::S(expected_pk)));
    assert_eq!(item.get(ATTR_SK), Some(&AttributeValue::S(sk)));
    assert_eq!(
        item.get(ATTR_CH),
        Some(&AttributeValue::S("chat.room1".to_owned()))
    );
    assert_eq!(
        item.get(ATTR_PAYLOAD),
        Some(&AttributeValue::B(b"hello-world".to_vec()))
    );
    let expected_ttl = (clock.now_ms() / 1_000) + PUBSUB_TTL_SECS;
    assert_eq!(
        item.get(ATTR_TTL_SECS),
        Some(&AttributeValue::N(expected_ttl.to_string()))
    );

    // Local subscriber on Pod A receives immediately.
    let local_msg = tokio::time::timeout(Duration::from_millis(100), sub_a_local.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        local_msg,
        RespValue::Push(vec![
            RespValue::bulk("message"),
            RespValue::bulk("chat.room1"),
            RespValue::bulk("hello-world"),
        ])
    );

    // Remote subscribers on Pod B receive via DDB stripe poller.
    let remote_msg = tokio::time::timeout(Duration::from_secs(1), sub_b_remote.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(remote_msg, local_msg);

    let remote_pmsg = tokio::time::timeout(Duration::from_secs(1), sub_b_pattern.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        remote_pmsg,
        RespValue::Push(vec![
            RespValue::bulk("pmessage"),
            RespValue::bulk("chat.*"),
            RespValue::bulk("chat.room1"),
            RespValue::bulk("hello-world"),
        ])
    );

    // Zero duplicate local echo on Pod A even after its stripe poller ticks.
    assert!(
        tokio::time::timeout(Duration::from_millis(60), sub_a_local.recv())
            .await
            .is_err(),
        "origin pod must skip its own DDB row and never duplicate-deliver"
    );

    // Tenant B subscriber never sees Tenant A messages.
    assert!(
        tokio::time::timeout(Duration::from_millis(60), sub_other_tenant.recv())
            .await
            .is_err(),
        "tenant-b must never receive tenant-a Pub/Sub events"
    );

    pod_a.shutdown().await;
    pod_b.shutdown().await;
}

#[tokio::test]
async fn slow_subscriber_eviction_on_msg_cap_and_byte_cap_without_blocking_publisher() {
    let table = Arc::new(RealKvTable::new());
    let clock = Arc::new(MockClock::new(1_700_000_020_000));
    let scope = PubSubScope::new("tenant-a", "default");

    // 1. Message-count cap eviction (cap = 256 msgs).
    let broker_msgs = make_broker(
        "pod-m",
        Arc::clone(&table),
        Arc::clone(&clock),
        256,
        256 * 1024,
    );
    let mut slow = broker_msgs
        .register_subscriber(scope.clone())
        .await
        .unwrap();
    let mut fast = broker_msgs
        .register_subscriber(scope.clone())
        .await
        .unwrap();
    broker_msgs
        .subscribe(slow.id(), &[Bytes::from_static(b"firehose")])
        .await
        .unwrap();
    broker_msgs
        .subscribe(fast.id(), &[Bytes::from_static(b"firehose")])
        .await
        .unwrap();

    for i in 0..270u32 {
        let payload = Bytes::from(format!("m-{i}"));
        publish_on_test_worker(&broker_msgs, &scope, b"firehose", &payload)
            .await
            .unwrap();
        let received = tokio::time::timeout(Duration::from_millis(200), fast.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(received, RespValue::Push(_)));
    }
    tokio::time::timeout(Duration::from_millis(200), slow.wait_disconnected())
        .await
        .expect("slow subscriber exceeding 256 msgs must be evicted");
    assert!(slow.is_disconnected());
    assert!(!fast.is_disconnected());
    broker_msgs.shutdown().await;

    // 2. Byte cap eviction (cap = 256 KiB; 16 KiB messages overflow after ~16 msgs << 256 msgs).
    let broker_bytes = make_broker("pod-b", table, clock, 256, 256 * 1024);
    let mut slow_b = broker_bytes
        .register_subscriber(scope.clone())
        .await
        .unwrap();
    let mut fast_b = broker_bytes
        .register_subscriber(scope.clone())
        .await
        .unwrap();
    broker_bytes
        .subscribe(slow_b.id(), &[Bytes::from_static(b"blobs")])
        .await
        .unwrap();
    broker_bytes
        .subscribe(fast_b.id(), &[Bytes::from_static(b"blobs")])
        .await
        .unwrap();

    let big_payload = Bytes::from(vec![b'x'; 20 * 1024]);
    for _ in 0..20 {
        publish_on_test_worker(&broker_bytes, &scope, b"blobs", &big_payload)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(200), fast_b.recv())
            .await
            .unwrap()
            .unwrap();
    }
    tokio::time::timeout(Duration::from_millis(200), slow_b.wait_disconnected())
        .await
        .expect("slow subscriber exceeding 256 KiB byte cap must be evicted");
    assert!(slow_b.is_disconnected());
    assert!(!fast_b.is_disconnected());
    broker_bytes.shutdown().await;
}

#[tokio::test]
async fn max_subscriptions_per_connection_cap_enforced() {
    let table = Arc::new(RealKvTable::new());
    let clock = Arc::new(MockClock::new(1_700_000_030_000));
    let broker = make_broker("pod-cap", table, clock, 256, 256 * 1024);
    let scope = PubSubScope::new("tenant-a", "default");
    let sub = broker.register_subscriber(scope).await.unwrap();

    let channels: Vec<Bytes> = (0..MAX_SUBSCRIPTIONS_PER_CONN)
        .map(|i| Bytes::from(format!("ch-{i}")))
        .collect();
    let acks = broker.subscribe(sub.id(), &channels).await.unwrap();
    assert_eq!(acks.len(), MAX_SUBSCRIPTIONS_PER_CONN);
    assert_eq!(
        broker.subscription_count(sub.id()).await,
        Some(MAX_SUBSCRIPTIONS_PER_CONN)
    );

    // One more exact channel or pattern must fail closed.
    let err_ch = broker
        .subscribe(sub.id(), &[Bytes::from_static(b"overflow-ch")])
        .await
        .unwrap_err();
    assert!(matches!(err_ch, RespValue::SimpleError(_)));

    let err_pat = broker
        .psubscribe(sub.id(), &[Bytes::from_static(b"overflow-*")])
        .await
        .unwrap_err();
    assert!(matches!(err_pat, RespValue::SimpleError(_)));

    broker.shutdown().await;
}

