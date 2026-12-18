//! Phase B4 (`#1472`) multi-shard (`K = 4`) durable commit-time S3 object-event outbox tests:
//! - Multi-shard (`K = 4`) Function + Auto-RAG delivery in per-bucket order, zero keys for
//!   unsubscribed buckets, and exact `0` residual `\x82s3evt/` keys after pruning.
//! - Stateless gateway disconnect right after `PUT` + mid-batch dispatcher crash/restart:
//!   resumes from durable `\x82s3evt_cursor/<subscriber>` with zero lost events.
//! - 24-hour retention expiration via injectable clock + `:9090/metrics` `s3_events_expired_total`.
//! - 50,000-PUT burst to a subscribed bucket delivering all 50,000 events with `0` dropped and
//!   `0` residual `\x82s3evt/` keys.

use super::outbox_fixture::*;
use super::{http_get, k4_harness::K4AgentNode, test_pki, wave16a_multishard::k4_agent_cfg};
use contracts::{
    ObjectService,
    auto_rag::{
        CreateAutoRagPolicyReq,
        rpc::{AutoRagRpcReq, AutoRagRpcResp},
    },
    containers::Directory,
    s3_events::{
        S3_EVENT_RETENTION_MS, S3_EVENT_SUBSCRIBER_FUNCTION, S3EventOwner,
        decode_s3_event_cursor_value, encode_s3_event_cursor_key, with_publication_owner,
    },
    table::{PlatformTableClient, TableId},
};
use gamja_agent::{
    AgentNode,
    runtime::s3_events::{FunctionEventInvoker, FunctionInvocation},
};
use model::{
    ChunkId, DatasetId, Error, ObjectCondition, OperationId, PreparedReceipt, Result, time::now_ms,
};
use parking_lot::Mutex;
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

struct FailAfterNInvoker {
    limit: usize,
    delivered: Mutex<Vec<FunctionInvocation>>,
    failures: AtomicUsize,
}

impl FailAfterNInvoker {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            delivered: Mutex::new(Vec::new()),
            failures: AtomicUsize::new(0),
        }
    }

    fn delivered(&self) -> Vec<FunctionInvocation> {
        self.delivered.lock().clone()
    }
}

impl FunctionEventInvoker for FailAfterNInvoker {
    fn invoke(&self, invocation: FunctionInvocation) -> Result<()> {
        let mut guard = self.delivered.lock();
        if guard.len() < self.limit {
            guard.push(invocation);
            Ok(())
        } else {
            self.failures.fetch_add(1, Ordering::Relaxed);
            Err(Error::Backend("injected downstream function outage".into()))
        }
    }
}

#[derive(Default)]
struct BurstInvoker {
    count: AtomicUsize,
    first_mismatch: Mutex<Option<usize>>,
}

impl BurstInvoker {
    fn count(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }
}

impl FunctionEventInvoker for BurstInvoker {
    fn invoke(&self, invocation: FunctionInvocation) -> Result<()> {
        // One ordered bucket lets us check every identity in constant space.
        let i = self.count.fetch_add(1, Ordering::AcqRel);
        let payload: serde_json::Value =
            serde_json::from_str(&invocation.payload_json).map_err(Error::backend)?;
        let records = &payload["Records"];
        if invocation.bucket != "burst-50k"
            || records.as_array().is_none_or(|rows| rows.len() != 1)
            || records[0]["s3"]["object"]["key"] != format!("burst%2Fk-{i:06}.bin")
        {
            self.first_mismatch.lock().get_or_insert(i);
        }
        Ok(())
    }
}

use model::time::ManualClock;

fn platform(node: &AgentNode) -> Result<PlatformTableClient> {
    Ok(PlatformTableClient::from_unified(Arc::new(
        test_pki().platform_table(node.rpc_addr())?,
    )))
}

fn seed_outbox_owner(node: &AgentNode, name: &str) -> Result<()> {
    let contracts::containers::BucketLifecycle::Active(bucket) = test_pki()
        .catalog(node.rpc_addr())?
        .bucket_lifecycle(name)?
    else {
        return Err(Error::NotFound);
    };
    super::runtime_features::seed_rag_owner(node, &bucket, "tenant-from-record")
}

fn event_owner(dataset: DatasetId, revision: u64) -> S3EventOwner {
    S3EventOwner::Verified {
        namespace: "tenant-from-record".to_owned(),
        bucket_generation: format!("{}:{revision}:1", dataset.0),
    }
}

fn put_function_notification(
    node: &AgentNode,
    bucket: &str,
    dataset: DatasetId,
    revision: u64,
    function_arn: &str,
    events: &[&str],
) -> Result<()> {
    put_function_rule(
        &platform(node)?,
        node,
        bucket,
        format!("{}:{revision}:1", dataset.0),
        function_arn,
        events,
    )
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(15));
    }
    pred()
}

fn wait_checkpoints_idle(node: &AgentNode, timeout: Duration) {
    assert!(
        wait_until(timeout, || {
            node.microstore_router().shards().iter().all(|s| {
                s.owner
                    .runtime()
                    .pending_status()
                    .is_ok_and(|p| p.total == 0)
            })
        }),
        "approval checkpoints did not drain in time"
    );
}

#[test]
fn k4_multishard_outbox_delivers_function_and_autorag_and_prunes_to_zero_residual() -> Result<()> {
    let k4 = K4AgentNode::start("s3evt-k4")?;
    let node = k4.node();
    let dispatcher = node.s3_event_dispatcher().unwrap();
    let invoker = Arc::new(RecordingFunctionInvoker::default());
    dispatcher.set_function_invoker(Some(invoker.clone()));

    let shard_buckets = k4.bucket_on_every_shard("sub")?;
    assert_eq!(shard_buckets.len(), 4);

    // Create one unsubscribed bucket to verify zero outbox keys are written for it.
    let catalog = test_pki().catalog(node.rpc_addr())?;
    let unsub = catalog.create(create_bucket_req("unsub-zero-keys"))?;

    // Configure Function triggers on all 4 subscribed buckets (one per shard).
    for (shard_id, (bucket, dataset, rev)) in &shard_buckets {
        put_function_notification(
            node,
            bucket,
            *dataset,
            *rev,
            &format!("arn:gamja:function:us-east-1:root:function:shard-{shard_id}"),
            &["s3:ObjectCreated:*", "s3:ObjectRemoved:*"],
        )?;
    }

    // Configure an enabled Auto-RAG policy on shard 0's bucket.
    let (shard0_bucket, shard0_dataset, _) = &shard_buckets[&0];
    seed_outbox_owner(node, shard0_bucket)?;
    let target_table_name = "rag_chunks_s3evt";
    let autorag_client = test_pki()
        .console_peer_pool()
        .autorag_client(node.rpc_addr(), Duration::from_secs(15))?;
    let policy_req: CreateAutoRagPolicyReq = serde_json::from_value(serde_json::json!({
        "policy_id": "rag-s3evt-0",
        "source_bucket": shard0_bucket,
        "prefix_filter": "docs/",
        "target_table": target_table_name,
        "enabled": true,
    }))
    .unwrap();
    let policy = policy_req.into_policy(1)?;
    autorag_client.call(&AutoRagRpcReq::EnsureTableAndUpsertPolicy {
        table_id: TableId(5001),
        policy,
    })?;
    dispatcher.registry().refresh()?;

    // Write PUT + DELETE on every subscribed shard and PUT on the unsubscribed bucket.
    let objects = test_pki().s3_objects(node.rpc_addr(), "user")?;
    objects.put_object_bytes(
        DatasetId(unsub.dataset),
        "ignored/no-event.txt",
        b"unsubscribed payload",
        ObjectCondition::Any,
        &[],
    )?;
    for (shard_id, (_bucket, dataset, rev)) in &shard_buckets {
        let key = format!("docs/item-{shard_id}.md");
        let payload = format!("# Shard {shard_id}\n\nDurable commit-time S3 event outbox test.");
        with_publication_owner(event_owner(*dataset, *rev), || {
            objects.put_object_bytes(
                *dataset,
                &key,
                payload.as_bytes(),
                ObjectCondition::Any,
                &[],
            )
        })?;
        if *shard_id != 0 {
            with_publication_owner(event_owner(*dataset, *rev), || {
                objects.delete_object(*dataset, &key, ObjectCondition::Any)
            })?;
        }
    }
    wait_checkpoints_idle(node, Duration::from_secs(10));

    // Wait for per-shard dispatchers to deliver all 7 expected function events (4 PUTs + 3 DELETEs)
    // and prune every shard's `\x82s3evt/` prefix to exact 0 residual keys.
    assert!(
        wait_until(Duration::from_secs(10), || {
            let _ = dispatcher.drain_all_shards_once();
            invoker.snapshot().len() == 7 && count_s3_event_keys_all_shards(node).unwrap_or(1) == 0
        }),
        "expected 7 function invocations and 0 residual keys, got {} events and {} keys",
        invoker.snapshot().len(),
        count_s3_event_keys_all_shards(node)?,
    );

    let delivered = invoker.snapshot();
    for (shard_id, (bucket, _dataset, _rev)) in &shard_buckets {
        let expected_fn = format!("arn:gamja:function:us-east-1:root:function:shard-{shard_id}");
        let shard_events: Vec<serde_json::Value> = delivered
            .iter()
            .filter(|e| e.function_arn == expected_fn)
            .map(|e| serde_json::from_str(&e.payload_json).unwrap())
            .collect();
        let expected_count = if *shard_id == 0 { 1 } else { 2 };
        assert_eq!(shard_events.len(), expected_count);
        assert_eq!(
            shard_events[0]["Records"][0]["eventName"],
            "ObjectCreated:Put"
        );
        assert_eq!(
            shard_events[0]["Records"][0]["s3"]["bucket"]["name"],
            *bucket
        );
        if *shard_id != 0 {
            assert_eq!(
                shard_events[1]["Records"][0]["eventName"],
                "ObjectRemoved:Delete"
            );
        }
    }
    // Unsubscribed bucket never emitted an event.
    assert!(
        delivered
            .iter()
            .all(|e| !e.source_bucket_arn().contains("unsub-zero-keys"))
    );

    // The durable cursor can advance only after Auto-RAG completes, without a queue drain.
    let AutoRagRpcResp::QueueStats(stats) = autorag_client.call(&AutoRagRpcReq::QueueStats)? else {
        panic!("expected QueueStats");
    };
    assert!(
        stats.queue_len == 0
            && stats.enqueued_total == 0
            && stats.processed_events_total >= 1
            && stats.failed_events_total == 0,
        "unexpected Auto-RAG stats: {stats:?}"
    );
    let _ = shard0_dataset;
    assert_eq!(count_s3_event_keys_all_shards(node)?, 0);

    k4.shutdown()
}

#[test]
fn dispatcher_crash_mid_batch_and_gateway_kill_redeliver_from_durable_cursor() -> Result<()> {
    let mut k4 = K4AgentNode::start("s3evt-crash")?;
    let (bucket, dataset, rev) = {
        let node = k4.node();
        let catalog = test_pki().catalog(node.rpc_addr())?;
        let created = catalog.create(create_bucket_req("crash-redeliver"))?;
        put_function_notification(
            node,
            &created.name,
            DatasetId(created.dataset),
            created.revision,
            "arn:gamja:function:us-east-1:root:function:crash-fn",
            &["s3:ObjectCreated:Put"],
        )?;

        // Inject downstream failure after the first 4 events.
        let failing = Arc::new(FailAfterNInvoker::new(4));
        let dispatcher = node.s3_event_dispatcher().unwrap();
        dispatcher.set_function_invoker(Some(failing.clone()));

        // Simulate a stateless gw-s3 client completing 10 PUTs and immediately dying (dropped).
        {
            let gw_client = test_pki().s3_objects(node.rpc_addr(), "user")?;
            for i in 0..10 {
                with_publication_owner(
                    event_owner(DatasetId(created.dataset), created.revision),
                    || {
                        gw_client.put_object_bytes(
                            DatasetId(created.dataset),
                            &format!("batch/obj-{i:02}.txt"),
                            format!("payload-{i}").as_bytes(),
                            ObjectCondition::Any,
                            &[],
                        )
                    },
                )?;
            }
        }
        wait_checkpoints_idle(node, Duration::from_secs(10));

        assert!(
            wait_until(Duration::from_secs(10), || {
                let _ = dispatcher.drain_all_shards_once();
                failing.delivered().len() == 4
                    && failing.failures.load(Ordering::Relaxed) >= 1
                    && count_s3_event_keys_all_shards(node).unwrap_or(0) == 6
            }),
            "expected 4 delivered and 6 remaining durable events before restart, got delivered={} keys={}",
            failing.delivered().len(),
            count_s3_event_keys_all_shards(node)?,
        );

        // Verify durable cursor persisted at seq == 4 on the bucket's owning shard.
        let shard = node
            .microstore_router()
            .shard_for_dataset_healthy(DatasetId(created.dataset))?;
        let cursor_raw = shard
            .read_snapshot()
            .snapshot()?
            .get(&encode_s3_event_cursor_key(S3_EVENT_SUBSCRIBER_FUNCTION))?
            .expect("durable function-trigger cursor must exist");
        assert_eq!(decode_s3_event_cursor_value(&cursor_raw)?, 4);

        (created.name, DatasetId(created.dataset), created.revision)
    };

    // Restart the entire K=4 agent from disk (simulating dispatcher crash mid-batch).
    k4.restart()?;
    let node = k4.node();
    let dispatcher = node.s3_event_dispatcher().unwrap();
    let recovered = Arc::new(RecordingFunctionInvoker::default());
    dispatcher.set_function_invoker(Some(recovered.clone()));

    assert!(
        wait_until(Duration::from_secs(10), || {
            let _ = dispatcher.drain_all_shards_once();
            recovered.snapshot().len() == 6
                && count_s3_event_keys_all_shards(node).unwrap_or(1) == 0
        }),
        "expected remaining 6 events redelivered after restart, got {} events and {} keys",
        recovered.snapshot().len(),
        count_s3_event_keys_all_shards(node)?,
    );

    let keys: Vec<String> = recovered
        .snapshot()
        .iter()
        .map(|e| {
            let v: serde_json::Value = serde_json::from_str(&e.payload_json).unwrap();
            v["Records"][0]["s3"]["object"]["key"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(
        keys,
        (4..10)
            .map(|i| format!("batch%2Fobj-{i:02}.txt"))
            .collect::<Vec<_>>()
    );
    let _ = (bucket, dataset, rev);
    assert_eq!(count_s3_event_keys_all_shards(node)?, 0);

    k4.shutdown()
}

#[test]
fn outbox_24h_retention_expires_undelivered_events_and_exposes_openmetrics() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = k4_agent_cfg(
        "s3evt-expire",
        "rack-a",
        &dir.path().join("data"),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        true,
        32,
    );
    let node = AgentNode::start(cfg)?;
    let metrics_addr = node.metrics_addr().expect("metrics server bound");
    let dispatcher = node.s3_event_dispatcher().unwrap();

    let clock = ManualClock::arc(now_ms());
    dispatcher.set_clock(clock.clone());
    // Permanently failing invoker holds the function-trigger cursor at 0.
    dispatcher.set_function_invoker(Some(Arc::new(FailAfterNInvoker::new(0))));

    let catalog = test_pki().catalog(node.rpc_addr())?;
    let created = catalog.create(create_bucket_req("expire-bucket"))?;
    put_function_notification(
        &node,
        &created.name,
        DatasetId(created.dataset),
        created.revision,
        "arn:gamja:function:us-east-1:root:function:down-fn",
        &["s3:ObjectCreated:Put"],
    )?;

    let objects = test_pki().s3_objects(node.rpc_addr(), "user")?;
    for i in 0..5 {
        with_publication_owner(
            event_owner(DatasetId(created.dataset), created.revision),
            || {
                objects.put_object_bytes(
                    DatasetId(created.dataset),
                    &format!("expire/obj-{i}.txt"),
                    b"will-expire",
                    ObjectCondition::Any,
                    &[],
                )
            },
        )?;
    }
    wait_checkpoints_idle(&node, Duration::from_secs(10));
    let _ = dispatcher.drain_all_shards_once()?;
    assert_eq!(count_s3_event_keys_all_shards(&node)?, 5);
    assert_eq!(dispatcher.metrics().snapshot().expired_function, 0);

    // Advance clock past the 24-hour retention window and drain.
    clock.advance_ms(S3_EVENT_RETENTION_MS + 1_000);
    assert!(
        wait_until(Duration::from_secs(10), || {
            let _ = dispatcher.drain_all_shards_once();
            count_s3_event_keys_all_shards(&node).unwrap_or(1) == 0
        }),
        "expired events must be pruned to 0 residual keys"
    );

    let snap = dispatcher.metrics().snapshot();
    assert_eq!(snap.expired_function, 5);
    assert_eq!(snap.expired_auto_rag, 0);

    let (status, body) = http_get(metrics_addr, "/metrics")?;
    assert_eq!(status, 200);
    assert!(
        body.contains("s3_events_expired_total{subscriber=\"function-trigger\"} 5"),
        "missing function-trigger expiry metric in /metrics:\n{body}"
    );
    assert!(
        body.contains("s3_events_expired_total{subscriber=\"auto-rag\"} 0"),
        "missing auto-rag expiry metric in /metrics:\n{body}"
    );

    node.shutdown()
}

#[test]
#[ignore = "heavy: 50k PUT outbox burst"]
fn burst_50k_puts_delivers_all_events_zero_dropped_and_zero_residual() -> Result<()> {
    assert_outbox_burst::<50_000>()
}

#[test]
fn burst_200_puts_delivers_all_events_zero_dropped_and_zero_residual() -> Result<()> {
    assert_outbox_burst::<200>()
}

fn assert_outbox_burst<const TOTAL_PUTS: usize>() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let data_dir = dir.path().join("data");
    let cfg = k4_agent_cfg(
        "s3evt-50k",
        "rack-a",
        &data_dir,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        false,
        32,
    );
    // Pre-provision sparse images large enough to hold 50,000 objects + outbox burst.
    let limits = volume::Limits::default();
    let profile = volume::StoreRuntimeProfile::from_limits(&limits);
    let disks = cfg.storage.resolve_microstore_disks(&cfg.datasets.devices);
    drop(pool::MicroStoreRouter::open_with_image_capacity(
        cfg.storage.build_microstore_config(limits, profile),
        disks,
        1 << 30,
    )?);
    let node = AgentNode::start(cfg)?;
    let dispatcher = node.s3_event_dispatcher().unwrap();
    let counter = Arc::new(BurstInvoker::default());
    dispatcher.set_function_invoker(Some(counter.clone()));

    let catalog = test_pki().catalog(node.rpc_addr())?;
    let created = catalog.create(create_bucket_req("burst-50k"))?;
    let dataset = DatasetId(created.dataset);
    put_function_notification(
        &node,
        &created.name,
        dataset,
        created.revision,
        "arn:gamja:function:us-east-1:root:function:burst-fn",
        &["s3:ObjectCreated:Put"],
    )?;

    let payload = b"b4-burst";
    let content_hash = ChunkId::from_bytes(payload);
    let shard = node
        .microstore_router()
        .shard_for_dataset_healthy(dataset)?;
    let owner = shard.store_id();
    for i in 0..TOTAL_PUTS {
        let key = format!("burst/k-{i:06}.bin");
        let receipt = PreparedReceipt {
            dataset_id: dataset,
            operation_id: OperationId((i as u128) + 1_000_000),
            logical_bytes: payload.len() as u64,
            content_hash,
        };
        with_publication_owner(event_owner(dataset, created.revision), || {
            shard.pool().metadata().commit_native_object(
                owner,
                dataset,
                &key,
                ObjectCondition::Any,
                &[],
                |_tx| Ok(receipt.clone()),
            )
        })?;
    }

    assert!(
        wait_until(Duration::from_secs(60), || {
            let _ = dispatcher.drain_all_shards_once();
            counter.count() == TOTAL_PUTS && count_s3_event_keys_all_shards(&node).unwrap_or(1) == 0
        }),
        "expected {TOTAL_PUTS} delivered events with 0 residual keys, got delivered={} keys={}",
        counter.count(),
        count_s3_event_keys_all_shards(&node)?,
    );
    assert_eq!(counter.count(), TOTAL_PUTS);
    assert_eq!(*counter.first_mismatch.lock(), None);
    assert_eq!(count_s3_event_keys_all_shards(&node)?, 0);

    node.shutdown()
}
