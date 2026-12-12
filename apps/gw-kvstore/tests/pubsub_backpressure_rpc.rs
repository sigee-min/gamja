//! Integration test for Pub/Sub PSUBSCRIBE burst against a real RPC server with `max_workers = 2` (#1462).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use contracts::table::{
    AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp, CommitTransactReq,
    DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, PrepareTransactReq,
    PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp, TableId,
    TableMetricsSnapshot, TablePort, TransactWriteReq, TransactWriteResp, UpdateItemReq,
    UpdateItemResp,
};
use kvstore::pubsub::{
    DEFAULT_ACTIVATION_TIMEOUT, DEFAULT_MAX_INFLIGHT_POLLS, PubSubBroker, PubSubConfig, PubSubScope,
};
use model::time::SystemClock;
use model::{Error, Result};
use transport::{
    ClientConfig, MultiplexServices, ServerConfig, TableClient, TableServices, start_multiplex,
};

const TEST_TOKEN: &str = "pubsub-backpressure-test-token-0123456789";
const TABLE_ID: TableId = TableId(9005);

/// Minimal `TablePort` that sleeps briefly on `query` so 16 concurrent baseline queries
/// genuinely contend on the RPC server's `max_workers = 2` semaphore.
struct SlowQueryTablePort {
    query_delay: Duration,
    completed_queries: AtomicUsize,
}

impl SlowQueryTablePort {
    fn new(query_delay: Duration) -> Self {
        Self {
            query_delay,
            completed_queries: AtomicUsize::new(0),
        }
    }
}

impl TablePort for SlowQueryTablePort {
    fn put_item(&self, _req: &PutItemReq) -> Result<PutItemResp> {
        Ok(PutItemResp { attributes: None })
    }

    fn get_item(&self, _req: &GetItemReq) -> Result<GetItemResp> {
        Ok(GetItemResp { item: None })
    }

    fn delete_item(&self, _req: &DeleteItemReq) -> Result<DeleteItemResp> {
        Ok(DeleteItemResp { attributes: None })
    }

    fn update_item(&self, _req: &UpdateItemReq) -> Result<UpdateItemResp> {
        Ok(UpdateItemResp { attributes: None })
    }

    #[allow(clippy::disallowed_methods)]
    fn query(&self, _req: &QueryReq) -> Result<QueryResp> {
        std::thread::sleep(self.query_delay);
        self.completed_queries.fetch_add(1, Ordering::Relaxed);
        Ok(QueryResp {
            items: Vec::new(),
            last_evaluated_key: None,
            scanned_count: 0,
        })
    }

    fn batch_get(&self, _req: &BatchGetReq) -> Result<BatchGetResp> {
        Err(Error::InvalidArgument("unused in test".into()))
    }

    fn batch_write(&self, _req: &BatchWriteReq) -> Result<BatchWriteResp> {
        Err(Error::InvalidArgument("unused in test".into()))
    }

    fn transact_write(&self, _req: &TransactWriteReq) -> Result<TransactWriteResp> {
        Err(Error::InvalidArgument("unused in test".into()))
    }

    fn prepare_transact_item(&self, _req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        Err(Error::InvalidArgument("unused in test".into()))
    }

    fn commit_transact(&self, _req: &CommitTransactReq) -> Result<()> {
        Err(Error::InvalidArgument("unused in test".into()))
    }

    fn abort_transact(&self, _req: &AbortTransactReq) -> Result<()> {
        Err(Error::InvalidArgument("unused in test".into()))
    }

    fn table_metrics(&self, _table_id: TableId) -> Result<TableMetricsSnapshot> {
        Ok(TableMetricsSnapshot::default())
    }
}

#[tokio::test]
async fn psubscribe_64_pattern_burst_activates_under_agent_max_workers_2() {
    let backend = Arc::new(SlowQueryTablePort::new(Duration::from_millis(15)));
    let mut server_cfg = ServerConfig::loopback(0, TEST_TOKEN);
    server_cfg.max_workers = 2;
    server_cfg.io_worker_threads = Some(2);
    server_cfg.request_timeout = Duration::from_secs(5);

    let server = start_multiplex(
        server_cfg,
        MultiplexServices::default().with_table(TableServices::new(Arc::clone(&backend) as _)),
    )
    .expect("start loopback table RPC server");

    let mut client_cfg = ClientConfig::new(server.address(), TEST_TOKEN);
    client_cfg.timeout = Duration::from_secs(5);
    let table_client: Arc<dyn TablePort> =
        Arc::new(TableClient::with_config(client_cfg).expect("create TableClient"));

    let mut cfg = PubSubConfig::new("pod-burst".parse().expect("valid test origin"), TABLE_ID);
    assert_eq!(cfg.max_inflight_polls, DEFAULT_MAX_INFLIGHT_POLLS);
    assert_eq!(cfg.max_inflight_polls, 16);
    assert_eq!(cfg.activation_timeout, DEFAULT_ACTIVATION_TIMEOUT);
    cfg.poll_interval = Duration::from_millis(100);

    let broker = PubSubBroker::new(cfg, table_client, Arc::new(SystemClock));
    let scope = PubSubScope::new("tenant-burst", "default");
    let sub = broker.register_subscriber(scope).await.unwrap();

    let patterns: Vec<Bytes> = (0..64)
        .map(|i| Bytes::from(format!("burst.{i:02}.*")))
        .collect();
    let acks = broker
        .psubscribe(sub.id(), &patterns)
        .await
        .expect("all 64 patterns must activate despite agent max_workers = 2");

    assert_eq!(acks.len(), 64);
    assert_eq!(broker.subscription_count(sub.id()).await, Some(64));
    assert!(
        broker.counters().activation_backpressure_retries > 0,
        "16 concurrent baseline queries against max_workers = 2 must exercise back-pressure retries"
    );
    assert!(
        backend.completed_queries.load(Ordering::Relaxed) >= 16,
        "all 16 stripes must complete baseline queries"
    );

    broker.shutdown().await;
    server.shutdown().expect("shutdown loopback RPC server");
}
