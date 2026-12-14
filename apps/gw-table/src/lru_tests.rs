#![allow(clippy::disallowed_types)]
use crate::{
    config::TableGatewayConfig,
    coordinator_2pc::PartitionExecutor,
    gateway::LiveTableBackend,
    test_support::{
        TestTablePort, encode_pk, http_post_json, impl_table_port, make_schema, split_dir,
        start_gateway,
    },
};
use contracts::{
    controller::ReplicaGroupRecord,
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    table::{
        AttributeType, CompactVectorsReq, CompactVectorsResp, GetItemReq, GetItemResp, Item,
        PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange, PollCdcReq,
        PollCdcResp, PutItemReq, PutItemResp, StreamConsumerPort, TableId, TableName, TableSchema,
        VectorQueryReq, VectorQueryResp, VectorSearchPort,
    },
};
use model::{Error, Result};
use serde_json::json;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices,
    start_multiplex_tls,
};

type TestMtlsPems = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

fn test_mtls_pems() -> Result<TestMtlsPems> {
    let now = pki::now_secs();
    let (mat, ca) = pki::CaAuthority::generate("gw-table-lru-test", now)?;
    let dns = ["localhost".to_owned()];
    let ips = [std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
    let issue = |serial: u64, role: pki::PeerRole, node_id: &str| -> Result<(Vec<u8>, Vec<u8>)> {
        let kp = pki::generate_keypair_and_pop(|_| b"pop".to_vec())?;
        let signed = ca.sign_leaf(&pki::LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: now,
            ttl_secs: 3600,
        })?;
        Ok((signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
    };
    let (sc, sk) = issue(10, pki::PeerRole::Agent, "agent-1")?;
    let (cc, ck) = issue(11, pki::PeerRole::GatewayTable, "gw-table-1")?;
    Ok((mat.cert_pem.into_bytes(), sc, sk, cc, ck))
}

struct SplitAgent {
    group: u8,
    epoch: Arc<AtomicU64>,
    split_key: Vec<u8>,
    rows: Mutex<BTreeMap<(TableId, Vec<u8>), Item>>,
    calls: AtomicUsize,
}
impl SplitAgent {
    fn new(group: u8, epoch: Arc<AtomicU64>, split_key: Vec<u8>) -> Self {
        Self {
            group,
            epoch,
            split_key,
            rows: Mutex::default(),
            calls: AtomicUsize::new(0),
        }
    }
    fn check(&self, tid: TableId, pk: &[u8]) -> Result<()> {
        if self.epoch.load(Ordering::Acquire) >= 2
            && self.group == 1
            && pk >= self.split_key.as_slice()
        {
            return Err(contracts::table::partition_out_of_split_range(tid, 2));
        }
        Ok(())
    }
}
impl TestTablePort for SplitAgent {
    fn put_item(&self, r: &PutItemReq) -> Result<PutItemResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let pk = r.item["pk"]
            .as_key_scalar(AttributeType::String)?
            .encode_order_key()?;
        self.check(r.table_id, &pk)?;
        Ok(PutItemResp {
            attributes: self
                .rows
                .lock()
                .unwrap()
                .insert((r.table_id, pk), r.item.clone()),
        })
    }
    fn get_item(&self, r: &GetItemReq) -> Result<GetItemResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let pk = r.key.encode_partition_key()?;
        self.check(r.table_id, &pk)?;
        Ok(GetItemResp {
            item: self.rows.lock().unwrap().get(&(r.table_id, pk)).cloned(),
        })
    }
}
impl_table_port!(SplitAgent, scan);
impl VectorSearchPort for SplitAgent {
    fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
        Err(Error::NotFound)
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Err(Error::NotFound)
    }
}
impl StreamConsumerPort for SplitAgent {
    fn poll_cdc(&self, _: &PollCdcReq) -> Result<PollCdcResp> {
        Err(Error::NotFound)
    }
}
impl PartitionDirectoryPort for SplitAgent {
    fn get_table_schema(&self, id: TableId) -> Result<TableSchema> {
        Ok(make_schema(id.0, &format!("tbl_{}", id.0), false, 100, 100))
    }
    fn get_table_schema_by_name(&self, n: &TableName) -> Result<TableSchema> {
        Ok(make_schema(1, n.as_str(), false, 100, 100))
    }
    fn get_directory(&self, id: TableId) -> Result<PartitionDirectorySnapshot> {
        Ok(
            if self.epoch.load(Ordering::Acquire) >= 2 && id == TableId(1) {
                split_dir(TableId(1), 2, &["m"])
            } else {
                split_dir(id, 1, &[])
            },
        )
    }
    fn route_key(&self, id: TableId, pk: &[u8]) -> Result<PartitionRange> {
        self.get_directory(id)?.locate(pk).cloned()
    }
}

#[tokio::test]
async fn live_backend_lru_bounded_eviction_steady_state_hits_and_split_retry() -> Result<()> {
    let (split_pk, epoch) = (encode_pk("m"), Arc::new(AtomicU64::new(1)));
    let p1 = Arc::new(SplitAgent::new(1, epoch.clone(), split_pk.clone()));
    let p2 = Arc::new(SplitAgent::new(2, epoch.clone(), split_pk));
    let (ca, sc, sk, cc, ck) = test_mtls_pems()?;
    let start = |p: Arc<SplitAgent>| {
        start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(
                TableServices::from_ports(p.clone(), p.clone(), p.clone()).with_directory(p),
            ),
            &sc,
            &sk,
            &ca,
        )
    };
    let (srv1, srv2) = (start(p1)?, start(p2.clone())?);
    let (r1, r2) = (ReplicaId([1; 16]), ReplicaId([2; 16]));
    let pool = AgentPool::new(
        vec![
            AgentEndpoint {
                node_id: "a1".into(),
                replica_id: Some(r1),
                address: srv1.address(),
                is_primary: true,
                ready: true,
            },
            AgentEndpoint {
                node_id: "a2".into(),
                replica_id: Some(r2),
                address: srv2.address(),
                is_primary: false,
                ready: true,
            },
        ],
        AgentPoolConfig::mtls(&ca, &cc, &ck)?,
    )?;
    let grec = |id, r| ReplicaGroupRecord {
        group_id: ReplicaGroupId([id; 16]),
        leader_replica: r,
        term: AuthorityTerm(1),
        members: vec![r],
        erasure: None,
        last_promotion_ms: 0,
        sub_quorum_fail_closed: false,
    };
    pool.replace_group_leaders(1, &[grec(1, r1), grec(2, r2)])?;

    let fetches = Arc::new(AtomicUsize::new(0));
    let (fc, ep) = (fetches.clone(), epoch.clone());
    let backend = Arc::new(
        LiveTableBackend::with_cache_capacity(pool, None, 2, "us-east-1".into())
            .with_directory_fetcher(Arc::new(move |tid| {
                fc.fetch_add(1, Ordering::Relaxed);
                Ok(if ep.load(Ordering::Acquire) >= 2 && tid == TableId(1) {
                    split_dir(TableId(1), 2, &["m"])
                } else {
                    split_dir(tid, 1, &[])
                })
            })),
    );
    assert_eq!(backend.cache_capacity(), 2);

    for i in 1..=2 {
        backend.put_cached_schema(make_schema(i, &format!("tbl_{i}"), false, 100, 100));
    }
    assert_eq!(
        (
            backend.schema_cache_len(),
            backend.resolve_schema("tbl_1").unwrap().id
        ),
        (2, TableId(1))
    );
    backend.put_cached_schema(make_schema(3, "tbl_3", false, 100, 100));
    assert_eq!(backend.schema_cache_len(), 2);

    let pk_a = encode_pk("a");
    for _ in 0..11 {
        assert_eq!(backend.route_key(TableId(1), &pk_a).unwrap().epoch, 1);
    }
    assert_eq!(fetches.load(Ordering::Relaxed), 1);
    for tid in [TableId(2), TableId(1), TableId(3)] {
        backend.route_key(tid, &pk_a).unwrap();
    }
    assert_eq!(
        (
            backend.directory_cache_len(),
            fetches.load(Ordering::Relaxed)
        ),
        (2, 3)
    );
    assert!(
        backend.cached_directory(TableId(2)).is_none()
            && backend.cached_directory(TableId(1)).is_some()
            && backend.cached_directory(TableId(3)).is_some()
    );

    let (addr, tx, srv) = start_gateway(backend.clone(), true, None).await;
    epoch.store(2, Ordering::Release);
    let (st, _) = http_post_json(
        addr,
        "/",
        Some("DynamoDB_20120810.PutItem"),
        Some("dynamodb"),
        &json!({"TableName":"tbl_1","Item":{"pk":{"S":"zeta"}}}),
    )
    .await;
    assert_eq!(
        (
            st,
            fetches.load(Ordering::Relaxed),
            p2.calls.load(Ordering::Relaxed),
            backend.cached_directory(TableId(1)).unwrap().epoch
        ),
        (200, 4, 1, 2)
    );
    let (st, got) = http_post_json(
        addr,
        "/",
        Some("DynamoDB_20120810.GetItem"),
        Some("dynamodb"),
        &json!({"TableName":"tbl_1","Key":{"pk":{"S":"zeta"}}}),
    )
    .await;
    assert_eq!(
        (
            st,
            got["Item"]["pk"]["S"].as_str(),
            fetches.load(Ordering::Relaxed),
            p2.calls.load(Ordering::Relaxed)
        ),
        (200, Some("zeta"), 4, 2)
    );

    let mut cfg = TableGatewayConfig::default();
    assert_eq!(cfg.directory_cache_capacity, 4096);
    cfg.directory_cache_capacity = 0;
    assert!(cfg.validate().is_err());

    let _ = tx.send(true);
    srv.await.unwrap();
    srv1.shutdown()?;
    srv2.shutdown()?;
    Ok(())
}
