use super::*;
use crate::{
    AgentPoolConfig, ControllerHandler, ControllerHttpResponse, MultiplexServices, ServerConfig,
    TableServices, start_controller_tls,
};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, ReplicaGroupRecord},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
    table::{
        AbortTransactReq, AttributeType, AttributeValue, CommitTransactReq, CompactVectorsReq,
        CompactVectorsResp, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp, Item,
        KeyAttribute, KeySchema, MultiVectorQueryReq, MultiVectorQueryResp,
        PartitionDirectorySnapshot, PartitionId, PartitionRange, PollCdcReq, PollCdcResp,
        ProvisionedThroughput, PutItemReq, PutItemResp, ReturnValues, StreamConsumerPort, TableId,
        TableMetricsSnapshot, TableOwnership, TablePort, TableSchema, VectorQueryReq,
        VectorQueryResp, VectorSearchPort,
    },
};
use model::{Error, Result};
use pki::PeerRole;
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

struct CountingStubPort {
    puts: AtomicUsize,
}

impl CountingStubPort {
    fn new() -> Self {
        Self {
            puts: AtomicUsize::new(0),
        }
    }

    fn put_count(&self) -> usize {
        self.puts.load(Ordering::Acquire)
    }
}

impl contracts::test_support::TestTablePort for CountingStubPort {
    fn unexpected_call(&self) -> model::Error {
        Error::NotFound
    }
    fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
        self.puts.fetch_add(1, Ordering::AcqRel);
        Ok(PutItemResp { attributes: None })
    }
    fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
        Ok(GetItemResp { item: None })
    }
    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        Ok(())
    }
    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        Ok(())
    }
    fn table_metrics(&self, _: TableId) -> Result<TableMetricsSnapshot> {
        Err(Error::NotFound)
    }
}
contracts::test_support::impl_table_port!(CountingStubPort);

impl VectorSearchPort for CountingStubPort {
    fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
        Err(Error::NotFound)
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Err(Error::NotFound)
    }
    fn hybrid_query(&self, _: &HybridQueryReq) -> Result<HybridQueryResp> {
        Err(Error::NotFound)
    }
    fn multi_vector_query(&self, _: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        Err(Error::NotFound)
    }
}

impl StreamConsumerPort for CountingStubPort {
    fn poll_cdc(&self, _: &PollCdcReq) -> Result<PollCdcResp> {
        Err(Error::NotFound)
    }
}

fn test_schema(tid: TableId) -> TableSchema {
    TableSchema {
        id: tid,
        name: "fail-closed-orders".into(),
        ownership: TableOwnership::default(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: vec![],
        gsis: vec![],
        vector_indexes: vec![],
        sparse_indexes: vec![],
        payload_indexes: vec![],
        multi_vector_indexes: vec![],
        ttl: None,
        throughput: ProvisionedThroughput {
            read_capacity_units: 10,
            write_capacity_units: 10,
        },
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    }
}

fn agent_record(rep: ReplicaId, node_id: &str, addr: SocketAddr, role: ReplicaRole) -> AgentRecord {
    AgentRecord {
        replica_id: rep,
        node_id: node_id.into(),
        pool_id: "01".repeat(16),
        rack: "rack-1".into(),
        rpc_addr: addr.to_string(),
        metrics_addr: None,
        role,
        node_state: NodeState::Active,
        last_heartbeat_ms: 1000,
        last_status: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: Default::default(),
        primary_affinity: None,
    }
}

fn run_fail_closed_case(all_sub_quorum_discovery: bool) -> Result<()> {
    let pair = crate::tests::mtls_pair(
        "pooled-fail-closed",
        PeerRole::Agent,
        PeerRole::GatewayTable,
    )?;
    let tid = TableId(9_101);
    let rep_a = ReplicaId([1; 16]);
    let rep_b = ReplicaId([2; 16]);
    let group1 = ReplicaGroupId([11; 16]);
    let group2 = ReplicaGroupId([22; 16]);

    let agent_a = Arc::new(CountingStubPort::new());
    let agent_b = Arc::new(CountingStubPort::new());
    let srv_a = crate::start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_table(TableServices::from_ports(
            agent_a.clone(),
            agent_a.clone(),
            agent_a.clone(),
        )),
        &pair.srv_cert,
        &pair.srv_key,
        &pair.ca_pem,
    )?;
    let srv_b = crate::start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_table(TableServices::from_ports(
            agent_b.clone(),
            agent_b.clone(),
            agent_b.clone(),
        )),
        &pair.srv_cert,
        &pair.srv_key,
        &pair.ca_pem,
    )?;

    let discover_calls = Arc::new(AtomicUsize::new(0));
    let calls_h = Arc::clone(&discover_calls);
    let addr_a = srv_a.address();
    let addr_b = srv_b.address();
    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        let calls = Arc::clone(&calls_h);
        Box::pin(async move {
            if req.path == "/v1/ctrl/watch-delta" {
                calls.fetch_add(1, Ordering::AcqRel);
                if !all_sub_quorum_discovery {
                    return ControllerHttpResponse::json(
                        503,
                        crate::http_json::encode_status_error_body(503, "discovery unavailable"),
                    );
                }
                let closed = |group_id, leader_replica| ReplicaGroupRecord {
                    group_id,
                    leader_replica,
                    term: AuthorityTerm(2),
                    members: vec![leader_replica],
                    erasure: None,
                    last_promotion_ms: 2,
                    sub_quorum_fail_closed: true,
                };
                let reply = contracts::test_support::watch_delta_snapshot_body(
                    &req.body,
                    2,
                    &[
                        agent_record(rep_a, "agent-a", addr_a, ReplicaRole::Primary),
                        agent_record(rep_b, "agent-b", addr_b, ReplicaRole::Follower),
                    ],
                    &[closed(group1, rep_a), closed(group2, rep_b)],
                )
                .unwrap();
                return ControllerHttpResponse::binary(200, reply);
            }
            ControllerHttpResponse::json(
                404,
                crate::http_json::encode_status_error_body(404, "not found"),
            )
        })
    });
    let ctrl_srv = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_controller_api(handler),
        &pair.srv_cert,
        &pair.srv_key,
        &pair.ca_pem,
    )?;
    let ctrl = ControllerClient::connect_mtls(
        vec![format!("https://{}", ctrl_srv.address())],
        &pair.ca_pem,
        &pair.cli_cert,
        &pair.cli_key,
    )?;

    let ep_a = AgentEndpoint {
        node_id: "agent-a".into(),
        replica_id: Some(rep_a),
        address: addr_a,
        is_primary: true,
        ready: true,
    };
    let ep_b = AgentEndpoint {
        node_id: "agent-b".into(),
        replica_id: Some(rep_b),
        address: addr_b,
        is_primary: false,
        ready: true,
    };
    // Pool starts with empty group_leaders (pending first topology update).
    let pool = AgentPool::new(
        vec![ep_a, ep_b],
        AgentPoolConfig::mtls(&pair.ca_pem, &pair.cli_cert, &pair.cli_key)?,
    )?;

    let cli = pool.pooled_table_with_controller(ctrl);
    cli.put_cached_schema(test_schema(tid))?;
    cli.put_cached_directory(PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![PartitionRange {
            id: PartitionId(1),
            table_id: tid,
            start_key: vec![],
            end_key: None,
            group_id: group2,
            epoch: 1,
        }],
    })?;

    let mut item = Item::new();
    item.insert("pk".into(), AttributeValue::S("k-1".into()));
    let err = cli
        .put_item(&PutItemReq {
            table_id: tid,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap_err();
    if all_sub_quorum_discovery {
        assert!(matches!(err, Error::ResourceExhausted(_)), "got {err:?}");
        assert!(matches!(
            pool.group_endpoint(group2),
            Err(Error::ResourceExhausted(_))
        ));
    }
    assert_eq!(discover_calls.load(Ordering::Acquire), 1);
    assert_eq!(
        agent_a.put_count(),
        0,
        "pool primary must not receive write"
    );
    assert_eq!(
        agent_b.put_count(),
        0,
        "unready group must not receive write"
    );

    ctrl_srv.shutdown()?;
    srv_a.shutdown()?;
    srv_b.shutdown()?;
    Ok(())
}

#[test]
fn pooled_table_fails_closed_when_discovery_returns_all_sub_quorum_fail_closed_groups() -> Result<()>
{
    run_fail_closed_case(true)
}

#[test]
fn pooled_table_fails_closed_when_discovery_fails_before_first_mapping() -> Result<()> {
    run_fail_closed_case(false)
}
