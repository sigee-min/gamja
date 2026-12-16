//! Per-`PeerRole` isolation of `/v1/ctrl/tables/{list,compact}` (#797).

use super::handle_request;
use crate::{
    config::{ControllerConfig, DEFAULT_FAILOVER_CHECK_INTERVAL_MS, DEFAULT_STATE_CAPACITY_BYTES},
    consensus::ConsensusEngine,
    election_timing::{DEFAULT_ELECTION_TIMEOUT_MAX_MS, DEFAULT_ELECTION_TIMEOUT_MIN_MS},
    store::ControllerStore,
};
use contracts::{
    controller::PeerRole,
    replication::{ReplicaGroupId, ReplicaId},
    table::{
        AttributeType, KeyAttribute, KeySchema, PlatformService, ProvisionedThroughput, TableId,
        TableOwnership, TableSchema,
    },
};
use pki::PeerPrincipal;
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use transport::{ControllerHttpRequest, ControllerHttpResponse};
use zeroize::Zeroizing;

fn schema(id: u64, name: &str, service: Option<PlatformService>) -> TableSchema {
    TableSchema {
        id: TableId(id),
        name: name.into(),
        ownership: service.map_or(TableOwnership::User, |service| {
            TableOwnership::PlatformManaged { service }
        }),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 0,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    }
}

const ORDERS: u64 = 101;
const SQS_QUEUES: u64 = 102;
const AUTH_SESSIONS: u64 = 103;
const FUNCTIONS: u64 = 104;
const IDP_USERS: u64 = 105;

fn leader(dir: &std::path::Path) -> Arc<ConsensusEngine> {
    let store =
        Arc::new(ControllerStore::open(dir, ReplicaGroupId([7; 16]), ReplicaId([7; 16])).unwrap());
    let cfg = ControllerConfig {
        node_id: "ctrl-1".into(),
        cluster_id: "peer-scope-test".into(),
        group_id: ReplicaGroupId([7; 16]),
        replica_id: ReplicaId([7; 16]),
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 7443)),
        advertise_addr: "https://127.0.0.1:7443".into(),
        metrics_bind: None,
        state_dir: dir.to_path_buf(),
        peers: vec![],
        cert_dns_names: vec![],
        cert_ip_addrs: vec![],
        heartbeat_interval_ms: 0,
        election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
        failover_grace_ms: 1_000,
        failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
        allow_loopback_hooks: false,
    };
    let consensus =
        ConsensusEngine::new(cfg, store.clone(), vec![], vec![], Zeroizing::new(vec![])).unwrap();
    consensus.ephemeral().on_become_leader(1);
    store.seed_catalog_tables_for_test(vec![
        schema(ORDERS, "orders", None),
        schema(SQS_QUEUES, "_gamja.sqs.queues", Some(PlatformService::Sqs)),
        schema(
            AUTH_SESSIONS,
            "_gamja.auth.sessions",
            Some(PlatformService::Auth),
        ),
        schema(
            FUNCTIONS,
            "_gamja.function.functions",
            Some(PlatformService::Function),
        ),
        schema(IDP_USERS, "_gamja.idp.users", Some(PlatformService::Idp)),
    ]);
    consensus
}

async fn call(
    consensus: &Arc<ConsensusEngine>,
    role: PeerRole,
    path: &str,
    body: serde_json::Value,
) -> ControllerHttpResponse {
    handle_request(
        consensus,
        ControllerHttpRequest {
            path: path.into(),
            content_type: "application/json".into(),
            body: serde_json::to_vec(&body).unwrap(),
            peer: Some(PeerPrincipal {
                fingerprint: [9; 16],
                role,
                node_id: format!("{}-1", role.as_str()),
            }),
            peer_cert: None,
            fingerprint: Some([9; 16]),
            remote_addr: None,
        },
    )
    .await
}

async fn listed(consensus: &Arc<ConsensusEngine>, role: PeerRole, limit: usize) -> Vec<String> {
    let mut names = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let body = serde_json::json!({
            "limit": limit,
            "scope": "all",
            "exclusive_start_table_name": cursor,
        });
        let resp = call(consensus, role, "/v1/ctrl/tables/list", body).await;
        assert_eq!(resp.status, 200, "{role:?} list");
        let reply: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        for table in reply["tables"].as_array().unwrap() {
            names.push(table["name"].as_str().unwrap().to_owned());
        }
        match reply["last_evaluated_table_name"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => return names,
        }
    }
}

#[tokio::test]
async fn list_tables_hides_platform_tables_owned_by_other_services() {
    let dir = tempfile::tempdir().unwrap();
    let consensus = leader(dir.path());

    // Page size 1 proves the filter runs inside pagination (no empty or leaking pages).
    let sqs = listed(&consensus, PeerRole::GatewaySqs, 1).await;
    assert_eq!(sqs, ["_gamja.auth.sessions", "_gamja.sqs.queues", "orders"]);

    let function = listed(&consensus, PeerRole::GatewayFunction, 10).await;
    assert_eq!(
        function,
        [
            "_gamja.auth.sessions",
            "_gamja.function.functions",
            "orders"
        ]
    );

    let csi = listed(&consensus, PeerRole::CsiNode, 10).await;
    assert_eq!(csi, ["orders"]);

    let controller = listed(&consensus, PeerRole::Controller, 2).await;
    assert_eq!(
        controller.len(),
        5,
        "controller sees the whole catalog: {controller:?}"
    );
}

#[tokio::test]
async fn compact_vectors_rejects_non_owning_roles_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let consensus = leader(dir.path());
    let compact = |table: u64| serde_json::json!({ "table_id": table, "index_name": "embedding", "partition_id": null });

    for (role, table) in [
        (PeerRole::GatewayTable, AUTH_SESSIONS),
        (PeerRole::GatewayTable, IDP_USERS),
        (PeerRole::GatewayS3, SQS_QUEUES),
        (PeerRole::CliAdmin, FUNCTIONS),
    ] {
        let resp = call(&consensus, role, "/v1/ctrl/tables/compact", compact(table)).await;
        assert_eq!(resp.status, 403, "{role:?} compact table {table}");
    }

    // Authorized callers pass the ownership gate and reach the index lookup (no such index).
    for (role, table) in [
        (PeerRole::GatewayTable, ORDERS),
        (PeerRole::Controller, SQS_QUEUES),
    ] {
        let resp = call(&consensus, role, "/v1/ctrl/tables/compact", compact(table)).await;
        assert_eq!(resp.status, 404, "{role:?} compact table {table}");
    }
}

#[tokio::test]
async fn bound_generation_role_grant_is_exact_and_drop_has_no_id_selector() {
    use PeerRole::*;
    let dir = tempfile::tempdir().unwrap();
    let consensus = leader(dir.path());
    for role in [
        Console,
        GatewayS3,
        GatewayNfs,
        GatewayTable,
        GatewayRegistry,
        GatewayWebdav,
        GatewaySqs,
        GatewayRdb,
        GatewayFunction,
        GatewayKvstore,
        IdVault,
        Autopilot,
        CsiNode,
        CsiController,
        CliAdmin,
        Edge,
        Agent,
        Controller,
    ] {
        for path in [
            transport::CREATE_BOUND_RAG_PATH,
            transport::DROP_BOUND_RAG_PATH,
        ] {
            let res = call(
                &consensus,
                role,
                path,
                serde_json::json!({"policy_id":"bucket.docs","generation":0,"table_id":ORDERS}),
            )
            .await;
            assert_eq!(
                res.status,
                if matches!(role, Agent | Controller) {
                    400
                } else {
                    403
                },
                "{role:?} {path}"
            );
        }
    }
    for path in ["/v1/ctrl/tables/create", "/v1/ctrl/tables/delete"] {
        assert_eq!(
            call(&consensus, Agent, path, serde_json::json!({}))
                .await
                .status,
            403
        );
    }
    let platform = contracts::table::TableSpec::from(schema(
        SQS_QUEUES,
        "_gamja.sqs.queues",
        Some(PlatformService::Sqs),
    ));
    let res=call(&consensus,Agent,transport::CREATE_BOUND_RAG_PATH,serde_json::json!({"policy_id":"bucket.docs","generation":0,"provider_fingerprint":"fp","schema":platform})).await;
    assert!(matches!(res.status, 400 | 409));
    assert!(consensus.store().table_catalog().rag_bindings.is_empty());
}

#[tokio::test]
async fn enrolled_agent_bound_generation_routes_and_stale_primary() {
    use crate::store::ControllerCommand;
    use contracts::{
        agent::NodeState,
        controller::{AgentRecord, ReplicaGroupRecord},
        replication::{AuthorityTerm, ReplicaRole},
        table::TableSpec,
    };
    let dir = tempfile::tempdir().unwrap();
    let consensus = leader(dir.path());
    let commit = |cmd| {
        consensus.propose(cmd).unwrap().into_result().unwrap();
    };
    let primary = ReplicaId([1; 16]);
    let other = ReplicaId([2; 16]);
    let group = |leader_replica| ControllerCommand::UpsertReplicaGroup {
        record: Box::new(ReplicaGroupRecord {
            group_id: ReplicaGroupId([4; 16]),
            leader_replica,
            term: AuthorityTerm(1),
            members: vec![primary, other],
            erasure: None,
            last_promotion_ms: 0,
            sub_quorum_fail_closed: false,
        }),
    };
    commit(ControllerCommand::UpsertAgent {
        record: Box::new(AgentRecord {
            replica_id: primary,
            node_id: "agent-1".into(),
            pool_id: "01".repeat(16),
            rack: String::new(),
            rpc_addr: "127.0.0.1:7001".into(),
            metrics_addr: None,
            role: ReplicaRole::Primary,
            node_state: NodeState::Active,
            last_heartbeat_ms: 1,
            last_status: None,
            zone: None,
            media_class: None,
            tier_role: None,
            labels: Default::default(),
            primary_affinity: None,
        }),
    });
    commit(group(primary));
    let req = |generation| serde_json::json!({"policy_id":"bucket.docs","generation":generation,"schema":TableSpec::from(schema(1,"rag.docs",None)),"provider_fingerprint":format!("fp-{generation}")});
    let create = async |generation| {
        let r = call(
            &consensus,
            PeerRole::Agent,
            transport::CREATE_BOUND_RAG_PATH,
            req(generation),
        )
        .await;
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        serde_json::from_slice::<transport::RagTableReply>(&r.body)
            .unwrap()
            .schema
            .id
    };
    let old = create(0).await;
    assert_eq!(old, create(0).await);
    let new = create(1).await;
    assert_eq!(new, create(1).await);
    let swap =
        serde_json::json!({"table_name":"rag.docs","expected_old_table_id":old,"new_table_id":new});
    assert_eq!(
        call(
            &consensus,
            PeerRole::Agent,
            transport::SWAP_TABLE_GENERATION_PATH,
            swap
        )
        .await
        .status,
        200
    );
    let remove = serde_json::json!({"policy_id":"bucket.docs","generation":0});
    commit(group(other));
    assert_eq!(
        call(
            &consensus,
            PeerRole::Agent,
            transport::DROP_BOUND_RAG_PATH,
            remove.clone()
        )
        .await
        .status,
        409
    );
    assert!(consensus.store().get_table_by_id(old).unwrap().is_some());
    commit(group(primary));
    for _ in 0..2 {
        assert_eq!(
            call(
                &consensus,
                PeerRole::Agent,
                transport::DROP_BOUND_RAG_PATH,
                remove.clone()
            )
            .await
            .status,
            200
        );
    }
    assert!(consensus.store().get_table_by_id(old).unwrap().is_none());
    assert_eq!(
        consensus
            .store()
            .get_table_by_name("rag.docs")
            .unwrap()
            .unwrap()
            .id,
        new
    );
}
