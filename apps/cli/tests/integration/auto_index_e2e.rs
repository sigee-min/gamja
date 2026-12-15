//! Real Multi-Process Bucket Auto-Index E2E Tests (Issue #1479 Sync 4):
//! 1. Single-node `gamja-agent` SIGKILL mid-backfill and restart resume with exact per-document
//!    checkpoint counts and a persistent deterministic-v1 registry.
//! 2. Pre-swap COW branch fork queried through the real `gamja-gw-table` gateway after a
//!    dimension-changing generation swap on `main`.

use super::msa_e2e::{
    EdgePeerClient, ProcessGuard, SiblingBin, provision_e2e_sa, reserve_loopback_addrs, run_bin_ok,
    spawn_svc, wait_until,
};
use contracts::{
    ObjectService,
    auto_rag::{
        BucketAutoIndexPhase, BucketAutoIndexStatus, DEFAULT_VECTOR_IDX, MAX_AUTO_RAG_OBJECT_BYTES,
        PutBucketAutoIndexReq,
        rpc::{AutoRagRpcReq, AutoRagRpcResp},
    },
    branch::{BranchId, BranchScope, CreateBranchReq},
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    containers::{Create, Directory, Kind},
};
use model::ObjectCondition;

use pki::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop};
use serde_json::{Value, json};
use std::{
    fs,
    io::Cursor,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use transport::{
    CatalogClient, ClientConfig, DirectPeerPool, ObjectClient, bootstrap::write_pki_files_atomic,
    http_client::HttpClientConfig,
};

const TABLE_SA_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*","gamjavector:*"],"Resource":"*"}]}"#;
const RPC_TIMEOUT: Duration = Duration::from_secs(15);

fn register_offline(agent: SocketAddr, ca: &[u8], cert: &[u8], key: &[u8]) {
    let pool = DirectPeerPool::new_mtls(ca, cert, key).unwrap();
    let client = pool.autorag_client(agent, RPC_TIMEOUT).unwrap();
    for dims in [4, 8] {
        let spec = contracts::embedding::EmbeddingProviderSpec::deterministic(
            &format!("prov-{dims}d"),
            dims,
            42,
        );
        let reply = client
            .call(&AutoRagRpcReq::Provider {
                account: "user".into(),
                request: contracts::embedding::ProviderRequest::CreateEmbeddingProvider(spec),
            })
            .unwrap();
        assert!(
            matches!(reply,AutoRagRpcResp::Providers(rows) if rows.len()==1 && rows[0].dims==dims)
        );
    }
}

struct DirectPki {
    ca: CaAuthority,
    ca_pem: Vec<u8>,
    now: u64,
    next_serial: u64,
}

impl DirectPki {
    fn new(cluster_id: &str) -> Self {
        let now = pki::now_secs();
        let (mat, ca) = CaAuthority::generate(cluster_id, now).unwrap();
        Self {
            ca,
            ca_pem: mat.cert_pem.into_bytes(),
            now,
            next_serial: 10,
        }
    }

    fn issue(
        &mut self,
        dir: &Path,
        subdir: &str,
        role: PeerRole,
        node_id: &str,
    ) -> (PathBuf, Vec<u8>, Vec<u8>) {
        let serial = self.next_serial;
        self.next_serial += 1;
        let out_dir = dir.join(subdir);
        let dns = ["localhost".to_owned()];
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let kp = generate_keypair_and_pop(|_| b"auto-index-e2e-pop".to_vec()).unwrap();
        let signed = self
            .ca
            .sign_leaf(&LeafCertSpec {
                serial,
                role,
                node_id,
                dns_names: &dns,
                ip_addrs: &ips,
                pubkey_sec1: &kp.pubkey_sec1,
                now_unix_secs: self.now,
                ttl_secs: 3600,
            })
            .unwrap();
        let cert_pem = signed.cert_pem.into_bytes();
        let key_pem = kp.key_pem.as_bytes().to_vec();
        write_pki_files_atomic(&out_dir, &self.ca_pem, &cert_pem, &key_pem).unwrap();
        (out_dir, cert_pem, key_pem)
    }
}

fn spawn_direct_agent(
    img: &Path,
    rpc: SocketAddr,
    metrics: SocketAddr,
    tls_dir: &Path,

    logs: &Path,
) -> ProcessGuard {
    spawn_svc(
        SiblingBin::Agent,
        "direct-agent",
        &["serve"],
        &format!(
            "GAMJA_NODE_ID=auto-idx-agent-1\nGAMJA_DEVICES={}\nGAMJA_AGENT_BIND={rpc}\nGAMJA_METRICS_BIND={metrics}\nGAMJA_TLS_DIR={}\nGAMJA_AGENT_ALLOW_CONSOLE_ADMIN=true",
            img.display(),
            tls_dir.display(),
        ),
        metrics,
        logs,
    )
}

fn spawn_direct_gw_table(
    agent_rpc: SocketAddr,
    bind: SocketAddr,
    metrics: SocketAddr,
    tls_dir: &Path,
    logs: &Path,
) -> ProcessGuard {
    spawn_svc(
        SiblingBin::GwTable,
        "gw-table",
        &["serve"],
        &format!(
            "GAMJA_NODE_ID=auto-idx-gw-table-1\nGAMJA_TABLE_BIND={bind}\nGAMJA_METRICS_BIND={metrics}\nGAMJA_TABLE_REGION=us-east-1\nGAMJA_PUBLIC_ORIGIN=http://{bind}\nGAMJA_ALLOW_INSECURE_LOOPBACK=true\nGAMJA_AGENT={agent_rpc}\nGAMJA_TLS_DIR={}",
            tls_dir.display(),
        ),
        metrics,
        logs,
    )
}

fn populate_bucket(
    agent_rpc: SocketAddr,
    ca_pem: &[u8],
    s3_cert: &[u8],
    s3_key: &[u8],
    bucket: &str,
    count: usize,
) {
    let catalog =
        CatalogClient::with_tls(ClientConfig::mtls(agent_rpc), ca_pem, s3_cert, s3_key).unwrap();
    let pool = DirectPeerPool::new_mtls(ca_pem, s3_cert, s3_key).unwrap();
    let tables = contracts::table::PlatformTableClient::from_unified(Arc::new(
        pool.table_client(agent_rpc, RPC_TIMEOUT)
            .unwrap()
            .with_platform(),
    ));
    let owners = auth::authz::AuthzStore::new(tables, Default::default()).unwrap();
    let reservation = owners.reserve_bucket_owner(bucket, "user", None).unwrap();
    let token = reservation.creation_token.unwrap();
    let container = catalog
        .create(Create {
            kind: Kind::Bucket,
            name: bucket.to_owned(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: Some(token.clone()),
        })
        .unwrap();
    owners
        .activate_bucket_owner(
            bucket,
            reservation.generation,
            &container.bucket_instance_id(),
            &token,
        )
        .unwrap();
    let objects = ObjectClient::with_tls(ClientConfig::mtls(agent_rpc), 1, ca_pem, s3_cert, s3_key)
        .unwrap()
        .with_scope("user")
        .unwrap();
    for i in 0..count {
        let key = format!("doc-{i:03}.txt");
        let body = format!("{key} gamja bucket auto-index document payload {i}").into_bytes();
        let mut cursor = Cursor::new(body);
        objects
            .put_object(
                model::DatasetId(container.dataset),
                &key,
                &mut cursor,
                ObjectCondition::Any,
                b"",
            )
            .unwrap();
    }
}

fn get_bucket_status(
    pool: &DirectPeerPool,
    agent_rpc: SocketAddr,
    bucket: &str,
) -> Option<BucketAutoIndexStatus> {
    let client = pool.autorag_client(agent_rpc, RPC_TIMEOUT).ok()?;
    match client
        .call(&AutoRagRpcReq::GetBucketAutoIndex {
            bucket: bucket.to_owned(),
        })
        .ok()?
    {
        AutoRagRpcResp::BucketAutoIndexStatus(st) => Some(*st),
        _ => None,
    }
}

async fn gw_table_call(
    edge: &EdgePeerClient,
    addr: SocketAddr,
    ak: &str,
    sk: &str,
    service: &str,
    target: &str,
    body: &Value,
) -> (u16, Value) {
    let raw = serde_json::to_vec(body).unwrap();
    let (status, bytes) = edge
        .sigv4(addr, service, ak, sk, "POST", "/", Some(target), &raw)
        .await;
    let parsed = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, parsed)
}

#[test]
fn auto_index_kill_and_resume_multi_process() {
    let dir = tempfile::tempdir().unwrap();
    let logs = dir.path().join("logs");
    fs::create_dir_all(&logs).unwrap();
    let addrs = reserve_loopback_addrs(2);
    let (agent_rpc, agent_metrics) = (addrs[0], addrs[1]);

    let img = dir.path().join("kill-resume.img");
    run_bin_ok(
        SiblingBin::Cli,
        &[
            "storage",
            "create-image",
            img.to_str().unwrap(),
            "134217728",
        ],
        &[],
    );

    let mut pki = DirectPki::new("auto-index-kill-resume");
    let (agent_tls, _, _) = pki.issue(dir.path(), "tls-agent", PeerRole::Agent, "auto-idx-agent-1");
    let (_, s3_cert, s3_key) = pki.issue(dir.path(), "tls-s3", PeerRole::GatewayS3, "s3-loader");
    let (_, cli_cert, cli_key) = pki.issue(dir.path(), "tls-cli", PeerRole::CliAdmin, "cli-admin");

    let mut agent = spawn_direct_agent(&img, agent_rpc, agent_metrics, &agent_tls, &logs);

    let (_, cert, key) = pki.issue(
        dir.path(),
        "tls-console",
        PeerRole::Console,
        "direct-console",
    );
    register_offline(agent_rpc, &pki.ca_pem, &cert, &key);
    const TOTAL_DOCS: usize = 140;
    const COMMITTED_BEFORE_KILL: usize = 64;
    populate_bucket(
        agent_rpc,
        &pki.ca_pem,
        &s3_cert,
        &s3_key,
        "docs",
        TOTAL_DOCS,
    );

    let peer_pool = DirectPeerPool::new_mtls(&pki.ca_pem, &cli_cert, &cli_key).unwrap();
    let put_resp = peer_pool
        .autorag_client(agent_rpc, RPC_TIMEOUT)
        .unwrap()
        .call(&AutoRagRpcReq::PutBucketAutoIndex(PutBucketAutoIndexReq {
            bucket: "docs".into(),
            enabled: true,
            target_table: None,
            provider_id: Some("prov-4d".into()),
            sparse_bm25: Some(false),
            include_prefixes: None,
            include_suffixes: None,
            max_object_bytes: Some(MAX_AUTO_RAG_OBJECT_BYTES / 4),
        }))
        .unwrap();
    assert!(matches!(put_resp, AutoRagRpcResp::BucketAutoIndexStatus(_)));

    // The in-process restart fixture also verifies exact per-object calls.
    let checkpoint = wait_until(30, "durable partial backfill", || {
        let st = get_bucket_status(&peer_pool, agent_rpc, "docs")?;
        (st.state == BucketAutoIndexPhase::Backfilling
            && st.indexed >= COMMITTED_BEFORE_KILL as u64)
            .then_some(st.indexed)
    });
    agent.kill_and_wait();
    peer_pool.evict_endpoint(agent_rpc);

    let agent_restarted = spawn_direct_agent(&img, agent_rpc, agent_metrics, &agent_tls, &logs);

    wait_until(60, "resumed backfill ready", || {
        let st = get_bucket_status(&peer_pool, agent_rpc, "docs")?;
        (st.state == BucketAutoIndexPhase::Ready).then_some(())
    });

    let final_status = get_bucket_status(&peer_pool, agent_rpc, "docs").unwrap();
    assert_eq!(final_status.state, BucketAutoIndexPhase::Ready);
    // One chunk per document. A crash between object publication and page
    // checkpointing replays unchanged objects in the cumulative status.
    let AutoRagRpcResp::Status(Some(status)) = peer_pool
        .autorag_client(agent_rpc, RPC_TIMEOUT)
        .unwrap()
        .call(&AutoRagRpcReq::GetStatus {
            policy_id: contracts::auto_rag::bucket_auto_index_policy_id("docs").unwrap(),
        })
        .unwrap()
    else {
        panic!("missing backfill stats")
    };
    assert_eq!(status.stats.indexed_chunks, TOTAL_DOCS as u64);
    assert_eq!(
        final_status.indexed,
        TOTAL_DOCS as u64 + status.stats.skipped_unchanged_chunks
    );
    assert_eq!(final_status.failed, 0);
    assert_eq!(final_status.pending, 0);

    assert!(final_status.indexed > checkpoint);
    drop(agent_restarted);
}

#[test]
fn auto_index_pre_swap_fork_through_gw_table_multi_process() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let logs = dir.path().join("logs");
            fs::create_dir_all(&logs).unwrap();
            let addrs = reserve_loopback_addrs(6);
            let (agent_rpc, agent_metrics, gw_bind, gw_metrics, con_bind, con_metrics) =
                (addrs[0], addrs[1], addrs[2], addrs[3], addrs[4], addrs[5]);

            let img = dir.path().join("pre-swap-fork.img");
            run_bin_ok(
                SiblingBin::Cli,
                &[
                    "storage",
                    "create-image",
                    img.to_str().unwrap(),
                    "134217728",
                ],
                &[],
            );

            let mut pki = DirectPki::new("auto-index-fork-gw");
            let (agent_tls, _, _) =
                pki.issue(dir.path(), "tls-agent", PeerRole::Agent, "auto-idx-agent-1");
            let (gw_tls, gw_cert, gw_key) = pki.issue(
                dir.path(),
                "tls-gw-table",
                PeerRole::GatewayTable,
                "auto-idx-gw-table-1",
            );
            let (con_tls, con_cert, con_key) = pki.issue(
                dir.path(),
                "tls-console",
                PeerRole::Console,
                "direct-console",
            );
            let (_, s3_cert, s3_key) =
                pki.issue(dir.path(), "tls-s3", PeerRole::GatewayS3, "s3-loader");
            let (_, cli_cert, cli_key) =
                pki.issue(dir.path(), "tls-cli", PeerRole::CliAdmin, "cli-admin");
            let (_, edge_cert, edge_key) =
                pki.issue(dir.path(), "tls-edge", PeerRole::Edge, "direct-edge");

            let _agent = spawn_direct_agent(&img, agent_rpc, agent_metrics, &agent_tls, &logs);

            let edge = EdgePeerClient::from_pem(
                &edge_cert,
                &edge_key,
                &pki.ca_pem,
                HttpClientConfig {
                    pool_max_idle_per_host: 0,
                    ..Default::default()
                },
            );
            let da_con = format!(
                "GAMJA_AGENT={agent_rpc}\nGAMJA_TLS_DIR={}",
                con_tls.display()
            );
            let (ak, sk) = provision_e2e_sa(
                &edge,
                dir.path(),
                "auto-idx-gw",
                con_bind,
                con_metrics,
                &da_con,
                &logs,
                TABLE_SA_POLICY,
            )
            .await;

            let _gw_table = spawn_direct_gw_table(agent_rpc, gw_bind, gw_metrics, &gw_tls, &logs);

            register_offline(agent_rpc, &pki.ca_pem, &con_cert, &con_key);
            const DOC_COUNT: usize = 12;
            populate_bucket(agent_rpc, &pki.ca_pem, &s3_cert, &s3_key, "docs", DOC_COUNT);

            let peer_pool = DirectPeerPool::new_mtls(&pki.ca_pem, &cli_cert, &cli_key).unwrap();
            let put0 = peer_pool
                .autorag_client(agent_rpc, RPC_TIMEOUT)
                .unwrap()
                .call(&AutoRagRpcReq::PutBucketAutoIndex(PutBucketAutoIndexReq {
                    bucket: "docs".into(),
                    enabled: true,
                    target_table: None,
                    provider_id: Some("prov-4d".into()),
                    sparse_bm25: Some(false),
                    include_prefixes: None,
                    include_suffixes: None,
                    max_object_bytes: None,
                }))
                .unwrap();
            let AutoRagRpcResp::BucketAutoIndexStatus(st0) = put0 else {
                panic!("unexpected PutBucketAutoIndex reply: {put0:?}");
            };
            let target_table = st0.target_table;

            wait_until(30, "gen 0 backfill ready", || {
                let st = get_bucket_status(&peer_pool, agent_rpc, "docs")?;
                (st.state == BucketAutoIndexPhase::Ready
                    && st.generation == 0
                    && st.indexed == DOC_COUNT as u64)
                    .then_some(())
            });

            // Warm gw-table on generation 0 (4 dims) and record pre-swap TableId.
            let (desc0_status, desc0) = gw_table_call(
                &edge,
                gw_bind,
                &ak,
                &sk,
                "dynamodb",
                "DynamoDB_20120810.DescribeTable",
                &json!({ "TableName": target_table }),
            )
            .await;
            assert_eq!(desc0_status, 200, "DescribeTable gen 0 failed: {desc0}");
            let gen0_table_id = desc0["Table"]["TableId"].as_u64().unwrap();

            let (q0_status, q0) = gw_table_call(
                &edge,
                gw_bind,
                &ak,
                &sk,
                "gamjavector",
                "GamjaVector_20260101.QueryVectors",
                &json!({
                    "TableName": target_table,
                    "IndexName": DEFAULT_VECTOR_IDX,
                    "Vector": [1.0, 0.0, 0.0, 0.0],
                    "TopK": 5,
                    "IncludeVector": true,
                    "IncludeItem": true
                }),
            )
            .await;
            assert_eq!(q0_status, 200, "QueryVectors gen 0 failed: {q0}");
            assert!(!q0["Hits"].as_array().unwrap().is_empty());

            // Fork a COW branch before the dimension-changing swap.
            let branch_id = BranchId::parse("pre-swap-fork").unwrap();
            let created = peer_pool
                .branch_client(agent_rpc, RPC_TIMEOUT)
                .unwrap()
                .call(&BranchRpcReq::CreateBranch(CreateBranchReq {
                    branch_id: branch_id.clone(),
                    parent_branch: None,
                    scope: BranchScope::Table(target_table.clone()),
                    as_of: None,
                    owner: None,
                }))
                .unwrap();
            assert!(matches!(created, BranchRpcResp::CreatedBranch(_)));

            // Trigger dimension-changing reindex (4 -> 8) on main and wait for atomic swap.
            let put1 = peer_pool
                .autorag_client(agent_rpc, RPC_TIMEOUT)
                .unwrap()
                .call(&AutoRagRpcReq::PutBucketAutoIndex(PutBucketAutoIndexReq {
                    bucket: "docs".into(),
                    enabled: true,
                    target_table: None,
                    provider_id: Some("prov-8d".into()),
                    sparse_bm25: Some(false),
                    include_prefixes: None,
                    include_suffixes: None,
                    max_object_bytes: None,
                }))
                .unwrap();
            let AutoRagRpcResp::BucketAutoIndexStatus(st1) = put1 else {
                panic!("unexpected PutBucketAutoIndex(gen 1) reply: {put1:?}");
            };
            assert_eq!(
                st1.state,
                BucketAutoIndexPhase::Reindexing,
                "expected Reindexing after provider switch, got {st1:?}"
            );

            wait_until(30, "gen 1 swap ready", || {
                let st = get_bucket_status(&peer_pool, agent_rpc, "docs")?;
                (st.state == BucketAutoIndexPhase::Ready
                    && st.generation == 1
                    && st.failed == 0
                    && st.pending == 0)
                    .then_some(())
            });

            // 1. Pre-swap branch through gw-table keeps fork-time 4-dim vectors and TableId.
            let (q_br_status, q_br) = gw_table_call(
                &edge,
                gw_bind,
                &ak,
                &sk,
                "gamjavector",
                "GamjaVector_20260101.QueryVectors",
                &json!({
                    "TableName": target_table,
                    "BranchName": "pre-swap-fork",
                    "IndexName": DEFAULT_VECTOR_IDX,
                    "Vector": [1.0, 0.0, 0.0, 0.0],
                    "TopK": 5,
                    "IncludeVector": true,
                    "IncludeItem": true
                }),
            )
            .await;
            assert_eq!(q_br_status, 200, "branch QueryVectors (4d) failed: {q_br}");
            let br_hits = q_br["Hits"].as_array().unwrap();
            assert!(!br_hits.is_empty());
            for hit in br_hits {
                let vec = hit["Item"]["emb"]["V"].as_array().unwrap();
                assert_eq!(
                    vec.len(),
                    4,
                    "pre-swap branch query must return fork-time 4d embeddings"
                );
            }

            let (q_br_bad_status, _) = gw_table_call(
                &edge,
                gw_bind,
                &ak,
                &sk,
                "gamjavector",
                "GamjaVector_20260101.QueryVectors",
                &json!({
                    "TableName": target_table,
                    "BranchName": "pre-swap-fork",
                    "IndexName": DEFAULT_VECTOR_IDX,
                    "Vector": [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                    "TopK": 5
                }),
            )
            .await;
            assert_eq!(
                q_br_bad_status, 400,
                "pre-swap branch must reject post-swap 8d vector"
            );

            // Also verify the branch's resolved TableId via BranchTableRpc matches gen0_table_id.
            let gw_peer_pool = DirectPeerPool::new_mtls(&pki.ca_pem, &gw_cert, &gw_key).unwrap();
            let branch_desc = gw_peer_pool
                .branch_table_client(agent_rpc, RPC_TIMEOUT)
                .unwrap()
                .call(&contracts::table::BranchTableRpcReq::DescribeTable {
                    ctx: contracts::table::TableBranchContext {
                        branch_name: Some("pre-swap-fork".into()),
                        as_of_ms: None,
                    },
                    table_name: target_table.clone(),
                })
                .unwrap();
            let contracts::table::BranchTableRpcResp::TableSchema(br_schema) = branch_desc else {
                panic!("unexpected branch DescribeTable reply: {branch_desc:?}");
            };
            assert_eq!(
                br_schema.id.get(),
                gen0_table_id,
                "pre-swap branch must resolve fork-time TableId"
            );
            assert_eq!(br_schema.vector_indexes[0].dimension, 4);

            // 2. Main through gw-table resolves the new generation's TableId and 8-dim vectors.
            let (desc_main_status, desc_main) = gw_table_call(
                &edge,
                gw_bind,
                &ak,
                &sk,
                "dynamodb",
                "DynamoDB_20120810.DescribeTable",
                &json!({ "TableName": target_table }),
            )
            .await;
            assert_eq!(
                desc_main_status, 200,
                "main DescribeTable post-swap failed: {desc_main}"
            );
            let gen1_table_id = desc_main["Table"]["TableId"].as_u64().unwrap();
            assert_ne!(
                gen1_table_id, gen0_table_id,
                "main must resolve new generation TableId after swap"
            );

            let (q_main_status, q_main) = gw_table_call(
                &edge,
                gw_bind,
                &ak,
                &sk,
                "gamjavector",
                "GamjaVector_20260101.QueryVectors",
                &json!({
                    "TableName": target_table,
                    "IndexName": DEFAULT_VECTOR_IDX,
                    "Vector": [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                    "TopK": 5,
                    "IncludeVector": true,
                    "IncludeItem": true
                }),
            )
            .await;
            assert_eq!(
                q_main_status, 200,
                "main QueryVectors (8d) failed: {q_main}"
            );
            let main_hits = q_main["Hits"].as_array().unwrap();
            assert!(!main_hits.is_empty());
            for hit in main_hits {
                let vec = hit["Item"]["emb"]["V"].as_array().unwrap();
                assert_eq!(
                    vec.len(),
                    8,
                    "main query after swap must return new generation 8d embeddings"
                );
            }

            let (q_main_bad_status, _) = gw_table_call(
                &edge,
                gw_bind,
                &ak,
                &sk,
                "gamjavector",
                "GamjaVector_20260101.QueryVectors",
                &json!({
                    "TableName": target_table,
                    "IndexName": DEFAULT_VECTOR_IDX,
                    "Vector": [1.0, 0.0, 0.0, 0.0],
                    "TopK": 5
                }),
            )
            .await;
            assert_eq!(
                q_main_bad_status, 400,
                "main must reject pre-swap 4d vector after swap"
            );
        });
}
