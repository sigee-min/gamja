//! Signed operations through the ordinary gateway and agent constructors.
#![cfg(test)]

use crate::cluster::{self, LeafIssuer, k4_cluster_agent_cfg};
use crate::common::auth_helpers::mint_sts_creds_in_ns;
use crate::stack_support::{
    FixtureClock as FixtureTime, StackRegistryServer, bootstrap_agent_authority,
    configure_direct_gateway, lower_root_graph, stop_all,
};
use gamja_agent::test_support::replicated_pair;
use replicated_pair::{K4ReplicatedAgentPair, k4_storage};

use contracts::{
    agent::{AgentAdmin, OnlineGcRequest},
    headers,
    stack_rpc::mutation::{Action, MutationContext},
};
use gamja_edge::{config::UpstreamTarget, router::EdgeRole, test_support::EdgeUnderTest};
use gamja_gateway::s3::{S3GatewayConfig, S3GatewayNode};
use gamja_gateway::sqs::{SqsGatewayConfig, SqsGatewayNode};
use gamja_gateway::table::{TableGatewayConfig, TableGatewayNode};
use gateway_kit::http::PeerRole;
use model::time::{Clock, now_ms};
use parking_lot::Mutex;
use serde_json::{Value, json};
use stack::engine::*;
use stack_client::{DriverSet, StackRegistryClient};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, atomic::Ordering::SeqCst},
};
use transport::{
    http_client::{Bytes, HttpClient, HttpClientConfig},
    public_client::{
        PublicApiError, PublicClient, RequestSigner, ServiceId, credentials::Credentials,
    },
};

pub(crate) use crate::stack_support::StaticCreds as Caller;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const REGION: &str = "us-east-1";
const SHOP: &str = r#"apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"
[buckets.assets]
name = "shop-assets"
policy = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"$READ","Resource":["$OBJECT","ref:table.orders","ref:queue.jobs"]}]}'
[tables.orders]
name="shop-orders"
deletionPolicy = "delete"
partitionKey = { name = "pk", type = "S" }
stream = "newAndOldImages"
[queues.jobs]
name="shop-jobs"
deletionPolicy = "delete"
attributes = { VisibilityTimeout = "42" }
"#;

#[derive(Default)]
struct Log(
    Mutex<Vec<(String, Option<MutationContext>)>>,
    Mutex<Option<Arc<PublicClient>>>,
    std::sync::atomic::AtomicBool,
);
impl RequestSigner for Log {
    fn sign(
        &self,
        req: &mut http::Request<Bytes>,
        creds: &Credentials,
        region: &str,
        service: &str,
        seconds: u64,
    ) -> Result<(), PublicApiError> {
        let context = req
            .headers()
            .get(headers::STACK_MUTATION)
            .map(|raw| MutationContext::decode(raw.to_str().unwrap(), req.body()).unwrap());
        let op = req
            .headers()
            .get(headers::amz::TARGET)
            .map(|v| v.to_str().unwrap())
            .unwrap_or(req.method().as_str());
        if context.as_ref().is_some_and(|c| c.action == Action::Create) {
            let winner = self.1.lock().take();
            if let Some(client) = winner {
                let put = http::Request::put(req.uri().path())
                    .body(Bytes::new())
                    .unwrap();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(client.call(ServiceId::S3, put))
                })
                .unwrap();
            }
        }
        let interrupt = context
            .as_ref()
            .is_some_and(|c| matches!(c.action, Action::DisableRetain(_)))
            && self.2.swap(false, SeqCst);
        self.0.lock().push((op.into(), context));
        if interrupt {
            return Err(PublicApiError::Signing);
        }
        auth::sigv4::SigV4Signer.sign(req, creds, region, service, seconds)
    }
}

pub(crate) fn graph(text: &str) -> ResourceGraph {
    lower_root_graph(text, REGION)
}

async fn make_ns_caller(
    authority: &auth::Authority,
    ns: &str,
    role: &str,
    policy: Value,
) -> Arc<Caller> {
    Arc::new(Caller(
        mint_sts_creds_in_ns(authority, ns, role, &policy.to_string(), role).await,
    ))
}

const ACME_TABLE: &str = "acme-items";
const ACME_SPEC: &str = r#"apiVersion = "stack.gamja.io/v1alpha1"
name = "acme-app"
[tables.items]
name = "acme-items"
deletionPolicy = "delete"
partitionKey = { name = "pk", type = "S" }
stream = "newAndOldImages"
"#;

fn ns_graph(account: &str) -> TestResult<ResourceGraph> {
    use stack::{
        lower::{MainTarget, lower},
        spec::{parse_toml, validate},
    };
    let target = MainTarget {
        region: REGION,
        account,
    };
    Ok(lower(&validate(&parse_toml(ACME_SPEC)?).unwrap(), &target)?)
}

/// Statements that let a namespace manage the tables under `table_arn` through its own stack.
fn table_owner_statements(table_arn: &str) -> Vec<Value> {
    let actions = [
        "CreateTable",
        "DescribeTable",
        "UpdateTable",
        "DeleteTable",
        "PutItem",
        "GetItem",
    ]
    .map(|action| format!("dynamodb:{action}"));
    vec![
        json!({"Effect":"Allow","Action":actions,"Resource":table_arn}),
        json!({"Effect":"Allow","Action":"stack:*","Resource":"*"}),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_data_lifecycle_and_namespace_binding() -> TestResult {
    Box::pin(exercise(None, false)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retained_bucket_auto_index() -> TestResult {
    Box::pin(exercise(None, true)).await
}

const CHILD: &str = "STACK_TEST_REPLICA_ROOT";
const LOST: i32 = 73;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_recovery_after_process_exit_and_promotion() -> TestResult {
    if let Some(root) = std::env::var_os(CHILD) {
        return Box::pin(exercise(Some((root.as_ref(), false)), false)).await;
    }
    let dir = tempfile::tempdir()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "data_gateways::signed_recovery_after_process_exit_and_promotion",
            "--nocapture",
        ])
        .env(CHILD, dir.path())
        .env("TMPDIR", dir.path())
        .status()?;
    assert_eq!(status.code(), Some(LOST));
    Box::pin(exercise(Some((dir.path(), true)), false)).await
}

fn sync_follower(pair: &K4ReplicatedAgentPair) -> model::Result<()> {
    let follower = pair.follower().microstore_router();
    let replicas = follower.shards();
    for shard in pair.primary().microstore_router().shards().iter() {
        let runtime = shard.runtime();
        let committed = runtime.quorum().unwrap().committed_order();
        runtime.read_fence()?;
        let replica = &replicas[runtime.shard_id() as usize];
        assert_eq!(replica.runtime().shard_id(), runtime.shard_id());
        assert!(replica.runtime().projected_order() >= committed);
    }
    Ok(())
}

/// The deletes give the datasets' bytes back at once; the bodies stay until a
/// collection is asked for.
fn delete_then_collect(
    agents: &[&gamja_agent::AgentNode],
    sync: impl Fn() -> model::Result<()>,
) -> model::Result<()> {
    sync()?;
    for agent in agents {
        // Branches and the per-dataset byte counters.
        let prefixes = &k4_storage::AGENT_ZERO_RESIDUAL_PREFIXES[2..];
        let owed = logical_bytes(agent)? + rows(agent, prefixes)?;
        assert_eq!(owed, 0, "logical credit right after the deletes");
    }
    agents[0].retire_pending_datasets(256)?;
    AgentAdmin::trigger_online_gc(&agents[0].agent_admin(), OnlineGcRequest::default())?;
    sync()?;
    for agent in agents {
        let all = k4_storage::AGENT_ZERO_RESIDUAL_PREFIXES;
        let live = agent.slab_fabric().cas_index().live_bytes();
        let left = (rows(agent, all)?, live);
        assert_eq!(left, (0, 0), "physical reclaim after the collection");
        k4_storage::assert_zero_residual_storage(agent, all)?;
    }
    Ok(())
}

fn logical_bytes(agent: &gamja_agent::AgentNode) -> model::Result<u64> {
    let mut bytes = 0;
    for shard in agent.microstore_router().shards().iter() {
        bytes += shard.durable_dataset_bytes_all()?.values().sum::<u64>();
    }
    Ok(bytes)
}

fn rows(agent: &gamja_agent::AgentNode, prefixes: &[&[u8]]) -> model::Result<u64> {
    let mut rows = 0;
    for shard in agent.microstore_router().shards().iter() {
        let snapshot = shard.snapshot()?;
        for prefix in prefixes {
            let found = snapshot.scan_prefix_iter(prefix, volume::tree::MAX_SCAN);
            rows += found.count() as u64;
        }
    }
    Ok(rows)
}

async fn exercise(restart: Option<(&std::path::Path, bool)>, standalone: bool) -> TestResult {
    // Simulate setup taking a full lease term even with fast sync.
    let start = now_ms() / 1000 * 1000 - DEFAULT_LEASE_TTL.as_secs() * 1000;
    let gateway = Arc::new(FixtureTime::new(start));
    let storage = Arc::new(FixtureTime::new(start));
    let dir = tempfile::tempdir()?;
    let (ctrl, ca_root, seed) = cluster::controller(&dir)?;
    let pki = LeafIssuer::new(dir.path(), &ca_root, 300);
    let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let pki_agent = pki.write_leaf(PeerRole::Agent, "agent-1")?;
    let mut cfg = k4_cluster_agent_cfg(
        "agent-1",
        "rack-a",
        &dir.path().join("data"),
        bind,
        32,
        &seed,
        &pki_agent,
    )?;
    if standalone {
        cfg.cluster = None;
        cfg.security.tls_dir = Some(pki_agent.clone());
    }
    let clustered = restart.is_none() && !standalone;
    let mut restart_cfg = cfg.clone();
    let mut single = None;
    let mut pair = None;
    let addr = if let Some((root, promoted)) = restart {
        pair.insert(K4ReplicatedAgentPair::start_with_runtime(
            root,
            "stack",
            91,
            promoted,
            [1, 2],
            (
                Some([
                    pki.write_leaf(PeerRole::Agent, "stack-primary")?,
                    pki.write_leaf(PeerRole::Agent, "stack-follower")?,
                ]),
                storage.clone(),
            ),
        )?)
        .primary()
        .rpc_addr()
    } else {
        single
            .insert(gamja_agent::AgentNode::start_with_clock(
                cfg,
                storage.clone(),
            )?)
            .rpc_addr()
    };
    restart_cfg.network.rpc_bind = addr;
    let origin = "http://127.0.0.1:9000";
    let password = "Driver-Test-Admin-Password-1234!";
    let (_controller, _platform, authority) = bootstrap_agent_authority(
        addr,
        &pki,
        "ctrl-1",
        origin,
        password,
        &[contracts::table::platform_specs::tx_decisions_spec()],
    )
    .await?;
    let admin = authority
        .local_login(
            Ipv4Addr::LOCALHOST.into(),
            "admin",
            password.to_owned().into(),
        )
        .await?;
    let mut s3 = S3GatewayConfig::default();
    let mut table = TableGatewayConfig::default();
    let mut sqs = SqsGatewayConfig::default();
    for (base, auth, role, name) in [
        (&mut s3.base, &mut s3.auth, PeerRole::GatewayS3, "gw-s3-1"),
        (
            &mut table.base,
            &mut table.auth,
            PeerRole::GatewayTable,
            "gw-table-1",
        ),
        (
            &mut sqs.base,
            &mut sqs.auth,
            PeerRole::GatewaySqs,
            "gw-sqs-1",
        ),
    ] {
        let pki_dir = pki.write_leaf(role, name)?;
        configure_direct_gateway(base, auth, bind, addr, pki_dir.clone(), origin);
        if clustered {
            base.bootstrap = Some(transport::BootstrapSettings {
                controller_seeds: vec![seed.clone()],
                pki_dir: Some(pki_dir),
                ..Default::default()
            });
        }
    }
    let s3 = S3GatewayNode::start_with_clock(s3, gateway.clone()).await?;
    let mut table_cfg = table;
    let mut table = TableGatewayNode::start_with_clock(table_cfg.clone(), gateway.clone()).await?;
    let sqs = SqsGatewayNode::start_with_clock(sqs, gateway.clone()).await?;
    let edge = EdgeUnderTest::start(
        EdgeRole::Data,
        pki.tls_slot(PeerRole::Edge, "edge-1")?,
        |up| {
            up.gw_s3 = UpstreamTarget::new(s3.s3_addr().to_string(), "localhost");
            up.gw_table = UpstreamTarget::new(table.http_addr().to_string(), "localhost");
            up.gw_sqs = UpstreamTarget::new(sqs.http_addr().to_string(), "localhost");
        },
    )
    .await;
    let log = Arc::new(Log::default());
    use auth::authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput};
    let actor = ActorAuthority::root();
    let store = authority.authz_store();
    let promoted = matches!(restart, Some((_, true)));
    if promoted {
        assert!(store.get_namespace("root")?.unwrap().display_name.is_none());
    }
    let before = store.epoch_pair()?.0;
    let (namespace, epoch) = store.upsert_namespace(
        &actor,
        UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: promoted.then(|| "Promoted".into()),
            description: None,
            boundary_policy_json: None,
        },
    )?;
    assert_eq!(epoch, before + 1);
    assert_eq!(store.epoch_pair()?.0, epoch);
    assert_eq!(
        namespace.display_name.as_deref(),
        promoted.then_some("Promoted")
    );
    assert_eq!(store.get_namespace("root")?, Some(namespace));
    let edge_addr = edge.addr;
    let public = |caller: Arc<Caller>| -> TestResult<Arc<PublicClient>> {
        Ok(Arc::new(PublicClient::new(
            &format!("http://{edge_addr}"),
            REGION,
            caller,
            log.clone(),
            HttpClient::new(HttpClientConfig::default())?,
        )?))
    };
    let client = async |name: &str,
                        actions: &str,
                        policy_json: Option<&str>|
           -> TestResult<(Arc<PublicClient>, Arc<Caller>)> {
        let key=authority.create_static_key(&admin.cookie,&admin.csrf_token,auth::static_key::CreateStaticKeyRequest{
            name:name.into(),description:"driver tests".into(),namespace:None,role_arn:None,
            policy_json:Some(serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":contracts::iam_actions::sts::ASSUME_ROLE,"Resource":"*"}]}).to_string()),
            expires_at:None,
        }).await?;
        let role = contracts::authz::Arn::iam_role("root", name).to_gamja_arn();
        assert!(store.get_role("root", name)?.is_none());
        let before = store.epoch_pair()?.0;
        let (created, epoch) = store.upsert_role(&actor,UpsertRoleInput{
            namespace:"root".into(),name:name.into(),description:None,
            trust_policy_json:serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":contracts::iam_actions::sts::ASSUME_ROLE}]}).to_string(),
            inline_policy_json:Some(serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":actions,"Resource":"*"}]}).to_string()),
            attached_policies:vec![],permission_boundary:None,max_session_secs:3600,allow_console_admin:false,enabled:true,
        })?;
        assert_eq!(epoch, before + 1);
        assert_eq!(store.epoch_pair()?.0, epoch);
        assert_eq!(store.get_role("root", name)?, Some(created));
        let session = authority.signing_session(&key.access_key).await?.unwrap();
        let sts = authority
            .assume_role_with_session(
                &key.access_key,
                &session,
                auth::sts::assume::AssumeRoleRequest {
                    role_arn: &role,
                    role_session_name: name,
                    policy_json,
                    duration_seconds: Some(900),
                    ..Default::default()
                },
            )
            .await?
            .credentials;
        let creds = Credentials {
            access_key_id: sts.access_key_id,
            secret_access_key: sts.secret_access_key,
            session_token: Some(sts.session_token.into()),
            expires_at: Some(sts.expiration),
        };
        let caller = Arc::new(Caller(creds));
        Ok((public(caller.clone())?, caller))
    };
    let (api, caller) = client(if promoted { "successor" } else { "driver" }, "*", None).await?;
    if standalone {
        use contracts::{
            auto_rag::rpc::{AutoRagRpcReq, AutoRagRpcResp},
            embedding::{EmbeddingProviderSpec, ProviderRequest},
        };
        use table::auto_rag::{DeterministicV1, Embedder};
        let pool = pki.direct_pool(addr, PeerRole::Console, "console-search")?;
        let registry = pool.autorag_client()?;
        let spec = EmbeddingProviderSpec::deterministic("embed", 4, 17);
        let create = AutoRagRpcReq::Provider {
            account: "root".into(),
            request: ProviderRequest::CreateEmbeddingProvider(spec.clone()),
        };
        let AutoRagRpcResp::Providers(rows) = registry.call(&create)? else {
            unreachable!()
        };
        let binding =
            json!({"provider_id":"embed","provider_etag":rows[0].row_etag,"generation":0});
        let vectors =
            DeterministicV1::from_spec(spec)?.embed(&["sample", "other", "third", "outside"])?;
        let create_table = json!({
            "TableName":"vectors",
            "AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],
            "KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}],
            "VectorIndexes":[{"IndexName":"dense","VectorAttribute":"emb","Dimension":4,"Embedding":binding}],
            "PayloadIndexes":[
                {"IndexName":"prices","Attribute":"price","FieldType":"NUMERIC"},
                {"IndexName":"colors","Attribute":"tags","FieldType":"TAG_SET"}
            ],
            "MultiVectorIndexes":[{"IndexName":"multi","Attribute":"toks","Dimensions":4,"Embedding":binding}]
        });
        dynamo_call(&api, "CreateTable", create_table.clone()).await?;
        for (id, v) in vectors.iter().enumerate() {
            let tags: &[&str] = if id == 1 { &["red"] } else { &["red", "blue"] };
            let item = json!({"pk":{"S":id.to_string()},"emb":{"V":v},"toks":{"MV":[v]},
                "price":{"N":(10 + 5 * id).to_string()},"tags":{"SS":tags}});
            dynamo_call(&api, "PutItem", json!({"TableName":"vectors","Item":item})).await?;
        }
        use contracts::{branch::*, branch_rpc::BranchRpcReq};
        let branch_id = BranchId::parse("preview")?;
        let branches = pool.branch_client()?;
        branches.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
            branch_id: branch_id.clone(),
            parent_branch: None,
            scope: BranchScope::Table("vectors".into()),
            as_of: None,
            owner: Some(BranchOwner::local_admin()),
        }))?;
        let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"gamjavector:*","Resource":"*"}]}"#;
        let (limited, _) = client("limited", "*", Some(policy)).await?;
        let all = json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]});
        let foreign = public(make_ns_caller(&authority, "foreign", "external", all).await)?;
        for branch in [false, true] {
            let v = &vectors[0];
            let dense = json!({"IndexName":"dense","FilterExpression":"attribute_exists(pk)"});
            let hybrid = json!({"DenseIndex":"dense"});
            let multi = json!({"IndexName":"multi"});
            for (op, field, vector, mut base) in [
                ("QueryVectors", "Vector", json!(v), dense),
                ("HybridSearch", "DenseVector", json!(v), hybrid),
                ("MultiVectorSearch", "QueryVectors", json!([v]), multi),
            ] {
                base["TableName"] = "vectors".into();
                if branch {
                    base["BranchName"] = "preview".into();
                }
                let search =
                    async |api: &PublicClient, key: &str, value: Value| -> TestResult<Value> {
                        let mut body = base.clone();
                        body[key] = value;
                        Ok(dynamo_call(api, op, body).await?.json()?)
                    };
                let explicit = search(&api, field, vector.clone()).await?;
                let hits = explicit.get("Hits").unwrap_or(&explicit["Items"]);
                assert_eq!(hits.as_array().unwrap().len(), vectors.len());
                for hit in [op == "HybridSearch", true] {
                    for denied in [&limited, &foreign] {
                        let result = search(denied, "TextQuery", json!("sample")).await;
                        assert!(result.is_err());
                    }
                    let mut result = search(&api, "TextQuery", json!("sample")).await?;
                    let meta = result.as_object_mut().unwrap().remove("Embedding").unwrap();
                    assert_eq!(meta["Cached"], hit);
                    assert_eq!(result, explicit);
                }
                let key = match op {
                    "HybridSearch" => "payload_filter",
                    "MultiVectorSearch" => "PayloadFilter",
                    _ => continue,
                };
                let filter: contracts::table::PayloadPredicate = serde_json::from_value(
                    json!({"And":[
                        {"RangeBounds":{"attribute":"price","min":10,"min_inclusive":false,"max":20,"max_inclusive":true}},
                        {"TagContainsAll":{"attribute":"tags","tags":["red","blue"]}}
                    ]}),
                )?;
                base[key] = serde_json::to_value(filter)?;
                base[field] = vector;
                let numeric: Value = dynamo_call(&api, op, base.clone()).await?.json()?;
                assert_eq!(numeric["Items"].as_array().unwrap().len(), 1);
                assert_eq!(numeric["Items"][0]["Key"]["pk"]["S"], "2");
                if !branch {
                    let mut inclusive = base.clone();
                    inclusive[key] = json!({"And":[
                        {"Range":{"attribute":"price","min":10,"max":25}},
                        {"TagContainsAny":{"attribute":"tags","tags":["red","blue"]}}
                    ]});
                    let all: Value = dynamo_call(&api, op, inclusive).await?.json()?;
                    assert_eq!(all, explicit);
                    let mut deep = base[key].clone();
                    for _ in 0..contracts::table::MAX_PAYLOAD_PREDICATE_DEPTH {
                        deep = json!({"Or":[deep]});
                    }
                    for bad in [
                        json!({"RangeBounds":{"attribute":"price","min":"10","min_inclusive":false,"max_inclusive":true}}),
                        json!({"RangeBounds":{"attribute":"price","min":10,"max_inclusive":true}}),
                        json!({"TagContainsAll":{"attribute":"tags","tags":[]}}),
                        json!({"TagContainsAll":{"attribute":"price","tags":["red"]}}),
                        deep,
                    ] {
                        let mut body = base.clone();
                        body[key] = bad;
                        assert!(matches!(
                            dynamo_call(&api, op, body).await,
                            Err(PublicApiError::Response {
                                status: http::StatusCode::BAD_REQUEST,
                                code: transport::public_client::AwsErrorCode::ValidationException,
                            })
                        ));
                    }
                }
                base.as_object_mut().unwrap().remove(field);
                base["TextQuery"] = "sample".into();
                let mut text: Value = dynamo_call(&api, op, base).await?.json()?;
                text.as_object_mut().unwrap().remove("Embedding").unwrap();
                assert_eq!(text, numeric);
            }
        }
        branches.call(&BranchRpcReq::DeleteBranch(DeleteBranchReq { branch_id }))?;
        dynamo_call(&api, "DeleteTable", json!({"TableName":"vectors"})).await?;
        dynamo_call(&api, "CreateTable", create_table).await?;
        let body = json!({"TableName":"vectors","IndexName":"dense","TextQuery":"sample"});
        let again: Value = dynamo_call(&api, "QueryVectors", body).await?.json()?;
        assert_eq!(again["Embedding"]["Cached"], false);
        dynamo_call(&api, "DeleteTable", json!({"TableName":"vectors"})).await?;
    }
    let drivers = DriverSet::standard(api.clone());
    let spec = SHOP
        .replace("$READ", contracts::iam_actions::s3::GET_OBJECT)
        .replace(
            "$OBJECT",
            &contracts::authz::Arn::s3_object("shop-assets", "*").to_aws_arn(),
        );
    let registry_server = StackRegistryServer::start(
        addr,
        &pki,
        authority.clone(),
        REGION,
        caller.clone(),
        vec![gateway.clone(), storage.clone()],
        spec.as_bytes(),
    )
    .await?;
    let state = registry_server.client.clone();
    let target = StackTarget::new("root", "shop", "main");
    let shop = graph(&spec);
    let opts = ApplyOptions::default();
    if standalone {
        let step = |restart| {
            if restart {
                single.take().unwrap().shutdown()?;
                single = Some(gamja_agent::AgentNode::start_with_clock(
                    restart_cfg.clone(),
                    storage.clone(),
                )?);
            }
            let agent = single.as_ref().unwrap();
            agent.retire_pending_datasets(256)?;
            agent.table_router().unwrap().step_auto_rag()?;
            Ok(())
        };
        Box::pin(adopted_lifecycle(
            &api, &state, &drivers, &target, &log, store, step,
        ))
        .await?;
    }
    let clocks = vec![gateway.clone(), storage.clone()];
    let authz = authority.clone();
    let shutdown = async move |pair: Option<K4ReplicatedAgentPair>| -> TestResult {
        registry_server.shutdown().await?;
        if clustered {
            // The lifecycle leaves no residue, and its exact request counts precede the restart.
            let agent = single.take().unwrap();
            let agent = tokio::task::spawn_blocking(move || {
                delete_then_collect(&[&agent], || Ok(())).map(|()| agent)
            })
            .await??;
            let table_arn =
                |ns, name| contracts::authz::Arn::table(REGION, ns, name).to_gamja_arn();
            let acme_arn = table_arn("acme", ACME_TABLE);
            let mut acme = table_owner_statements(&acme_arn);
            acme.push(json!({
                "Effect":"Allow",
                "Action":["dynamodb:DescribeStream","dynamodb:ListStreams"],
                "Resource":[format!("{acme_arn}/stream/*"),"*"]
            }));
            let mut beta = table_owner_statements(&table_arn("beta", "*"));
            beta.push(json!({"Effect":"Allow","Action":"s3:*","Resource":"*"}));
            let tenant = async |ns: &str, statements: Vec<Value>| -> TestResult<_> {
                let policy = json!({"Version":"2012-10-17","Statement":statements});
                let caller = make_ns_caller(&authz, ns, &format!("{ns}-table-role"), policy).await;
                let registry = StackRegistryServer::start(
                    addr,
                    &pki,
                    authz.clone(),
                    REGION,
                    caller.clone(),
                    clocks.clone(),
                    ACME_SPEC.as_bytes(),
                )
                .await?;
                Ok((public(caller)?, registry))
            };
            let acme = tenant("acme", acme).await?;
            let beta = tenant("beta", beta).await?;
            assert!(
                ctrl.store().raft_meta().decision_home.is_some(),
                "decision_home not set; groups={:?}",
                ctrl.store().list_replica_groups_arc()?
            );
            deploy_ns("acme", &ns_graph("acme")?, &acme).await?;

            denied(&beta.0, "PutItem", put_body(ACME_TABLE, "k-bad")).await;

            // Only the persisted catalog may answer from here on.
            table_cfg.base.bind = table.http_addr();
            table.shutdown().await?;
            tokio::task::spawn_blocking(move || agent.shutdown()).await??;
            single = Some(gamja_agent::AgentNode::start_with_clock(
                restart_cfg,
                clocks[1].clone(),
            )?);
            table = TableGatewayNode::start_with_clock(table_cfg, clocks[0].clone()).await?;
            Box::pin(namespace_binding(&acme, &beta)).await?;
            for (_, registry) in [acme, beta] {
                registry.shutdown().await?;
            }
        }
        edge.stop().await;
        stop_all(vec![vec![
            Box::pin(s3.shutdown()),
            Box::pin(table.shutdown()),
            Box::pin(sqs.shutdown()),
        ]])
        .await?;
        tokio::task::spawn_blocking(move || -> model::Result<()> {
            if let Some(pair) = pair {
                let agents = [pair.primary(), pair.follower()];
                delete_then_collect(&agents, || sync_follower(&pair))?;
                pair.shutdown()?;
            } else if let Some(agent) = single {
                if standalone {
                    delete_then_collect(&[&agent], || Ok(()))?;
                }
                agent.shutdown()?;
            }
            ctrl.shutdown()
        })
        .await??;
        Ok(())
    };
    if standalone {
        return Box::pin(shutdown(pair)).await;
    }
    if let Some((root, _)) = restart {
        let graph = lost_graph();
        let node = graph.nodes().values().next().unwrap();
        let idfile = root.join("incarnation");
        if !promoted {
            let (id, _) = publish_lost(&target, &state, &drivers, &log, node).await?;
            model::fs::atomic_write(&idfile, id.as_str().as_bytes(), None)?;
            // The configured successor boots before its peer can vote on a new-term
            // barrier. Propagate every commit index so the follower has applied
            // the publication's 2PC lock releases before the abrupt exit.
            sync_follower(pair.as_ref().unwrap())?;
            std::process::exit(LOST)
        }
        let id = model::fs::read_text(&idfile, 1024)?;
        let before = state.load(&target).await?;
        assert_eq!(before.pending().len(), 1);
        assert!(before.inventory().is_empty());
        let report = apply(&target, &graph, &state, &drivers, &opts).await?;
        assert!(report.is_success(), "{report:?}");
        assert_eq!(report.resumed_pending, 1);
        let after = state.load(&target).await?;
        assert!(after.pending().is_empty());
        assert_eq!(after.inventory()[&node.addr].id.as_str(), id);
        assert!(
            log.0
                .lock()
                .iter()
                .any(|(_, c)| c.as_ref().is_some_and(|c| c.action == Action::Recover))
        );
        assert!(
            !log.0
                .lock()
                .iter()
                .any(|(_, c)| c.as_ref().is_some_and(|c| c.action == Action::Create))
        );
        let empty = ResourceGraph::new(vec![])?;
        let delete = apply(&target, &empty, &state, &drivers, &opts).await?;
        assert!(delete.is_success(), "{delete:?}");
        assert!(state.load(&target).await?.inventory().is_empty());
        return Box::pin(shutdown(pair)).await;
    }
    let first = apply(&target, &shop, &state, &drivers, &opts).await?;
    assert!(first.is_success(), "{first:?}");
    let created = state.load(&target).await?;
    assert_eq!(created.inventory().len(), 4);
    let next = Holder(
        &target,
        state
            .acquire_lease(
                &target,
                "receipt-reader",
                LeaseIntent::Apply,
                DEFAULT_LEASE_TTL,
            )
            .await?,
        &state,
    );
    let calls = std::mem::take(&mut *log.0.lock());
    for (addr, item) in created.inventory() {
        let operation = canonical_json_digest(&(
            &target,
            &calls
                .iter()
                .filter_map(|(_, c)| c.as_ref())
                .next()
                .unwrap()
                .lease
                .acquisition_id(),
            addr,
            PendingOp::Create,
        ))?;
        assert!(
            calls
                .iter()
                .any(|(_, c)| c.as_ref().is_some_and(|c| c.operation_id == operation.0))
        );
        let live = drivers
            .get(addr.kind)?
            .recover_create(&shop.nodes()[addr], &operation, &item.bindings, Some(&next))
            .await?;
        assert!(matches!(live,Live::Present{id,..} if id==item.id));
    }
    assert!(
        log.0
            .lock()
            .iter()
            .filter_map(|(_, c)| c.as_ref())
            .all(|c| c.action == Action::Recover)
    );
    state.release_lease(&target, &next.1).await?;
    log.0.lock().clear();
    let second = apply(&target, &shop, &state, &drivers, &opts).await?;
    assert!(second.is_success(), "{second:?}");
    let calls = std::mem::take(&mut *log.0.lock());
    assert!(!calls.is_empty());
    for (op, action) in calls {
        assert!(action.is_none());
        assert!(
            matches!(
                op.rsplit('.').next(),
                Some("GET" | "HEAD" | "DescribeTable" | "GetQueueUrl" | "GetQueueAttributes")
            ),
            "{op}"
        );
    }
    let defaults = PlanOptions::default();
    let original = state.load(&target).await?;
    let policy = ResourceAddr::new(ResourceKind::BucketPolicy, "assets");
    let table_addr = ResourceAddr::new(ResourceKind::Table, "orders");
    let bucket = ResourceAddr::new(ResourceKind::Bucket, "assets");
    assert_eq!(original.inventory()[&policy].bindings.len(), 3);
    let mut changed = shop.nodes()[&policy].desired.clone();
    changed["Statement"][0]["Sid"] = "Drift".into();
    let put = http::Request::put("/shop-assets?policy")
        .body(Bytes::from(canonical_json_bytes(&changed)?))?;
    api.call(ServiceId::S3, put).await?;
    let report = drift(&target, &shop, &state, &drivers, &defaults).await?;
    assert_eq!(report.drifted.len(), 1);
    assert_eq!(report.drifted[0].addr, policy);
    assert_eq!(report.drifted[0].fields.len(), 1);
    assert_eq!(report.drifted[0].fields[0].path, "/buckets/assets/policy");
    let capacity = graph(&spec.replace(
        "[tables.orders]",
        "[tables.orders]\nthroughput={readCapacityUnits=5,writeCapacityUnits=5}",
    ));
    let immutable = plan(&target, &capacity, &state, &drivers, &defaults).await?;
    assert!(
        matches!(&immutable.errors[..],[PlanError::ImmutableChange{addr,fields}] if addr==&table_addr && fields==&["/tables/orders/throughput"])
    );
    let gsi = graph(&spec.replace(
        "[tables.orders]",
        r#"[tables.orders]
gsis = [{name="byUser",keySchema={partitionKey={name="user",type="S"}},projection="all"}]"#,
    ));
    let immutable = plan(&target, &gsi, &state, &drivers, &defaults).await?;
    assert!(
        matches!(&immutable.errors[..],[PlanError::ImmutableChange{addr,fields}] if addr==&table_addr && fields==&["/tables/orders/gsis"])
    );
    let updated = graph(
        &spec
            .replace("newAndOldImages", "keysOnly")
            .replace("\"42\"", "\"27\""),
    );
    // One deployment updates the table and the queue and repairs the drifted policy.
    let planned = plan(&target, &updated, &state, &drivers, &defaults).await?;
    assert_eq!(
        planned
            .changes
            .iter()
            .filter(|c| c.action == ChangeAction::Update)
            .count(),
        3
    );
    assert!(
        apply(&target, &updated, &state, &drivers, &opts)
            .await?
            .is_success()
    );
    assert!(
        !drift(&target, &updated, &state, &drivers, &defaults)
            .await?
            .has_drift
    );
    let after = state.load(&target).await?;
    for (addr, item) in original.inventory() {
        assert_eq!(after.inventory()[addr].id, item.id);
    }

    // Removing the retained bucket drops ownership only. The dependent
    // policy, table and queue are deleted through their own drivers.
    let empty = ResourceGraph::new(vec![])?;
    assert!(
        apply(&target, &empty, &state, &drivers, &opts)
            .await?
            .is_success()
    );
    assert!(state.load(&target).await?.inventory().is_empty());
    for (addr, node) in shop.nodes() {
        let observed = drivers
            .get(addr.kind)?
            .describe(node, None, &mut Review::default())
            .await?;
        assert_eq!(
            matches!(observed, Live::Present { .. }),
            addr == &bucket,
            "{addr}"
        );
    }
    let single = || {
        let mut node = shop.nodes()[&bucket].clone();
        node.deletion = DeletionPolicy::Delete;
        ResourceGraph::new(vec![node]).unwrap()
    };
    let unowned = plan(&target, &single(), &state, &drivers, &defaults).await?;
    assert!(matches!(&unowned.errors[..],[PlanError::NotOwned{addr,..}] if addr==&bucket));
    let race = graph(
        r#"apiVersion="stack.gamja.io/v1alpha1"
name="shop"
[buckets.race]
name="shop-race"
"#,
    );
    *log.1.lock() = Some(api.clone());
    let result = apply(&target, &race, &state, &drivers, &opts).await;
    assert!(
        matches!(&result,Err(EngineError::PlanErrors(errors)) if matches!(&errors[..],[PlanError::NotOwned{..}])),
        "{result:?}"
    );
    // Resolve the losing create's journal entry under a lease.
    assert!(
        apply(&target, &empty, &state, &drivers, &opts)
            .await?
            .is_success()
    );
    assert!(state.load(&target).await?.pending().is_empty());
    let adoption = |adopt, deletion| {
        let mut node = race.nodes().values().next().unwrap().clone();
        node.adopt = adopt;
        node.deletion = deletion;
        ResourceGraph::new(vec![node]).unwrap()
    };
    let adopted = adoption(true, DeletionPolicy::Retain);
    let winner = adopted.nodes().values().next().unwrap();
    let id = match drivers
        .get(winner.addr.kind)?
        .describe(winner, None, &mut Review::default())
        .await?
    {
        Live::Present { id, .. } => id,
        Live::Absent => panic!("concurrent create did not persist"),
    };
    log.0.lock().clear();
    let reject_delete = async |adopt| -> TestResult {
        let graph = adoption(adopt, DeletionPolicy::Delete);
        let before = state.load(&target).await?;
        assert!(
            matches!(&plan(&target, &graph, &state, &drivers, &defaults).await?.errors[..],
            [PlanError::AdoptionRequiresRetainedBucket { addr }] if addr == &winner.addr)
        );
        assert!(matches!(
            apply(&target, &graph, &state, &drivers, &opts).await,
            Err(EngineError::PlanErrors(_))
        ));
        assert_eq!(state.load(&target).await?, before);
        Ok(())
    };
    reject_delete(true).await?;
    assert!(
        apply(&target, &adopted, &state, &drivers, &opts)
            .await?
            .is_success()
    );
    assert_eq!(state.load(&target).await?.inventory()[&winner.addr].id, id);
    let noop = plan(&target, &adopted, &state, &drivers, &defaults).await?;
    assert!(noop.errors.is_empty());
    assert!(matches!(
        &noop.changes[..],
        [Change {
            action: ChangeAction::NoOp,
            ..
        }]
    ));
    reject_delete(false).await?;
    let other = StackTarget::new("root", "other", "main");
    let collision = apply(&other, &adopted, &state, &drivers, &opts).await;
    assert!(
        matches!(
            &collision,
            Err(EngineError::State(StateError::OwnedByOther { .. }))
        ),
        "{collision:?}"
    );
    assert!(state.load(&other).await?.pending().is_empty());
    assert!(
        apply(&target, &empty, &state, &drivers, &opts)
            .await?
            .is_success()
    );
    assert!(state.load(&target).await?.inventory().is_empty());
    // A second stack can claim precisely the same incarnation after release.
    assert!(
        apply(&other, &adopted, &state, &drivers, &opts)
            .await?
            .is_success()
    );
    assert_eq!(state.load(&other).await?.inventory()[&winner.addr].id, id);
    let destroy = state.clone().managed("cli".into(), false, true);
    assert!(
        apply(&other, &empty, &destroy, &drivers, &opts)
            .await?
            .is_success()
    );
    assert!(state.load(&other).await?.inventory().is_empty());
    assert!(matches!(
        drivers
            .get(winner.addr.kind)?
            .describe(winner, Some(&id), &mut Review::default())
            .await?,
        Live::Present { .. }
    ));
    assert!(
        log.0
            .lock()
            .iter()
            .all(|(_, c)| c.as_ref().is_none_or(|ctx| ctx.action == Action::Recover))
    );
    let holder = Holder(
        &target,
        state
            .acquire_lease(&target, "mismatch", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
            .await?,
        &state,
    );
    let denied = drivers
        .get(winner.addr.kind)?
        .delete(winner, &id, None, &holder)
        .await;
    assert!(
        matches!(denied, Err(DriverError::AccessDenied { .. })),
        "{denied:?}"
    );
    state.release_lease(&target, &holder.1).await?;
    let lost = lost_reply(
        &target,
        &state,
        &drivers,
        &log,
        &shop.nodes()[&bucket],
        &storage,
        &gateway,
    )
    .await?;
    let object = "/shop-lost/data";

    api.call(
        ServiceId::S3,
        http::Request::put(object).body(Bytes::from_static(b"kept"))?,
    )
    .await?;
    let blocked = apply(&target, &empty, &state, &drivers, &opts).await?;
    assert_eq!(
        blocked.failed.unwrap().error,
        DriverError::NotEmpty.to_string()
    );
    assert_eq!(
        api.call(
            ServiceId::S3,
            http::Request::get(object).body(Bytes::new())?
        )
        .await?
        .body
        .as_ref(),
        b"kept"
    );
    api.call(
        ServiceId::S3,
        http::Request::delete(object).body(Bytes::new())?,
    )
    .await?;
    assert!(
        apply(&target, &empty, &state, &drivers, &opts)
            .await?
            .is_success()
    );
    assert!(matches!(
        drivers
            .get(bucket.kind)?
            .describe(&lost, None, &mut Review::default())
            .await?,
        Live::Absent
    ));

    // Retiring a dataset advances the catalog epoch. Keep cleanup of
    // unrelated buckets out of the lost-reply and bound-delete scenarios.
    for path in ["/shop-race", "/shop-assets"] {
        api.call(
            ServiceId::S3,
            http::Request::delete(path).body(Bytes::new())?,
        )
        .await
        .map_err(|err| format!("DELETE {path}: {err}"))?;
    }

    let reader = DriverSet::standard(
        client("reader", contracts::iam_actions::s3::LIST_BUCKET, None)
            .await?
            .0,
    );
    let denied = graph(
        r#"apiVersion="stack.gamja.io/v1alpha1"
name="shop"
[buckets.first]
name="shop-first"
[buckets.second]
name="shop-second"
"#,
    );
    log.0.lock().clear();
    assert!(opts.concurrency > 1);
    let failure = apply(&target, &denied, &state, &reader, &opts)
        .await?
        .failed
        .unwrap();
    assert_eq!(
        failure.error,
        DriverError::AccessDenied {
            action: contracts::iam_actions::s3::CREATE_BUCKET.into(),
            arn: contracts::authz::Arn::s3_bucket("shop-first").to_gamja_arn(),
        }
        .to_string()
    );
    assert_eq!(
        log.0
            .lock()
            .iter()
            .filter(|(_, action)| action.is_some())
            .count(),
        1
    );
    let pending = state.load(&target).await?;
    assert_eq!(pending.pending().len(), 1);
    assert_eq!(pending.pending().keys().next().unwrap().logical, "first");
    Box::pin(shutdown(pair)).await
}

struct Holder<'a>(&'a StackTarget, Lease, &'a StackRegistryClient);

#[async_trait::async_trait]
impl MutationFence for Holder<'_> {
    fn target(&self) -> &StackTarget {
        self.0
    }
    fn lease(&self) -> Lease {
        self.1.clone()
    }
    async fn checkpoint(&self) -> Result<(), StateError> {
        self.2.check_lease(self.0, &self.1).await
    }
}

fn lost_graph() -> ResourceGraph {
    graph(
        r#"apiVersion="stack.gamja.io/v1alpha1"
name="shop"
[buckets.lost]
name="shop-lost"
deletionPolicy="delete"
"#,
    )
}
async fn publish_lost(
    target: &StackTarget,
    state: &StackRegistryClient,
    drivers: &DriverRegistry,
    log: &Log,
    node: &ResourceNode,
) -> TestResult<(PhysicalId, Digest)> {
    let driver = drivers.get(node.addr.kind)?;
    let original = Holder(
        target,
        state
            .acquire_lease(target, "original", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
            .await?,
        state,
    );
    let op = PendingOp::Create;
    let operation_id =
        canonical_json_digest(&(target, original.1.acquisition_id(), &node.addr, &op))?;
    let pending = Pending {
        addr: node.addr.clone(),
        physical: node.physical.clone(),
        deletion: node.deletion,
        desired: node.desired.clone(),
        desired_digest: node.desired_digest.clone(),
        deps: vec![],
        bindings: vec![],
        op,
        operation_id: operation_id.clone(),
    };
    state
        .journal(target, &original.1, JournalEntry::Pending(pending))
        .await?;
    log.0.lock().clear();
    // Discard the committed reply before journaling. Only the test knows the ID.
    let id = driver.create(node, &[], &operation_id, &original).await?;
    state.release_lease(target, &original.1).await?;
    Ok((id, operation_id))
}
async fn lost_reply(
    target: &StackTarget,
    state: &StackRegistryClient,
    drivers: &DriverRegistry,
    log: &Log,
    unowned: &ResourceNode,
    storage: &FixtureTime,
    gateway: &FixtureTime,
) -> TestResult<ResourceNode> {
    let graph = lost_graph();
    let node = graph.nodes().values().next().unwrap();
    let driver = drivers.get(node.addr.kind)?;
    let (id, operation_id) = publish_lost(target, state, drivers, log, node).await?;
    assert!(
        matches!(plan(target,&graph,state,drivers,&PlanOptions::default()).await, Err(EngineError::ApplyRequired(addr)) if addr==node.addr)
    );
    assert_eq!(log.0.lock().len(), 1);
    let mut opts = ApplyOptions {
        holder: "successor".into(),
        expected_plan_digest: Some(Digest::from("stale")),
        ..Default::default()
    };
    let Err(EngineError::PlanStale { actual, .. }) =
        apply(target, &graph, state, drivers, &opts).await
    else {
        panic!("expected projected digest")
    };
    let invalid = ResourceGraph::new(vec![node.clone(), unowned.clone()])?;
    assert!(
        matches!(apply(target,&invalid,state,drivers,&ApplyOptions::default()).await,Err(EngineError::PlanErrors(errors)) if matches!(&errors[..],[PlanError::NotOwned{..}]))
    );
    assert!(state.load(target).await?.pending().contains_key(&node.addr));
    opts.expected_plan_digest = Some(actual);
    let report = apply(target, &graph, state, drivers, &opts).await?;
    assert!(report.is_success());
    assert_eq!(report.resumed_pending, 1);
    assert_eq!(state.load(target).await?.inventory()[&node.addr].id, id);

    let next = Holder(
        target,
        state
            .acquire_lease(target, "verify", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
            .await?,
        state,
    );
    // A valid new lease cannot make the released lease usable.
    let stale = Holder(target, next.1.clone(), state);
    state.release_lease(target, &next.1).await?;
    let next = Holder(
        target,
        state
            .acquire_lease(target, "current", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
            .await?,
        state,
    );
    assert!(
        driver
            .recover_create(node, &operation_id, &[], Some(&stale))
            .await
            .is_err()
    );
    let deadline = gateway.now_ms() + 1000;
    for instant in [deadline - 1, deadline, deadline + 1] {
        storage.0.store(instant, SeqCst);
        let result = driver
            .recover_create(node, &operation_id, &[], Some(&next))
            .await;
        if instant < deadline {
            assert!(
                matches!(&result,Ok(Live::Present{id:observed,..}) if observed==&id),
                "{result:?}"
            );
        } else {
            assert!(
                matches!(result, Err(DriverError::AccessDenied { .. })),
                "{result:?}"
            );
        }
        assert_eq!(gateway.now_ms(), deadline - 1000);
    }
    gateway.0.store(storage.now_ms(), SeqCst);
    state.release_lease(target, &next.1).await?;
    assert_eq!(
        log.0
            .lock()
            .iter()
            .filter(|(_, a)| a.as_ref().is_some_and(|c| c.action == Action::Create))
            .count(),
        1
    );
    Ok(node.clone())
}

async fn dynamo_call(
    api: &PublicClient,
    op: &str,
    body: Value,
) -> Result<transport::http_client::HttpResponse, PublicApiError> {
    let service = match op {
        "HybridSearch" | "QueryVectors" | "MultiVectorSearch" => ServiceId::GamjaVector,
        _ => ServiceId::DynamoDb,
    };
    let req = http::Request::post("/")
        .header(headers::amz::TARGET, service.amz_target(op).unwrap())
        .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
        .body(Bytes::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    api.call(service, req).await
}

type Tenant = (Arc<PublicClient>, StackRegistryServer);

async fn deploy_ns(ns: &str, graph: &ResourceGraph, (api, registry): &Tenant) -> TestResult {
    let report = apply(
        &StackTarget::new(ns, format!("{ns}-app"), "main"),
        graph,
        &registry.client,
        &DriverSet::standard(api.clone()),
        &ApplyOptions::default(),
    )
    .await?;
    assert!(report.is_success(), "{ns} stack failed: {report:?}");
    Ok(())
}

async fn denied(api: &PublicClient, op: &str, body: Value) {
    let result = dynamo_call(api, op, body).await;
    assert!(
        matches!(
            result,
            Err(PublicApiError::Response {
                status: http::StatusCode::BAD_REQUEST | http::StatusCode::FORBIDDEN,
                ..
            })
        ),
        "expected {op} by a foreign namespace to be denied, got {result:?}"
    );
}

fn put_body(table: &str, pk: &str) -> Value {
    json!({"TableName":table,"Item":{"pk":{"S":pk},"v":{"S":"written"}}})
}

/// A table belongs to the namespace of the verified signer, and only that namespace reaches it.
async fn namespace_binding(acme: &Tenant, beta: &Tenant) -> TestResult {
    const FORGED_TABLE: &str = "beta-forged";
    const BETA_RAG_BUCKET: &str = "beta-rag-docs";
    let call = async |api: &PublicClient, op: &str, body: Value| -> TestResult<Value> {
        Ok(dynamo_call(api, op, body).await?.json()?)
    };
    let arn = |ns: &str, table: &str| format!("arn:aws:dynamodb:{REGION}:{ns}:table/{table}");
    let get = |pk: &str| json!({"TableName":ACME_TABLE,"Key":{"pk":{"S":pk}}});
    let name = |table: &str| json!({"TableName":table});
    let (acme_api, beta_api) = (&acme.0, &beta.0);

    let desc = call(acme_api, "DescribeTable", name(ACME_TABLE)).await?;
    assert_eq!(desc["Table"]["TableArn"], arn("acme", ACME_TABLE));
    let stream_arn = desc["Table"]["LatestStreamArn"]
        .as_str()
        .expect("LatestStreamArn emitted for non-root table");
    assert!(
        stream_arn.starts_with(&format!("{}/stream/", arn("acme", ACME_TABLE))),
        "unexpected stream ARN: {stream_arn}"
    );
    call(acme_api, "PutItem", put_body(ACME_TABLE, "k1")).await?;
    let got = call(acme_api, "GetItem", get("k1")).await?;
    assert_eq!(got["Item"]["v"]["S"], "written");
    denied(beta_api, "PutItem", put_body(ACME_TABLE, "k-bad")).await;
    let absent = call(acme_api, "GetItem", get("k-bad")).await?;
    assert!(absent.get("Item").is_none());

    // The same name recreated under "beta" no longer admits "acme".
    deploy_ns("acme", &ResourceGraph::new(vec![])?, acme).await?;
    deploy_ns("beta", &ns_graph("beta")?, beta).await?;
    denied(acme_api, "PutItem", put_body(ACME_TABLE, "k-hijack")).await;
    let desc = call(beta_api, "DescribeTable", name(ACME_TABLE)).await?;
    assert_eq!(desc["Table"]["TableArn"], arn("beta", ACME_TABLE));
    let absent = call(beta_api, "GetItem", get("k-hijack")).await?;
    assert!(absent.get("Item").is_none());

    // Ownership supplied by the client is ignored.
    let forged = json!({
        "TableName": FORGED_TABLE,
        "AttributeDefinitions": [{ "AttributeName": "pk", "AttributeType": "S" }],
        "KeySchema": [{ "AttributeName": "pk", "KeyType": "HASH" }],
        "BillingMode": "PAY_PER_REQUEST",
        "ownership": { "User": { "namespace": "root" } },
        "Ownership": "root",
        "TableArn": arn("root", FORGED_TABLE)
    });
    let created = call(beta_api, "CreateTable", forged).await?;
    let owned = arn("beta", FORGED_TABLE);
    assert_eq!(created["TableDescription"]["TableArn"], owned);
    let desc = call(beta_api, "DescribeTable", name(FORGED_TABLE)).await?;
    assert_eq!(desc["Table"]["TableArn"], owned);
    denied(acme_api, "PutItem", put_body(FORGED_TABLE, "k-bad")).await;

    // The Auto-RAG target table belongs to the owner of the bucket.
    let s3 = async |method: http::Method, query: &str, body: Vec<u8>| {
        let req = http::Request::builder()
            .method(method)
            .uri(format!("/{BETA_RAG_BUCKET}{query}"))
            .body(Bytes::from(body))
            .unwrap();
        beta_api.call(ServiceId::S3, req).await
    };
    let index = serde_json::to_vec(&json!({"bucket":BETA_RAG_BUCKET,"enabled":true}))?;
    s3(http::Method::PUT, "", vec![]).await?;
    s3(http::Method::PUT, "?gamja-auto-index", index).await?;
    let rag_table = contracts::auto_rag::default_bucket_auto_index_table(BETA_RAG_BUCKET)?;
    let desc = call(beta_api, "DescribeTable", name(&rag_table)).await?;
    assert_eq!(desc["Table"]["TableArn"], arn("beta", &rag_table));
    denied(acme_api, "DescribeTable", name(&rag_table)).await;
    Ok(())
}

async fn adopted_lifecycle(
    api: &PublicClient,
    state: &StackRegistryClient,
    drivers: &DriverRegistry,
    target: &StackTarget,
    log: &Log,
    store: &auth::authz::AuthzStore,
    mut maintain: impl FnMut(bool) -> model::Result<()> + Send,
) -> TestResult {
    use contracts::{
        auto_rag::{BucketAutoIndexStatus, PutBucketAutoIndexReq},
        stack_rpc::mutation::Kind,
    };
    const PATH: &str = "/shop-docs?gamja-auto-index";
    let spec = r#"apiVersion="stack.gamja.io/v1alpha1"
name="shop"
[buckets.docs]
name="shop-docs"
adopt=true
deletionPolicy="retain"
"#;
    let desired = graph(spec);
    use http::Method;
    let s3 = async |method: Method, path: &str, data: &'static [u8]| {
        api.call(
            ServiceId::S3,
            http::Request::builder()
                .method(method)
                .uri(path)
                .body(Bytes::from_static(data))
                .unwrap(),
        )
        .await
    };
    let status = async |path: &str| -> TestResult<BucketAutoIndexStatus> {
        Ok(serde_json::from_slice(
            &s3(Method::GET, path, b"").await?.body,
        )?)
    };
    let put = async |c: &MutationContext, body: &Bytes| {
        api.stack_resource(
            c,
            http::Request::put(format!("/{}?gamja-auto-index", c.name))
                .body(body.clone())
                .unwrap(),
        )
        .await
    };
    let denied = async |c: &MutationContext, body: &Bytes| {
        assert!(matches!(
            put(c, body).await,
            Err(PublicApiError::Response {
                status: http::StatusCode::FORBIDDEN,
                ..
            })
        ));
    };
    s3(Method::PUT, "/shop-docs", b"").await?;
    let owner = store.get_bucket_owner("shop-docs")?.unwrap();
    assert!(owner.claim.is_some() && owner.owner_namespace == "root");
    assert_eq!(store.container_count("root")?, 1);
    let object = "/shop-docs/kept";
    s3(Method::PUT, object, b"retained").await?;
    let mut step = |restart| std::thread::scope(|s| s.spawn(|| maintain(restart)).join().unwrap());
    step(true)?;
    assert_eq!(
        s3(Method::GET, object, b"").await?.body.as_ref(),
        b"retained"
    );
    assert_eq!(store.get_bucket_owner("shop-docs")?, Some(owner));
    assert_eq!(store.container_count("root")?, 1);
    let head = s3(Method::HEAD, "/shop-docs", b"").await?;
    let id = head.headers[headers::RESOURCE_INCARNATION]
        .to_str()?
        .to_owned();
    let generation = head.headers[headers::BUCKET_OWNER_GENERATION]
        .to_str()?
        .to_owned();
    let mut req: PutBucketAutoIndexReq =
        serde_json::from_str(r#"{"bucket":"shop-docs","enabled":true}"#)?;
    let body = Bytes::from(serde_json::to_vec(&req)?);
    let acquire = async || {
        state
            .acquire_lease(target, "index", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
            .await
    };
    let mut c = MutationContext {
        target: target.clone(),
        lease: acquire().await?,
        kind: Kind::AutoIndex,
        logical: "docs".into(),
        name: "shop-docs".into(),
        action: Action::Create,
        expected_revision: None,
        operation_id: "12".repeat(32),
        dependencies: [
            ("bucket".into(), id.clone()),
            ("bucketGeneration".into(), generation.clone()),
        ]
        .into(),
        payload: model::ChunkId::from_bytes(&body).0,
    };
    denied(&c, &body).await;
    assert_eq!(status(PATH).await?.revision, 0);
    state.release_lease(target, &c.lease).await?;
    let run = async |g: &ResourceGraph, registry: &StackRegistryClient| {
        apply(target, g, registry, drivers, &Default::default()).await
    };
    let report = run(&desired, state).await?;
    assert!(report.is_success(), "{report:?}");
    let record = state.load(target).await?;
    let item = &record.inventory()[&ResourceAddr::new(ResourceKind::Bucket, "docs")];
    assert!(item.adopted && item.id.as_str() == id);
    c.lease = acquire().await?;
    let mut foreign = c.clone();
    foreign.target.account = "other".into();
    denied(&foreign, &body).await;
    c.dependencies.insert(
        "bucketGeneration".into(),
        (generation.parse::<u64>()? + 1).to_string(),
    );
    denied(&c, &body).await;
    c.dependencies.insert("bucketGeneration".into(), generation);
    assert_eq!(status(PATH).await?.revision, 0);
    let (a, b) = tokio::join!(put(&c, &body), put(&c, &body));
    assert!(a.is_ok() || b.is_ok(), "{a:?} {b:?}");
    put(&c, &body).await?;
    let mut live = status(PATH).await?;
    assert!(live.revision == 1 && live.enabled);
    for (op, enabled) in [("13", true), ("14", false)] {
        req.include_prefixes = Some(vec!["docs/".into()]);
        req.enabled = enabled;
        let body = Bytes::from(serde_json::to_vec(&req)?);
        c.action = Action::Update(id.clone());
        c.operation_id = op.repeat(32);
        c.expected_revision = Some(live.revision);
        c.dependencies
            .insert("incarnation".into(), live.incarnation.unwrap().to_string());
        c.payload = model::ChunkId::from_bytes(&body).0;
        put(&c, &body).await?;
        live = status(PATH).await?;
        assert_eq!(
            (live.enabled, live.revision),
            (enabled, c.expected_revision.unwrap() + 1)
        );
    }
    state.release_lease(target, &c.lease).await?;
    let empty = ResourceGraph::new(vec![])?;
    assert!(run(&empty, state).await?.is_success());
    assert!(state.load(target).await?.inventory().is_empty());
    assert_eq!(
        s3(Method::GET, object, b"").await?.body.as_ref(),
        b"retained"
    );
    assert_eq!(status(PATH).await?.revision, 3);
    for p in [PATH, object, "/shop-docs"] {
        s3(Method::DELETE, p, b"").await?;
    }
    const ARCHIVE: &str = "/shop-archive?gamja-auto-index";
    s3(Method::PUT, "/shop-archive", b"").await?;
    let indexed = format!(
        "{}autoIndex={{enabled=true}}",
        spec.replace("shop-docs", "shop-archive")
    );
    let both = graph(&format!(
        "{indexed}\n[buckets.prune]\nname='shop-prune'\nadopt=true\nautoIndex={{enabled=true}}"
    ));
    s3(Method::PUT, "/shop-prune", b"").await?;
    assert!(run(&both, state).await?.is_success());
    let indexed = graph(&indexed);
    let destroy = state.clone().managed("cli".into(), false, true);
    assert!(run(&indexed, state).await?.is_success());
    let pruned = "/shop-prune?gamja-auto-index";
    assert!(!status(pruned).await?.enabled);
    for p in [pruned, "/shop-prune"] {
        s3(Method::DELETE, p, b"").await?;
    }
    let source = "/shop-archive/seed.txt";
    s3(Method::PUT, source, b"retained documents").await?;
    s3(Method::POST, ARCHIVE, b"").await?;
    step(false)?;
    let live = status(ARCHIVE).await?;
    let rows = async || {
        dynamo_call(
            api,
            "Scan",
            serde_json::json!({"TableName":live.target_table,"ConsistentRead":true}),
        )
        .await
        .map(|r| r.body)
    };
    let before = rows().await?;
    let scan: serde_json::Value = serde_json::from_slice(&before)?;
    assert!(scan["Count"].as_u64().unwrap() > 0);
    log.2.store(true, SeqCst);
    assert!(!run(&empty, &destroy).await?.is_success());
    let mut retry = log.0.lock().last().unwrap().1.clone().unwrap();
    let request = MutationContext::disable_index(&retry.name);
    let disable = Bytes::from(serde_json::to_vec(&request)?);
    denied(&retry, &disable).await;
    retry.lease = acquire().await?;
    denied(&retry, &disable).await;
    state.release_lease(target, &retry.lease).await?;
    retry.lease = destroy
        .acquire_lease(target, "resume", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await?;
    for bad in [
        r#"{"bucket":"shop-archive","enabled":true}"#,
        r#"{"bucket":"shop-archive","enabled":false,"include_prefixes":[]}"#,
    ] {
        let mut changed = retry.clone();
        changed.payload = model::ChunkId::from_bytes(bad.as_bytes()).0;
        assert!(changed.encode(bad.as_bytes()).is_err());
    }
    let mut wrong = retry.clone();
    wrong.action = Action::Create;
    wrong.expected_revision = None;
    wrong.dependencies.retain(|k, _| k.starts_with("bucket"));
    denied(&wrong, &disable).await;
    wrong = retry.clone();
    wrong.action = Action::Update(retry.dependencies["bucket"].clone());
    denied(&wrong, &disable).await;
    let bad = http::Request::delete(ARCHIVE).body(disable.clone())?;
    assert!(api.stack_resource(&retry, bad).await.is_err());
    let _ = tokio::join!(put(&retry, &disable), s3(Method::POST, ARCHIVE, b""));
    put(&retry, &disable).await?;
    wrong = retry.clone();
    wrong.dependencies.remove("targetTable");
    assert!(wrong.encode(&disable).is_err());
    wrong.dependencies.insert("targetTable".into(), "x".into());
    denied(&wrong, &disable).await;
    destroy.release_lease(target, &retry.lease).await?;
    let record = state.load(target).await?;
    assert_eq!(record.inventory().len(), 2);
    let pending = record.pending().values().next().unwrap();
    assert_eq!(pending.operation_id.0, retry.operation_id);
    let planned = plan(target, &empty, &destroy, drivers, &Default::default()).await?;
    let reviewed = ApplyOptions::with_expected_plan(&planned);
    let report = apply(target, &empty, &destroy, drivers, &reviewed).await?;
    assert!(report.is_success(), "{report:?}");
    assert_eq!(planned.retained_indexes, report.retained_indexes);
    assert_eq!(report.retained_indexes[0].table, live.target_table);
    assert!(run(&empty, &destroy).await?.applied.is_empty());
    s3(Method::PUT, "/shop-archive/later.txt", b"later documents").await?;
    for restart in [false, true] {
        step(restart)?;
        let after = status(ARCHIVE).await?;
        assert!(!after.enabled);
        assert_eq!(
            (after.incarnation, after.generation, after.revision),
            (live.incarnation, live.generation, live.revision + 1)
        );
        assert_eq!(before, rows().await?);
        assert_eq!(
            s3(Method::GET, source, b"").await?.body.as_ref(),
            b"retained documents"
        );
    }
    for p in [ARCHIVE, source, "/shop-archive/later.txt", "/shop-archive"] {
        s3(Method::DELETE, p, b"").await?;
    }
    step(false)?;
    s3(Method::PUT, "/shop-archive", b"").await?;
    s3(Method::PUT, ARCHIVE, br#"{"enabled":true}"#).await?;
    retry.lease = destroy
        .acquire_lease(target, "retry", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await?;
    assert!(put(&retry, &disable).await.is_err());
    assert!(status(ARCHIVE).await?.enabled);
    let mut trigger = pending.clone();
    trigger.addr.kind = ResourceKind::Trigger;
    trigger.op = PendingOp::Create;
    trigger.desired = serde_json::json!({"source":{"s3":{}}});
    let addr = trigger.addr.clone();
    destroy
        .journal(target, &retry.lease, JournalEntry::Pending(trigger))
        .await?;
    let veto = destroy.load(target).await.unwrap_err();
    assert!(veto.to_string().contains("S3 triggers"));
    destroy
        .journal(target, &retry.lease, JournalEntry::Removed { addr })
        .await?;
    destroy.release_lease(target, &retry.lease).await?;
    for p in [ARCHIVE, "/shop-archive"] {
        s3(Method::DELETE, p, b"").await?;
    }
    Ok(())
}
