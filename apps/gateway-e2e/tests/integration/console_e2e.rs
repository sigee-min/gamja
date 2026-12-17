//! Real-service Console E2E suites migrating the retired `MockAgent`, `MockBranchState`,
//! `MockBranchStateHandler`, `MockProjectionStateHandler`, `MockBranchTableHandler`, and
//! `MockBranchAndTableHandler` coverage onto live `gamja-controller`, `gamja-agent`,
//! `gamja-console-admin`, and `gamja-console-user` nodes.

use crate::{
    cluster::sign_and_write_leaf,
    console_stateful::{ConsoleCluster, ConsoleSession},
};
use auth::test_support::{MockOidcIdp, sign_rs256};
use contracts::{
    ObjectService,
    agent::{AgentAdmin, NodeState},
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    branch::AsOfPoint,
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    branch_stack::{CreateStackReq, MemberService, MemberSpec, Page, StackRef, stack_arn},
    containers::{Create, Directory, Kind as ContainerKind},
    controller::{AuditListReply, PeerRole, verify_audit_chain},
    files::{
        FileKind, FileSetAttributes, FilesNamespaceReadPort, FilesNamespaceWritePort,
        FilesWriteIoPort,
    },
    headers::{AS_OF, BRANCH},
    iam_actions::{branch, s3},
    ops::TenantQuota,
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    routing::{OwnerEpoch, ShardId},
    table::{
        AttributeValue, Item, PutItemReq, ReturnValues, TablePort, TableSpec,
        platform_specs::console_owners_spec,
    },
};
use gamja_agent::{AgentNode, test_support::replicated_pair::k4_agent_cfg};
use gamja_console::{
    ConsoleAdminNode, ConsoleConfig, ConsoleUserNode,
    config::{AuthSettings, BootstrapSettings},
};
use gateway_kit::http::test_support::cluster_peer_http_client;
use model::{DatasetId, Error, Result, time::now_secs};
use pki::CaAuthority;
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    time::Duration,
};
use tokio::net::TcpListener;
use transport::{
    CatalogClient, ClientConfig, FilesClient, ObjectClient,
    http_client::{HttpClient, HttpRequest, Method},
};

const VOL_A_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const VOL_B_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const TENANT_RW_ROLE_ARN: &str = "arn:gamja:iam::root:role/tenant-rw";
const TENANT_RO_VOL_ROLE_ARN: &str = "arn:gamja:iam::root:role/tenant-ro-vol";

fn j(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

fn assert_subset(actual: &Value, expected: &Value) {
    match (actual, expected) {
        (Value::Object(a), Value::Object(e)) => e
            .iter()
            .for_each(|(k, ev)| assert_subset(a.get(k).unwrap_or(&Value::Null), ev)),
        (Value::Array(a), Value::Array(e)) => {
            assert!(
                a.len() >= e.len(),
                "array too short: {actual} vs {expected}"
            );
            a.iter().zip(e).for_each(|(av, ev)| assert_subset(av, ev));
        }
        _ => assert_eq!(actual, expected),
    }
}

fn flush_approval_checkpoint(rt: &pool::approval::Runtime) -> Result<()> {
    let limit = rt.checkpoint_batch_limit();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match rt.checkpoint(limit) {
            Ok(_) => return Ok(()),
            Err(Error::ResourceExhausted(_)) if std::time::Instant::now() < deadline => {
                rt.wait_checkpoint(Duration::from_millis(20));
            }
            Err(err) => return Err(err),
        }
    }
}

fn http_get_raw(addr: SocketAddr, path: &str) -> Result<(u16, String)> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = String::new();
    s.read_to_string(&mut raw)?;
    let st = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    Ok((
        st,
        raw.split_once("\r\n\r\n")
            .map_or_else(String::new, |(_, b)| b.into()),
    ))
}

fn trust_oidc_tags_policy() -> String {
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"]
        }]
    })
    .to_string()
}

fn tenant_template_policy(volume_actions: Value) -> String {
    json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:ListAllMyBuckets",
                    "system:Status",
                    "storage:Status",
                    "webdav:List",
                    "tables-console:List",
                    "volumes:List",
                    "cluster:HooksManage",
                    "sts:AssumeRole"
                ],
                "Resource": "*"
            },
            {
                "Effect": "Allow",
                "Action": "s3:*",
                "Resource": [
                    "arn:aws:s3:::bucket-${aws:PrincipalTag/tenant_suffix}",
                    "arn:aws:s3:::bucket-${aws:PrincipalTag/tenant_suffix}/*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": "webdav:*",
                "Resource": [
                    "arn:gamja:webdav:::share/share-${aws:PrincipalTag/tenant_suffix}",
                    "arn:gamja:webdav:::share/share-${aws:PrincipalTag/tenant_suffix}/*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": "registry:*",
                "Resource": [
                    "arn:gamja:registry:us-east-1:root:repository/team-${aws:PrincipalTag/tenant_suffix}",
                    "arn:gamja:registry:us-east-1:root:repository/team-${aws:PrincipalTag/tenant_suffix}/*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": ["tables-console:*", "dynamodb:*", "gamjavector:*"],
                "Resource": "arn:aws:dynamodb:*:*:table/team_${aws:PrincipalTag/tenant_suffix}_*"
            },
            {
                "Effect": "Allow",
                "Action": volume_actions,
                "Resource": "arn:gamja:volumes::${aws:PrincipalTag/tenant_id}:volume/*"
            },
            {
                "Effect": "Allow",
                "Action": [
                    "branch:*",
                    "storage:ProjectionList",
                    "storage:ProjectionManage",
                    "storage:AutoRagList",
                    "storage:AutoRagManage",
                    "rag:GetEmbeddingProvider"
                ],
                "Resource": [
                    "arn:gamja:branch:*:*:stack/*",
                    "arn:gamja:storage:::projection/*",
                    "arn:gamja:storage:::autorag/*",
                    "arn:gamja:rag:*:*:provider/offline"
                ]
            }
        ]
    })
    .to_string()
}

fn sign_tenant_jwt(iss: &str, sub: &str, tenant_id: &str, tenant_suffix: &str) -> String {
    let now = now_secs();
    let claims = json!({
        "iss": iss,
        "sub": sub,
        "aud": "gamja-sts",
        "iat": now - 5,
        "nbf": now - 5,
        "exp": now + 3600,
        "https://aws.amazon.com/tags": {
            "principal_tags": {
                "tenant_id": tenant_id,
                "tenant_suffix": tenant_suffix
            },
            "transitive_tag_keys": ["tenant_id", "tenant_suffix"]
        }
    });
    sign_rs256("rsa-test-1", &claims)
}

async fn start_tenant_idp() -> MockOidcIdp {
    MockOidcIdp::builder()
        .rs256("rsa-test-1")
        .subject("tenant-a")
        .audience("console-client")
        .groups(&[])
        .extra_claim("gamja_role", json!("team-a"))
        .extra_claim("email", json!("tenant-a@example.com"))
        .start()
        .await
}

async fn login_web_identity_role(
    authority: &auth::Authority,
    client: HttpClient,
    addrs: (SocketAddr, SocketAddr),
    origin: &str,
    role_arn: &str,
    jwt: &str,
    principal: &str,
) -> ConsoleSession {
    let (identity, token_exp) = authority.verify_external_workload_token(jwt).await.unwrap();
    let creds = authority
        .issue_verified_web_identity(auth::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn,
            session_name: principal,
            duration_seconds: Some(3600),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await
        .unwrap()
        .credentials;
    ConsoleSession::from_sts(
        client,
        addrs.0,
        origin,
        creds.access_key_id,
        creds.session_token,
    )
    .with_user_addr(addrs.1)
}

async fn post_raw_admin(
    client: &HttpClient,
    admin_addr: SocketAddr,
    cookie: &str,
    path: &str,
    origin: Option<&str>,
    csrf: Option<&str>,
    body: &str,
) -> u16 {
    let mut req = HttpRequest::post(format!("https://{admin_addr}{path}"))
        .header("x-forwarded-proto", "https")
        .unwrap()
        .header("cookie", cookie)
        .unwrap()
        .header("content-type", "application/json")
        .unwrap()
        .body(body.as_bytes().to_vec());
    if let Some(o) = origin {
        req = req.header("origin", o).unwrap();
    }
    if let Some(c) = csrf {
        req = req.header("x-csrf-token", c).unwrap();
    }
    client.send(req).await.unwrap().status.as_u16()
}

async fn exec_op(sess: &ConsoleSession, op: &str) -> Value {
    let pv = sess
        .post_ok(
            "/console/api/admin/ops/preview",
            &j(&format!(r#"{{"op":{op}}}"#)),
        )
        .await
        .unwrap();
    sess.post_ok(
        "/console/api/admin/ops",
        &j(&format!(
            r#"{{"op":{op},"confirmation_token":"{}","confirm_target":"{}"}}"#,
            pv["confirmation_token"].as_str().unwrap(),
            pv["expected_confirmation"].as_str().unwrap()
        )),
    )
    .await
    .unwrap()
}

async fn run_cases(sess: &ConsoleSession, spec: &str) {
    for line in spec.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut p = line.split(" | ");
        let (m, path) = p.next().unwrap().split_once(' ').unwrap();
        let codes: Vec<u16> = p
            .next()
            .unwrap()
            .split('|')
            .map(|c| c.parse().unwrap())
            .collect();
        let body = p.next().filter(|s| !s.is_empty() && *s != "-").map(j);
        let r = sess
            .send(m.parse().unwrap(), path, &[], body.as_ref())
            .await
            .unwrap();
        let (st, txt) = (r.status.as_u16(), r.text().unwrap());
        assert!(
            codes.contains(&st),
            "{m} {path}: got {st}, expected {codes:?}: {txt}"
        );
        if let Some(e) = p.next().filter(|s| !s.is_empty()) {
            assert_subset(&j(txt), &j(e));
        }
    }
}

/// Real direct-mode `AgentNode` + `ConsoleAdminNode` + `ConsoleUserNode` (zero `MockAgent`).
struct DirectRealHarness {
    dir: tempfile::TempDir,
    agent: AgentNode,
    admin: ConsoleAdminNode,
    user: ConsoleUserNode,
    edge_client: HttpClient,
    origin: String,
}

impl DirectRealHarness {
    async fn start(
        node_id: &str,
        pw: &str,
        metrics_bind: Option<SocketAddr>,
        replicated: bool,
    ) -> Result<Self> {
        let node_id_owned = node_id.to_owned();
        let (dir, agent, edge_client, console_pki) =
            tokio::task::spawn_blocking(move || -> Result<_> {
                let dir = tempfile::tempdir()?;
                let (_, ca) = CaAuthority::generate("console-direct-e2e", now_secs())?;
                let agent_pki = dir.path().join("agent-pki");
                sign_and_write_leaf(&ca, &agent_pki, 10, PeerRole::Agent, &node_id_owned)?;
                let console_pki = dir.path().join("console-pki");
                sign_and_write_leaf(&ca, &console_pki, 11, PeerRole::Console, "console-direct")?;
                let (edge_cert, edge_key) =
                    ConsoleCluster::sign_leaf_bytes(&ca, 12, PeerRole::Edge, "edge-direct")?;
                let edge_client =
                    cluster_peer_http_client(&edge_cert, &edge_key, ca.cert_pem().as_bytes());

                let mut cfg = k4_agent_cfg(
                    &node_id_owned,
                    "rack-a",
                    &dir.path().join("agent-data"),
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                    false,
                    32,
                );
                cfg.security.tls_dir = Some(agent_pki);
                cfg.cluster = None;
                if replicated {
                    let group_id = ReplicaGroupId([0x44; 16]);
                    let replica_id = ReplicaId([1; 16]);
                    cfg.identity.replica_id = Some(replica_id);
                    let catchup = dir.path().join("clog-direct");
                    let repl_toml = format!(
                        "replica_id=\"{}\"\ngroup_id=\"{}\"\nrole=\"primary\"\nterm=4\ncatchup_directory={:?}\nmax_catchup_bytes=16777216\nrpc_timeout_ms=2000\n[reconcile]\ngrace_window_secs=0\nsweep_interval_ms=0\nverify_checksums_on_scrub=false\n",
                        replica_id.to_hex(),
                        group_id.to_hex(),
                        catchup.to_str().unwrap(),
                    );
                    cfg.replication = Some(toml::from_str(&repl_toml).unwrap());
                }
                let agent = AgentNode::start(cfg)?;
                for shard in agent.microstore_router().shards().iter() {
                    shard.runtime().read_fence()?;
                }

                // Seed real bucket "photos" and real table "docs-vec" with vector/sparse/multi-vector indexes.
                let (cat_c, cat_k) =
                    ConsoleCluster::sign_leaf_bytes(&ca, 13, PeerRole::Console, "direct-seed")?;
                let catalog = CatalogClient::with_tls(
                    ClientConfig::mtls(agent.rpc_addr()),
                    ca.cert_pem().as_bytes(),
                    &cat_c,
                    &cat_k,
                )?;
                let _ = catalog.create(Create {
                    kind: ContainerKind::Bucket,
                    name: "photos".into(),
                    read_only: false,
                    uid: None,
                    gid: None,
                    mode: None,
                    creation_token: None,
                })?;

                let spec: TableSpec = serde_json::from_str(
                    r#"{"name":"docs-vec","key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":{"name":"sk","kind":"Number"}},"lsis":[],"gsis":[],"vector_indexes":[{"name":"emb_idx","vector_attr":"emb","dimension":4,"metric":"Cosine","quantization":"Int8Scalar","nlist":4}],"sparse_indexes":[{"name":"bm25_body","attribute":"body","metric":{"Bm25":{"k1_millis":1200,"b_millis":750}},"tokenizer":"UnicodeWordCjk2Gram"}],"payload_indexes":[{"name":"pl_tenant","attribute":"tenant","field_type":"Keyword"},{"name":"pl_tags","attribute":"tags","field_type":"TagSet"}],"multi_vector_indexes":[{"name":"mv_colbert","attribute":"tok_embs","dimensions":4,"metric":"Dot","compression":"RaBitQ4"}],"ttl":{"attr_name":"ttl","enabled":true},"throughput":{"read_capacity_units":0,"write_capacity_units":0},"created_at_ms":1700000000000}"#,
                )
                .unwrap();
                let table_router = agent.table_router().expect("table router");
                let schema = table_router.create_table(&spec)?;
                let mut item = Item::new();
                item.insert("pk".into(), AttributeValue::S("doc-1".into()));
                item.insert("sk".into(), AttributeValue::N("1".into()));
                item.insert("body".into(), AttributeValue::S("nvme latency".into()));
                item.insert("emb".into(), AttributeValue::V(vec![0.1, 0.2, 0.3, 0.4]));
                table_router
                    .engine_for_table(schema.id)?
                    .engine()
                    .put_item(&PutItemReq {
                        table_id: schema.id,
                        item,
                        condition: None,
                        return_values: ReturnValues::None,
                    })?;
                Ok((dir, agent, edge_client, console_pki))
            })
            .await
            .map_err(|_| Error::backend_message("direct agent init worker failed"))??;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let origin = format!("https://{}", listener.local_addr()?);
        let boot = BootstrapSettings {
            node_id: Some("console-direct".into()),
            agent_addr: Some(agent.rpc_addr().to_string()),
            tls_dir: Some(console_pki),
            ..Default::default()
        };
        let cfg = ConsoleConfig {
            base: gateway_kit::BaseConfig {
                metrics_bind,
                bootstrap: Some(boot),
                ..gateway_kit::BaseConfig::with_bind(listener.local_addr()?)
            },
            public_origin: origin.clone(),
            allow_insecure_loopback: true,
            interval_seconds: 1,
            auth: AuthSettings {
                bootstrap_admin_password: Some(pw.into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let admin = ConsoleAdminNode::start_with_listener(cfg.clone(), listener).await?;
        let user_cfg = ConsoleConfig {
            base: gateway_kit::BaseConfig {
                metrics_bind: None,
                bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                ..cfg.base
            },
            public_origin: origin.clone(),
            ..cfg
        };
        let user = ConsoleUserNode::start(user_cfg).await?;
        Ok(Self {
            dir,
            agent,
            admin,
            user,
            edge_client,
            origin,
        })
    }

    async fn shutdown(self) -> Result<()> {
        let Self {
            dir,
            agent,
            admin,
            user,
            ..
        } = self;
        let _ = user.shutdown().await;
        let _ = admin.shutdown().await;
        tokio::task::spawn_blocking(move || {
            let _ = agent.shutdown();
            drop(dir);
        })
        .await
        .expect("direct agent teardown");
        Ok(())
    }
}

/// Real multi-tenant cluster fixture backed by `ControllerNode`, `AgentNode` (with block
/// volumes, shares, buckets, tables, branches, and projections), `ConsoleAdminNode`, and
/// `ConsoleUserNode`.
struct RealTenantCluster {
    cluster: ConsoleCluster,
    admin: ConsoleAdminNode,
    user: ConsoleUserNode,
    origin: String,
    idp: MockOidcIdp,
    iss: String,
    adm: ConsoleSession,
    a: ConsoleSession,
    b: ConsoleSession,
    bucket_a_dataset: DatasetId,
    share_a_dataset: DatasetId,
    vol_a_attachment: Attachment,
}

impl RealTenantCluster {
    async fn start(cluster_id: &str, id_byte: u8) -> Result<Self> {
        let cluster = ConsoleCluster::start_with_agent_config(cluster_id, id_byte, |cfg| {
            cfg.block = Some(Default::default());
        })?;
        let pw = "console-pw-w25-123";
        let (admin, origin) = cluster
            .start_admin("console-admin-e2e", pw, None, |cfg| {
                cfg.s3_endpoint = Some("https://s3.wave25.test".into());
                cfg.table_endpoint = Some("https://table.wave25.test".into());
                cfg.registry_endpoint = Some("https://registry.wave25.test".into());
                cfg.webdav_endpoint = Some("https://webdav.wave25.test".into());
            })
            .await?;
        let user = cluster
            .start_user("console-user-e2e", &origin, pw, |cfg| {
                cfg.s3_endpoint = Some("https://s3.wave25.test".into());
                cfg.table_endpoint = Some("https://table.wave25.test".into());
                cfg.registry_endpoint = Some("https://registry.wave25.test".into());
                cfg.webdav_endpoint = Some("https://webdav.wave25.test".into());
            })
            .await?;

        let idp = start_tenant_idp().await;
        let iss = idp.issuer.clone();
        let adm = ConsoleSession::login_local(
            cluster.edge_client.clone(),
            admin.http_addr(),
            &origin,
            pw,
        )
        .await?
        .with_user_addr(user.http_addr());

        // Configure OIDC + workload issuers and tenant IAM roles on the real Console/Controller.
        let trust = trust_oidc_tags_policy();
        let rw_pol = tenant_template_policy(json!("volumes:*"));
        let ro_pol = tenant_template_policy(json!("volumes:Get"));
        run_cases(
            &adm,
            &format!(
                r#"
PUT /console/api/admin/auth/config | 200 | {{"replace_issuers":[{{"name":"k8s-prod","issuer_url":"{iss}","audiences":["gamja-sts"],"allowed_algorithms":["RS256"],"enabled":true}}]}}
PUT /console/api/admin/auth/config | 200 | {{"settings":{{"expected_revision":0,"change":{{"oidc":{{"enabled":true,"preset":"custom","issuer_url":"{iss}","client_id":"console-client","client_secret":"s"}}}}}}}}
POST /auth/v1/authz/roles | 200 | {}
POST /auth/v1/authz/roles | 200 | {}
"#,
                json!({
                    "namespace": "root",
                    "name": "tenant-rw",
                    "trust_policy_json": trust,
                    "inline_policy_json": rw_pol,
                    "max_session_secs": 3600,
                    "enabled": true
                }),
                json!({
                    "namespace": "root",
                    "name": "tenant-ro-vol",
                    "trust_policy_json": trust,
                    "inline_policy_json": ro_pol,
                    "max_session_secs": 3600,
                    "enabled": true
                }),
            ),
        )
        .await;

        let authority = admin.authority().unwrap();
        let jwt_a = sign_tenant_jwt(&iss, "tenant-a", "tenant-a", "a");
        let jwt_b = sign_tenant_jwt(&iss, "tenant-b", "tenant-b", "b");
        let addrs = (admin.http_addr(), user.http_addr());
        let a = login_web_identity_role(
            authority,
            cluster.edge_client.clone(),
            addrs,
            &origin,
            TENANT_RW_ROLE_ARN,
            &jwt_a,
            "tenant-a",
        )
        .await;
        let b = login_web_identity_role(
            authority,
            cluster.edge_client.clone(),
            addrs,
            &origin,
            TENANT_RO_VOL_ROLE_ARN,
            &jwt_b,
            "tenant-b",
        )
        .await;

        // Seed real buckets, shares, objects, files, quota, and real block volumes on AgentNode/ControllerNode.
        let bucket_a = cluster.create_owned_bucket(authority, "bucket-a", "tenant-a")?;
        let _bucket_b = cluster.create_owned_bucket(authority, "bucket-b", "tenant-b")?;

        let (seed_c, seed_k) = ConsoleCluster::sign_leaf_bytes(
            &cluster.ca,
            cluster.next_serial(),
            PeerRole::Console,
            "e2e-seed",
        )?;
        let catalog = CatalogClient::with_tls(
            ClientConfig::mtls(cluster.agent.rpc_addr()),
            cluster.ca.cert_pem().as_bytes(),
            &seed_c,
            &seed_k,
        )?;
        let share_a = catalog.create(Create {
            kind: ContainerKind::Share,
            name: "share-a".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        let _share_b = catalog.create(Create {
            kind: ContainerKind::Share,
            name: "share-b".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;

        let obj_cli = ObjectClient::with_tls(
            ClientConfig::mtls(cluster.agent.rpc_addr()),
            1,
            cluster.ca.cert_pem().as_bytes(),
            &seed_c,
            &seed_k,
        )?
        .with_scope("user")?;
        obj_cli.put_object_bytes(
            DatasetId(bucket_a.dataset),
            "hello.txt",
            b"s3-obj",
            model::ObjectCondition::Any,
            &[],
        )?;

        let files_cli = FilesClient::with_tls(
            ClientConfig::mtls(cluster.agent.rpc_addr()),
            Some(DatasetId(share_a.dataset)),
            cluster.ca.cert_pem().as_bytes(),
            &seed_c,
            &seed_k,
        )?;
        let notes = files_cli.create(
            1,
            "notes",
            FileKind::Directory,
            &FileSetAttributes {
                mode: Some(0o755),
                ..Default::default()
            },
            None,
        )?;
        let v1 = files_cli.create(
            notes,
            "v1.txt",
            FileKind::File,
            &FileSetAttributes {
                mode: Some(0o644),
                ..Default::default()
            },
            None,
        )?;
        files_cli.write(v1, 0, &[0u8; 16])?;

        // Seed real quota on bucket-a via real ControllerNode.
        let ctrl_cli = cluster.controller_client(PeerRole::Console, "quota-seed")?;
        let quota: TenantQuota = serde_json::from_value(json!({
            "tenant_id": "bucket-a",
            "soft_bytes": 1_000_000,
            "hard_bytes": 2_000_000,
            "max_iops": 1_000,
            "max_bandwidth_bps": 10_000_000,
            "warn_at_pct": 80
        }))
        .unwrap();
        ctrl_cli.upsert_tenant_quota(&quota)?;

        // Seed real block volumes VOL_A_ID and VOL_B_ID on AgentNode's MicroStoreBlockRouter
        // and persist ownership metadata in `_gamja.console.owners`.
        let block_router = cluster
            .agent
            .block_router()
            .expect("AgentNode block_router enabled");
        let vol_a_attachment = Attachment {
            generation: 1,
            writer: [0xaa; 16],
        };
        tokio::task::spawn_blocking(move || -> Result<()> {
            let block_shard = ShardId(0);
            let block_admin = block_router.stripe_admin(block_shard);
            let epoch = OwnerEpoch(1);
            let cap = (SECTOR_BYTES * 8) as u64;
            let vol_a = VolumeId::from_hex(VOL_A_ID)?;
            let vol_b = VolumeId::from_hex(VOL_B_ID)?;
            block_admin.create(vol_a, epoch, cap)?;
            block_admin.grant(vol_a, epoch, vol_a_attachment)?;
            block_router.write_and_flush(
                Access {
                    volume: vol_a,
                    shard: block_shard,
                    owner_epoch: epoch,
                    attachment: vol_a_attachment,
                },
                0,
                &vec![0x5c; SECTOR_BYTES],
            )?;
            let shard = block_router.shard_for_volume(vol_a)?;
            flush_approval_checkpoint(shard.runtime())?;
            block_admin.create(vol_b, epoch, cap)?;
            block_admin.grant(
                vol_b,
                epoch,
                Attachment {
                    generation: 1,
                    writer: [0xbb; 16],
                },
            )?;
            Ok(())
        })
        .await
        .map_err(|_| Error::backend_message("block volume seed worker failed"))??;

        let ppool = cluster.direct_peer_pool(PeerRole::Console, "owners-seed")?;
        let plat = contracts::table::PlatformTableClient::from_unified(std::sync::Arc::new(
            ppool
                .table_client(cluster.agent.rpc_addr(), Duration::from_secs(10))?
                .with_platform(),
        ));
        let owners_tid = plat.ensure_table(&console_owners_spec())?;
        for (id, own) in [(VOL_A_ID, "tenant-a"), (VOL_B_ID, "tenant-b")] {
            let meta_bytes = format!(
                r#"{{"namespace":"{own}","tier":"nvme","storage_class":"gamja-nvme","owner":"{own}"}}"#
            )
            .into_bytes();
            let mut item = Item::new();
            item.insert("resource_kind".into(), AttributeValue::S("volume".into()));
            item.insert("resource_id".into(), AttributeValue::S(id.to_owned()));
            item.insert("val".into(), AttributeValue::B(meta_bytes));
            plat.tables().put_item(&PutItemReq {
                table_id: owners_tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })?;
        }

        Ok(Self {
            cluster,
            admin,
            user,
            origin,
            idp,
            iss,
            adm,
            a,
            b,
            bucket_a_dataset: DatasetId(bucket_a.dataset),
            share_a_dataset: DatasetId(share_a.dataset),
            vol_a_attachment,
        })
    }

    async fn shutdown(self) -> Result<()> {
        self.idp.shutdown().await;
        let _ = self.user.shutdown().await;
        let _ = self.admin.shutdown().await;
        self.cluster.shutdown().await;
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_direct_health_anon_guards_and_telemetry_snapshot() -> Result<()> {
    let h = DirectRealHarness::start(
        "agent-direct-1",
        "pw-direct-123",
        Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        false,
    )
    .await?;
    let maddr = h.admin.metrics_addr().unwrap();
    assert!(http_get_raw(maddr, "/livez")?.0 == 200 && http_get_raw(maddr, "/readyz")?.0 == 200);

    for (path, expected) in [
        ("/console/assets/console.js", 200_u16),
        ("/console/assets/console.css", 200),
        ("/console/api/cluster/snapshot", 401),
        ("/console/api/autopilot/status", 401),
        ("/console/api/hooks", 401),
        ("/console/api/ops/telemetry", 401),
        ("/console/api/ops/erasure", 401),
    ] {
        let resp = h
            .edge_client
            .send(
                HttpRequest::get(format!("https://{}{path}", h.admin.http_addr()))
                    .header("x-forwarded-proto", "https")
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status.as_u16(), expected, "{path}");
    }

    let adm = ConsoleSession::login_local(
        h.edge_client.clone(),
        h.admin.http_addr(),
        &h.origin,
        "pw-direct-123",
    )
    .await?
    .with_user_addr(h.user.http_addr());
    let snap = adm.get_ok("/console/api/snapshot").await?;
    let cl = adm.get_ok("/console/api/cluster/snapshot").await?;
    assert_eq!(snap["source"], "agent");
    assert!(
        !snap["devices"].as_array().unwrap().is_empty(),
        "real agent must report at least one storage device: {snap}"
    );
    assert_subset(
        &cl,
        &j(
            r#"{"mode":"direct","agents":[{"node_id":"agent-direct-1"}],"tables":[{"name":"docs-vec","sparse_indexes":[{"metric":"BM25"}],"multi_vector_indexes":[{"compression":"RaBitQ4"}]}]}"#,
        ),
    );
    assert!(
        cl["table_telemetry"].is_object(),
        "direct snapshot must expose real table_telemetry: {cl}"
    );
    // Telemetry bands assertion migrated from console_live_autopilot_proxy_admin_audit_telemetry_bands_and_outage.
    assert_eq!(cl["latency_histogram"].as_array().unwrap().len(), 64);
    for key in [
        "read_write_series",
        "qos_pipe",
        "micro_stores",
        "capacity_waterfall",
        "elastic_memory",
        "workload_mix",
    ] {
        assert!(!cl[key].is_null(), "missing telemetry band {key}");
    }
    run_cases(
        &adm,
        r#"
GET /console/api/user/catalog | 200 | - | {"buckets":["photos"]}
GET /console/api/ops/erasure | 503
GET /console/api/ops/telemetry?window=5m | 503
"#,
    )
    .await;
    h.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_direct_csrf_origin_guards_and_audited_admin_ops() -> Result<()> {
    let h = DirectRealHarness::start("agent-direct-1", "pw-direct-123", None, true).await?;
    let adm = ConsoleSession::login_local(
        h.edge_client.clone(),
        h.admin.http_addr(),
        &h.origin,
        "pw-direct-123",
    )
    .await?
    .with_user_addr(h.user.http_addr());

    let gc = r#"{"action":"gc_trigger","target_node_id":"agent-direct-1","mark_timeout_ms":5000,"dry_run":false}"#;
    let pb = format!(r#"{{"op":{gc}}}"#);
    for (p, o, c, b) in [
        (
            "/console/api/admin/ops/preview",
            None,
            adm.csrf(),
            pb.as_str(),
        ),
        (
            "/console/api/admin/ops/preview",
            Some(h.origin.as_str()),
            Some("bad"),
            pb.as_str(),
        ),
        (
            "/console/api/autopilot/ask",
            None,
            adm.csrf(),
            r#"{"question":"q"}"#,
        ),
        (
            "/console/api/autopilot/ask",
            Some(h.origin.as_str()),
            Some("bad"),
            r#"{"question":"q"}"#,
        ),
        (
            "/console/api/tables/docs-vec/hybrid-search",
            Some(h.origin.as_str()),
            None,
            r#"{"sparse_index":"bm25_body","text_query":"nvme"}"#,
        ),
    ] {
        assert_eq!(
            post_raw_admin(
                &h.edge_client,
                h.admin.http_addr(),
                adm.cookie().unwrap(),
                p,
                o,
                c,
                b,
            )
            .await,
            401,
            "{p}"
        );
    }

    let prev = adm
        .post_ok("/console/api/admin/ops/preview", &j(&pb))
        .await?;
    assert_subset(
        &prev,
        &j(r#"{"expected_confirmation":"agent-direct-1","ttl_seconds":60}"#),
    );
    let tok = prev["confirmation_token"].as_str().unwrap();
    run_cases(
        &adm,
        &format!(
            r#"
POST /console/api/admin/ops | 400 | {{"op":{gc},"confirmation_token":"{tok}","confirm_target":"wrong"}}
POST /console/api/admin/ops | 401 | {{"op":{gc},"confirmation_token":"v1.9999999999.bad.sig","confirm_target":"agent-direct-1"}}
"#
        ),
    )
    .await;

    let ghex = "44".repeat(16);
    for op in [
        gc.to_owned(),
        r#"{"action":"repl_reconcile","target_node_id":"agent-direct-1"}"#.into(),
        r#"{"action":"node_cordon","target_node_id":"agent-direct-1","reason":"maint"}"#.into(),
        r#"{"action":"node_uncordon","target_node_id":"agent-direct-1","reason":"done"}"#.into(),
        r#"{"action":"table_compact_vectors","table":"docs-vec","index_name":"emb_idx"}"#.into(),
        format!(
            r#"{{"action":"repl_promote","target_node_id":"agent-direct-1","group":"{ghex}","new_term":5,"min_required_order":0}}"#
        ),
        format!(
            r#"{{"action":"repl_step_down","target_node_id":"agent-direct-1","group":"{ghex}","expected_term":5}}"#
        ),
    ] {
        assert_eq!(exec_op(&adm, &op).await["ok"], true, "op failed: {op}");
    }

    // Confirm real AgentNode executed GC, promoted to term 5, and fenced on step_down.
    let agent_admin = h.agent.agent_admin();
    let (tel_fenced, tel_resumed) = tokio::task::spawn_blocking(move || -> Result<_> {
        let fenced = agent_admin.telemetry()?;
        assert!(fenced.status.replication.as_ref().unwrap().fenced);
        // Unfence local primary so Console's direct session store is readable for audit retrieval.
        let _ = agent_admin.promote_term(contracts::agent::PromoteTermRequest {
            group: ReplicaGroupId([0x44; 16]),
            new_term: AuthorityTerm(6),
            min_required_order: 0,
            peers: vec![],
            force_subquorum: false,
        })?;
        let resumed = agent_admin.telemetry()?;
        Ok((fenced, resumed))
    })
    .await
    .map_err(|_| Error::backend_message("telemetry worker failed"))??;
    assert!(tel_fenced.status.disk.gc_runs_total >= 1);
    assert_eq!(tel_fenced.status.node_state, NodeState::Fenced);
    assert_eq!(tel_fenced.status.last_term, AuthorityTerm(5));
    assert_eq!(tel_resumed.status.node_state, NodeState::Active);
    assert_eq!(tel_resumed.status.last_term, AuthorityTerm(6));

    let audit: AuditListReply = adm
        .get("/console/api/admin/audit?after_seq=0&limit=32")
        .await?
        .json()
        .unwrap();
    verify_audit_chain(&audit.entries, Some([0; 32]))?;
    assert_eq!(audit.head_seq, 7);
    assert_eq!(audit.entries[0].action, "gc_trigger");
    h.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_user_space_objects_files_registry_tables_and_volumes_isolation() -> Result<()> {
    let fx = RealTenantCluster::start("console-user-space-iso", 41).await?;

    run_cases(
        &fx.a,
        &format!(
            r#"
GET /console/api/user/endpoints | 200 | - | {{"s3":"https://s3.wave25.test"}}
GET /console/api/user/objects/summary?bucket=bucket-a | 200 | - | {{"soft_bytes":1000000}}
GET /console/api/user/objects/summary?bucket=bucket-b | 403
POST /console/api/user/objects/copy | 200 | {{"source_bucket":"bucket-a","source_key":"hello.txt","dest_bucket":"bucket-a","dest_key":"hello-copy.txt"}}
POST /console/api/user/files/rename | 400 | {{"share":"share-a","path":"notes/v1.txt","target":"../escape.txt"}}
POST /console/api/user/files/rename | 200 | {{"share":"share-a","path":"notes/v1.txt","target":"notes/v2.txt"}}
POST /console/api/user/registry/repositories | 403 | {{"repository":"team-a/app"}}
POST /console/api/user/registry/repositories | 403 | {{"repository":"team-b/app"}}
POST /console/api/user/tables | 200 | {{"name":"team_a_docs","partition_key":{{"name":"pk","kind":"S"}},"sort_key":{{"name":"sk","kind":"S"}},"vector_indexes":[{{"name":"emb_idx","vector_attr":"emb","dimension":4,"metric":"cosine","quantization":"f32"}}],"multi_vector_indexes":[{{"name":"mv_idx","attribute":"mv","dimensions":4,"metric":"cosine"}}]}}
POST /console/api/user/tables/team_a_docs/items/put | 200 | {{"item":{{"pk":{{"S":"doc-1"}},"sk":{{"S":"v1"}},"title":{{"S":"hello"}},"old":{{"BOOL":true}},"exact":{{"N":"9007199254740993.125"}},"blobs":{{"BS":["AQ=="]}},"emb":{{"V":[0.1,0.2,0.3,0.4]}}}}}}
POST /console/api/user/tables/team_a_docs/items/query | 200 | {{"mode":"get","pk":"doc-1","sk":"v1"}} | {{"count":1}}
POST /console/api/user/tables/team_a_docs/items/update | 200 | {{"key":{{"pk":{{"S":"doc-1"}},"sk":{{"S":"v1"}}}},"set":{{"title":{{"S":"u"}}}},"remove":["old"]}} | {{"attributes":{{"title":{{"S":"u"}},"exact":{{"N":"9007199254740993.125"}},"blobs":{{"BS":["AQ=="]}}}}}}
POST /console/api/user/tables/team_a_docs/hybrid-search | 200 | {{"dense_index":"emb_idx","dense_vector":[0.1,0.2,0.3,0.4],"top_k":5}}
POST /console/api/user/tables/team_a_docs/multivec-search | 200 | {{"index_name":"mv_idx","query_vectors":[[0.1,0.2,0.3,0.4]],"top_k":5}}
GET /console/api/user/volumes | 200 | - | {{"volumes":[{{"id":"{VOL_A_ID}","mount_state":"attached"}}]}}
GET /console/api/user/volumes/{VOL_B_ID}/snapshots | 403
"#
        ),
    )
    .await;

    // Read-only owner (`team-b` only has `volumes:Get` on VOL_B_ID) can view volumes/snapshots
    // but MUST be denied snapshot creation and restore.
    run_cases(
        &fx.b,
        &format!(
            r#"
GET /console/api/user/volumes | 200 | - | {{"volumes":[{{"id":"{VOL_B_ID}"}}]}}
GET /console/api/user/volumes/{VOL_B_ID}/snapshots | 200
POST /console/api/user/volumes/{VOL_B_ID}/snapshots | 403 | {{"name":"ro-denied"}}
POST /console/api/user/volumes/{VOL_B_ID}/snapshots/snap-1/restore | 403 | {{}}
"#
        ),
    )
    .await;

    // Verify real object copy and real file rename persisted on AgentNode.
    let (vc, vk) = ConsoleCluster::sign_leaf_bytes(
        &fx.cluster.ca,
        fx.cluster.next_serial(),
        PeerRole::Console,
        "e2e-verify",
    )?;
    let obj_cli = ObjectClient::with_tls(
        ClientConfig::mtls(fx.cluster.agent.rpc_addr()),
        1,
        fx.cluster.ca.cert_pem().as_bytes(),
        &vc,
        &vk,
    )?
    .with_scope("user")?;
    let files_cli = FilesClient::with_tls(
        ClientConfig::mtls(fx.cluster.agent.rpc_addr()),
        Some(fx.share_a_dataset),
        fx.cluster.ca.cert_pem().as_bytes(),
        &vc,
        &vk,
    )?;
    let notes = files_cli.lookup(1, "notes")?;
    assert!(
        obj_cli
            .head_object(fx.bucket_a_dataset, "hello-copy.txt")
            .is_ok()
            && files_cli.lookup(notes, "v2.txt").is_ok()
            && fx.a.get_ok("/console/api/user/tables").await?["tables"]
                .as_array()
                .unwrap()
                .len()
                == 1
            && fx.b.get_ok("/console/api/user/tables").await?["tables"]
                .as_array()
                .unwrap()
                .is_empty()
    );
    run_cases(
        &fx.b,
        r#"POST /console/api/user/tables/team_a_docs/items/query | 403 | {"mode":"scan","limit":10}"#,
    )
    .await;

    let sid =
        fx.a.post_ok(
            &format!("/console/api/user/volumes/{VOL_A_ID}/snapshots"),
            &json!({"name": "snap-1"}),
        )
        .await?["snap_id"]
            .as_str()
            .unwrap()
            .to_owned();
    // Overwrite sector 0 after the snapshot so COW restore genuinely rolls back a dirty sector.
    let block_router = fx.cluster.agent.block_router().unwrap();
    let att = fx.vol_a_attachment;
    tokio::task::spawn_blocking(move || -> Result<()> {
        let vol_a = VolumeId::from_hex(VOL_A_ID)?;
        block_router.write_and_flush(
            Access {
                volume: vol_a,
                shard: ShardId(0),
                owner_epoch: OwnerEpoch(1),
                attachment: att,
            },
            0,
            &vec![0x99; SECTOR_BYTES],
        )?;
        let shard = block_router.shard_for_volume(vol_a)?;
        flush_approval_checkpoint(shard.runtime())?;
        Ok(())
    })
    .await
    .map_err(|_| Error::backend_message("block overwrite worker failed"))??;
    // Live restore while volume is still Attached MUST fail closed with 409 Conflict.
    run_cases(
        &fx.a,
        &format!(
            r#"
POST /console/api/user/tables/team_a_docs/items/delete | 200 | {{"key":{{"pk":{{"S":"doc-1"}},"sk":{{"S":"v1"}}}}}}
POST /console/api/user/tables/team_a_docs/delete | 200 | {{}}
POST /console/api/user/volumes/{VOL_A_ID}/snapshots/{sid}/restore | 409 | {{}}
"#
        ),
    )
    .await;
    // Revoke attachment on the real AgentNode block store, then snapshot restore succeeds.
    let block_router = fx.cluster.agent.block_router().unwrap();
    let att = fx.vol_a_attachment;
    tokio::task::spawn_blocking(move || -> Result<()> {
        block_router.stripe_admin(ShardId(0)).revoke(
            VolumeId::from_hex(VOL_A_ID)?,
            OwnerEpoch(1),
            att,
        )
    })
    .await
    .map_err(|_| Error::backend_message("block revoke worker failed"))??;
    let restored =
        fx.a.post_ok(
            &format!("/console/api/user/volumes/{VOL_A_ID}/snapshots/{sid}/restore"),
            &json!({}),
        )
        .await?;
    assert_eq!(restored["ok"], true);
    assert_eq!(restored["restored_sectors"].as_u64(), Some(1));
    fx.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_branch_intake_denial_leaves_agent_members_untouched() -> Result<()> {
    let fx = RealTenantCluster::start("console-stack-intake", 42).await?;
    let req = CreateStackReq {
        name: "iam-stack-1".into(),
        as_of: AsOfPoint::Latest,
        creation_token: None,
        members: vec![
            MemberSpec::new(MemberService::S3, "bucket-a"),
            MemberSpec::new(MemberService::S3, "bucket-b"),
        ],
    };
    let body = serde_json::to_value(&req).unwrap();
    let path = "/console/api/user/stack-branches";

    let ppool = fx
        .cluster
        .direct_peer_pool(PeerRole::Console, "branch-inspect")?;
    let bcli = ppool.branch_client(fx.cluster.agent.rpc_addr(), Duration::from_secs(10))?;
    let list_member_branches = || -> Result<usize> {
        let BranchRpcResp::Branches(members) =
            bcli.call(&BranchRpcReq::ListBranches { scope: None })?
        else {
            panic!("expected member branches from live agent");
        };
        Ok(members.len())
    };

    let full = (0..16)
        .map(|i| format!("k{i}=v"))
        .collect::<Vec<_>>()
        .join("&");
    for suffix in [
        format!("?{full}&cursor=next"),
        format!("?{full}&prefix=restricted"),
        "?cursor=a&%63ursor=b".into(),
        "?limit=1&limit=2".into(),
        "/get?name=a&name=b".into(),
    ] {
        let response = fx.a.get(&format!("{path}{suffix}")).await?;
        assert_eq!(response.status, 400, "{suffix}");
        assert_eq!(list_member_branches()?, 0);
    }

    for (role, can_create, can_read_second, status, expected_members) in [
        ("stack-no-create", false, true, 403, 0_usize),
        ("stack-no-second-read", true, false, 403, 0),
        ("stack-full", true, true, 200, 2),
    ] {
        let mut grants = vec![json!({
            "Effect": "Allow", "Action": s3::GET_OBJECT, "Resource": "arn:gamja:s3:::bucket-a/*"
        })];
        if can_create {
            grants.push(json!({
                "Effect": "Allow", "Action": branch::LIST_BRANCHES, "Resource": stack_arn("", "root", "*")
            }));
            grants.push(json!({
                "Effect": "Allow", "Action": branch::CREATE_BRANCH, "Resource": stack_arn("", "root", "iam-*")
            }));
        }
        if can_read_second {
            grants.push(json!({
                "Effect": "Allow", "Action": s3::GET_OBJECT, "Resource": "arn:gamja:s3:::bucket-b/*"
            }));
        }
        let policy = json!({ "Version": "2012-10-17", "Statement": grants });
        run_cases(
            &fx.adm,
            &format!(
                "POST /auth/v1/authz/roles | 200 | {}",
                json!({
                    "namespace": "root",
                    "name": role,
                    "trust_policy_json": trust_oidc_tags_policy(),
                    "inline_policy_json": policy.to_string(),
                    "max_session_secs": 3600,
                    "enabled": true
                })
            ),
        )
        .await;
        let jwt = sign_tenant_jwt(&fx.iss, role, "root", "a");
        let session = login_web_identity_role(
            fx.admin.authority().unwrap(),
            fx.cluster.edge_client.clone(),
            (fx.admin.http_addr(), fx.user.http_addr()),
            &fx.origin,
            &format!("arn:gamja:iam::root:role/{role}"),
            &jwt,
            role,
        )
        .await;

        if !can_create {
            assert_eq!(session.get(path).await?.status, 403);
        }
        let response = session.post(path, &body).await?;
        assert_eq!(
            response.status,
            status,
            "{role}: {}",
            response.text().unwrap()
        );
        assert_eq!(list_member_branches()?, expected_members);

        if can_create && can_read_second {
            let created1: StackRef = response.json().unwrap();
            assert_eq!(created1.owner_principal, role);
            assert_eq!(
                created1
                    .members
                    .iter()
                    .map(|m| m.resource.as_str())
                    .collect::<Vec<_>>(),
                ["bucket-a", "bucket-b"]
            );

            // Create a second stack so real AgentNode GSI continuation emits a live cursor.
            let req2 = CreateStackReq {
                name: "iam-stack-2".into(),
                as_of: AsOfPoint::Latest,
                creation_token: None,
                members: vec![MemberSpec::new(MemberService::S3, "bucket-a")],
            };
            let created2: StackRef = session
                .post(path, &serde_json::to_value(&req2).unwrap())
                .await?
                .json()
                .unwrap();

            let url = format!("{path}?limit=1&prefix=iam-");
            let first = session.get(&url).await?;
            assert_eq!(first.status, 200, "{:?}", first.text());
            let page1: Page<StackRef> = first.json().unwrap();
            assert_eq!(page1.items.len(), 1);
            let token = page1.next_cursor.expect("live pagination cursor");
            for invalid in [
                format!("{url}&cursor=bad"),
                format!("{path}?limit=1&prefix=other&cursor={token}"),
            ] {
                assert_eq!(session.get(&invalid).await?.status, 400, "{invalid}");
            }
            let last = session.get(&format!("{url}&cursor={token}")).await?;
            assert_eq!(last.status, 200, "{:?}", last.text());
            let page2: Page<StackRef> = last.json().unwrap();
            assert_eq!(page2.items.len(), 1);
            assert!(page2.next_cursor.is_none());
            let mut names = vec![page1.items[0].name.clone(), page2.items[0].name.clone()];
            names.sort();
            assert_eq!(names, [created1.name, created2.name]);
        }
    }
    fx.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_table_branch_and_as_of_routing_isolates_from_main() -> Result<()> {
    let fx = RealTenantCluster::start("console-table-branch", 43).await?;

    // 1. Create a tenant table and seed an item on `main`.
    run_cases(
        &fx.a,
        r#"
POST /console/api/user/tables | 200 | {"name":"team_a_orders","partition_key":{"name":"pk","kind":"String"},"sort_key":{"name":"sk","kind":"String"}}
POST /console/api/user/tables/team_a_orders/items/put | 200 | {"item":{"pk":{"S":"o1"},"sk":{"S":"v1"},"status":{"S":"main-v1"}}}
"#,
    )
    .await;
    let as_of_ts = model::time::now_ms();
    let ms_router = fx.cluster.agent.microstore_router();
    tokio::task::spawn_blocking(move || -> Result<()> {
        for shard in ms_router.shards().iter() {
            let _ = shard.branch_store().record_timestamp(as_of_ts)?;
        }
        Ok(())
    })
    .await
    .map_err(|_| Error::backend_message("timestamp cut worker failed"))??;

    // 2. Writes with `as_of_ms` MUST fail closed without mutating `main`.
    for (path, body) in [
        (
            "/console/api/user/tables/team_a_orders/items/put",
            json!({"item":{"pk":{"S":"o1"},"sk":{"S":"v1"},"status":{"S":"mutated-hist"}},"as_of_ms":as_of_ts}),
        ),
        (
            "/console/api/user/tables/team_a_orders/items/update",
            json!({"key":{"pk":{"S":"o1"},"sk":{"S":"v1"}},"as_of_ms":as_of_ts,"set":{"status":{"S":"mutated-hist"}},"remove":[]}),
        ),
        (
            "/console/api/user/tables/team_a_orders/items/delete",
            json!({"key":{"pk":{"S":"o1"},"sk":{"S":"v1"}},"as_of_ms":as_of_ts}),
        ),
    ] {
        let resp = fx.a.post(path, &body).await?;
        assert_eq!(resp.status, 400, "{path} with as_of_ms must fail closed");
    }
    run_cases(
        &fx.a,
        r#"
POST /console/api/user/tables/team_a_orders/items/query | 200 | {"mode":"get","pk":"o1","sk":"v1"} | {"count":1,"items":[{"pk":{"S":"o1"},"sk":{"S":"v1"},"status":{"S":"main-v1"}}]}
"#,
    )
    .await;

    let root = "/console/api/user/stack-branches";
    let scope = json!({"name":"orders","members":[{"service":"table","resource":"team_a_orders"}]});
    let mut create = scope.clone();
    create["as_of"] = json!({"kind":"latest"});
    let stack = fx.a.post_ok(root, &create).await?;
    let branch_id = stack["members"][0]["branch_id"].as_str().unwrap();
    run_cases(
        &fx.a,
        &format!(
            r#"
POST /console/api/user/tables/team_a_orders/items/put | 200 | {{"item":{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"branch-v2"}}}},"branch_name":"{branch_id}"}}
POST /console/api/user/tables/team_a_orders/items/put | 200 | {{"item":{{"pk":{{"S":"o2"}},"sk":{{"S":"v1"}},"status":{{"S":"branch-only"}}}},"branch_name":"{branch_id}"}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"o1","sk":"v1"}} | {{"count":1,"items":[{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"main-v1"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"o2","sk":"v1"}} | {{"count":0,"items":[]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"o1","sk":"v1","branch_name":"{branch_id}"}} | {{"count":1,"items":[{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"branch-v2"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"o2","sk":"v1","branch_name":"{branch_id}"}} | {{"count":1,"items":[{{"pk":{{"S":"o2"}},"sk":{{"S":"v1"}},"status":{{"S":"branch-only"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/update | 200 | {{"key":{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}}}},"branch_name":"{branch_id}","set":{{"status":{{"S":"branch-v3"}}}},"remove":[]}} | {{"ok":true,"attributes":{{"status":{{"S":"branch-v3"}}}}}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"o1","sk":"v1"}} | {{"count":1,"items":[{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"main-v1"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"o1","sk":"v1","as_of_ms":{as_of_ts}}} | {{"count":1,"items":[{{"pk":{{"S":"o1"}},"sk":{{"S":"v1"}},"status":{{"S":"main-v1"}}}}]}}
POST /console/api/user/tables/team_a_orders/items/delete | 200 | {{"key":{{"pk":{{"S":"o2"}},"sk":{{"S":"v1"}}}},"branch_name":"{branch_id}"}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {{"mode":"get","pk":"o2","sk":"v1","branch_name":"{branch_id}"}} | {{"count":0,"items":[]}}
"#
        ),
    )
    .await;

    let browser_body = json!({"operation":"page","request":{"collection":{"id":"Items","name":"Items","kind":"items","container_id":"team_a_orders"},"limit":25}});
    let page =
        fx.a.send(
            Method::POST,
            "/console/api/user/tables/team_a_orders/items/query?browser=table",
            &[(BRANCH, branch_id)],
            Some(&browser_body),
        )
        .await?;
    assert_eq!(page.status, 200, "{:?}", page.text());
    let page: Value = page.json().unwrap();
    assert_eq!(page["rows"][0][2]["value"]["status"]["S"], "branch-v3");

    let wrong_op =
        fx.a.post(&format!("{root}/preview"), &json!({"PromoteBranch": scope}))
            .await?;
    assert_eq!(wrong_op.status, 400);

    let diff =
        fx.a.post_ok(
            &format!("{root}/diff"),
            &json!({"DiffBranch": [scope, {"member": 0, "detail": true, "limit": 8}]}),
        )
        .await?;
    assert_eq!(
        diff["details"][0]["branch"]["Table"]["status"]["S"],
        "branch-v3"
    );
    let preview =
        fx.a.post_ok(
            &format!("{root}/preview"),
            &json!({"PreviewBranch": [scope, "Promote"]}),
        )
        .await?;
    assert_eq!(preview["eligible"], true);

    // `x-gamja-branch` on an unsupported endpoint fails closed with 400 while the branch is active.
    let branch_on_list =
        fx.a.send(
            Method::GET,
            "/console/api/user/tables",
            &[(BRANCH, branch_id)],
            None,
        )
        .await?;
    assert_eq!(
        branch_on_list.status, 400,
        "branch on table list: /console/api/user/tables"
    );

    let promote =
        fx.a.post(&format!("{root}/promote"), &json!({"PromoteBranch": scope}))
            .await?;
    assert_eq!(promote.status, 200, "{:?}", promote.text());
    run_cases(
        &fx.a,
        r#"
POST /console/api/user/tables/team_a_orders/items/query | 200 | {"mode":"get","pk":"o1","sk":"v1"} | {"count":1,"items":[{"pk":{"S":"o1"},"sk":{"S":"v1"},"status":{"S":"branch-v3"}}]}
"#,
    )
    .await;

    // `x-gamja-branch` (retired after promote -> 404) and `x-gamja-as-of` headers fail closed.
    let ts_str = as_of_ts.to_string();
    let historical = (AS_OF, ts_str.as_str());
    let query = "/console/api/user/tables/team_a_orders/items/query";
    for (case, method, path, header, body, expected) in [
        (
            "retired branch after promote",
            Method::GET,
            "/console/api/user/tables",
            (BRANCH, branch_id),
            None,
            404,
        ),
        (
            "as-of on table list",
            Method::GET,
            "/console/api/user/tables",
            historical,
            None,
            400,
        ),
        (
            "as-of query",
            Method::POST,
            query,
            historical,
            Some(json!({"mode":"get","pk":"o1","sk":"v1"})),
            200,
        ),
        (
            "conflicting as-of",
            Method::POST,
            query,
            historical,
            Some(json!({"mode":"get","pk":"o1","sk":"v1","as_of_ms":9999})),
            400,
        ),
        (
            "as-of write",
            Method::POST,
            "/console/api/user/tables/team_a_orders/items/put",
            historical,
            Some(json!({"item":{"pk":"o3","sk":"v1","status":"blocked"}})),
            400,
        ),
        (
            "as-of catalog",
            Method::GET,
            "/console/api/user/catalog",
            historical,
            None,
            400,
        ),
    ] {
        let response = fx.a.send(method, path, &[header], body.as_ref()).await?;
        assert_eq!(response.status, expected, "{case}: {path}");
    }
    fx.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_route_requirements_enforce_iam_across_routes_and_tenant_tags() -> Result<()> {
    let fx = RealTenantCluster::start("console-route-iam", 44).await?;
    let trust = trust_oidc_tags_policy();
    let ops_only_pol = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["cluster:Snapshot", "cluster:ExternalAuthGet", "storage:TriggerGc"],
            "Resource": "*"
        }]
    })
    .to_string();
    let deny_all_pol = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "sts:GetCallerIdentity",
            "Resource": "*"
        }]
    })
    .to_string();
    run_cases(
        &fx.adm,
        &format!(
            r#"
POST /auth/v1/authz/roles | 200 | {}
POST /auth/v1/authz/roles | 200 | {}
"#,
            json!({
                "namespace": "root",
                "name": "ops-viewer",
                "trust_policy_json": trust,
                "inline_policy_json": ops_only_pol,
                "max_session_secs": 3600,
                "enabled": true
            }),
            json!({
                "namespace": "root",
                "name": "no-perms",
                "trust_policy_json": trust,
                "inline_policy_json": deny_all_pol,
                "max_session_secs": 3600,
                "enabled": true
            }),
        ),
    )
    .await;

    let authority = fx.admin.authority().unwrap();
    let addrs = (fx.admin.http_addr(), fx.user.http_addr());
    let ops_jwt = sign_tenant_jwt(&fx.iss, "ops-user", "root", "ops");
    let ops = login_web_identity_role(
        authority,
        fx.cluster.edge_client.clone(),
        addrs,
        &fx.origin,
        "arn:gamja:iam::root:role/ops-viewer",
        &ops_jwt,
        "ops-user",
    )
    .await;
    let empty_jwt = sign_tenant_jwt(&fx.iss, "empty-user", "root", "none");
    let empty = login_web_identity_role(
        authority,
        fx.cluster.edge_client.clone(),
        addrs,
        &fx.origin,
        "arn:gamja:iam::root:role/no-perms",
        &empty_jwt,
        "empty-user",
    )
    .await;

    run_cases(
        &ops,
        r#"
GET /console/api/snapshot | 200
GET /console/api/admin/auth/config | 200
POST /console/api/admin/ops/preview | 200 | {"op":{"action":"gc_trigger","target_node_id":"agent-1","mark_timeout_ms":5000,"dry_run":true}}
POST /console/api/admin/ops/preview | 403 | {"op":{"action":"node_cordon","target_node_id":"agent-1","reason":"maint"}}
GET /console/api/admin/audit | 403
GET /console/api/ops/telemetry | 403
GET /console/api/ops/doctor | 403
GET /console/api/admin/shield/status | 403
GET /console/api/hooks | 403
GET /console/api/admin/branches | 403
GET /console/api/admin/projections | 403
GET /console/api/admin/autorag | 403
GET /console/api/user/tables | 403
GET /console/api/user/volumes | 403
"#,
    )
    .await;

    run_cases(
        &empty,
        r#"
GET /console/api/snapshot | 403
GET /console/api/cluster/snapshot | 403
GET /console/api/admin/auth/config | 403
GET /console/api/admin/audit | 403
GET /console/api/ops/doctor | 403
GET /console/api/user/endpoints | 403
GET /console/api/user/tables | 403
GET /console/api/user/volumes | 403
GET /console/api/user/projections | 403
GET /console/api/user/stack-branches | 403
GET /console/api/user/autorag | 403
GET /console/api/user/objects/summary?bucket=bucket-a | 403
POST /console/api/user/tables | 403 | {"name":"team_a_blocked","partition_key":{"name":"pk","kind":"S"}}
"#,
    )
    .await;

    run_cases(
        &fx.a,
        &format!(
            r#"
GET /console/api/user/objects/summary?bucket=bucket-a | 200
GET /console/api/user/objects/summary?bucket=bucket-b | 403
POST /console/api/user/tables | 200 | {{"name":"team_a_wp3b","partition_key":{{"name":"pk","kind":"S"}}}}
POST /console/api/user/tables | 403 | {{"name":"team_b_wp3b","partition_key":{{"name":"pk","kind":"S"}}}}
GET /console/api/user/volumes/{VOL_A_ID}/snapshots | 200
GET /console/api/user/volumes/{VOL_B_ID}/snapshots | 403
POST /console/api/user/projections/create | 200 | {{"projection_id":"proj-wp3b-a","export_path":"/s3/wp3b-a","source":{{"kind":"s3_bucket","bucket":"bucket-a","prefix":""}}}}
POST /console/api/user/projections/create | 403 | {{"projection_id":"proj-wp3b-b","export_path":"/s3/wp3b-b","source":{{"kind":"s3_bucket","bucket":"bucket-b","prefix":""}}}}
POST /console/api/user/projections/proj-wp3b-a/delete | 200 | {{}}
POST /console/api/user/tables/team_a_wp3b/delete | 200 | {{}}
"#
        ),
    )
    .await;

    fx.shutdown().await
}
