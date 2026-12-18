//! Empty-store `_gamja.idp.directory` bootstrap contract tests (#2855).
//!
//! Proves that `gamja-id` initializes the empty `_gamja.idp.directory` lookup index
//! during blocking bootstrap before serving bound workload requests, without repairing
//! malformed/partial/nonempty-unindexed state or publishing the service on table errors.

use crate::{
    cluster::{free_port, sign_and_write_leaf},
    console_e2e::ConsoleCluster,
};
use auth::{
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
    sigv4::sign_request,
    test_support::MockOidcIdp,
};
use contracts::{
    controller::PeerRole,
    headers::STACK_MUTATION,
    ops::{ExternalAuthRuntimeConfig, WorkloadOidcIssuerConfig, auth::OperatorBinding},
    stack_rpc::{
        LeaseIntent, StackTarget,
        iam::{Observation, Observe},
        mutation::{DIRECTORY_CONTROL, DIRECTORY_READY, DIRECTORY_REVISION, Kind},
    },
    table::{
        AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, Item, KeyScalar,
        PartitionDirectoryPort, PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp,
        QueryReq, QueryResp, ReturnValues, ScanReq, TableId, TableKey, TableMetricsSnapshot,
        TableName, TablePort, TableScanPort, TransactWriteReq, TransactWriteResp, UpdateItemReq,
        UpdateItemResp, platform_specs::idp_directory_spec,
    },
    test_support::MemTable,
};
use gamja_id::{
    IdVaultNode, NodePhase,
    config::{BootstrapSettings, IdVaultAppConfig},
};
use gateway_kit::http::test_support::{ClusterTestPki, cluster_peer_http_client};
use model::{Error, Result, time::now_secs};
use serde_json::{Value, json};
use stack::engine::StackStatePort;
use stack_client::StackRegistryClient;
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices,
    bootstrap::write_pki_files_atomic, http_client::HttpRequest, probe_loopback,
    public_client::credentials::Credentials, start_multiplex_tls,
};

const TEST_REGION: &str = "us-east-1";
const OPERATOR_SA: &str = "gamja-stack";

fn id_vault_cluster_cfg(seed: &str, pki_dir: &Path, node_id: &str) -> IdVaultAppConfig {
    let bind: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().expect("bind");
    let metrics: SocketAddr = format!("127.0.0.1:{}", free_port())
        .parse()
        .expect("metrics");
    IdVaultAppConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind: Some(metrics),
            bootstrap: Some(BootstrapSettings {
                controller_seeds: vec![seed.to_owned()],
                pki_dir: Some(pki_dir.to_path_buf()),
                node_id: Some(node_id.to_owned()),
                ..BootstrapSettings::default()
            }),
            ..gateway_kit::BaseConfig::with_bind(bind)
        },
        issuer: "https://id.gamja.test".to_owned(),
        region: TEST_REGION.to_owned(),
        auto_unseal_key: Some("22".repeat(32)),
        allow_loopback_webhooks: true,
        ..IdVaultAppConfig::default()
    }
}

fn id_vault_direct_cfg(agent_addr: SocketAddr, tls_dir: &Path) -> IdVaultAppConfig {
    IdVaultAppConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            bootstrap: Some(BootstrapSettings {
                agent_addr: Some(agent_addr.to_string()),
                tls_dir: Some(tls_dir.to_path_buf()),
                ..BootstrapSettings::default()
            }),
            ..gateway_kit::BaseConfig::with_bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        },
        issuer: "https://id.gamja.test".to_owned(),
        region: TEST_REGION.to_owned(),
        auto_unseal_key: Some("22".repeat(32)),
        allow_loopback_webhooks: true,
        ..IdVaultAppConfig::default()
    }
}

async fn wait_phase(node: &IdVaultNode, expected: NodePhase, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline && node.phase() != expected {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        node.phase(),
        expected,
        "gamja-id did not reach {expected:?} within {timeout:?}"
    );
}

fn xml_child_text(root: &xmltree::Element, path: &[&str]) -> String {
    let mut cur = root;
    for tag in path {
        cur = cur
            .get_child(*tag)
            .unwrap_or_else(|| panic!("missing XML element <{tag}>"));
    }
    cur.get_text().expect("XML element text").into_owned()
}

fn send_signed_observe_request(
    addr: SocketAddr,
    path: &str,
    stack_header: &str,
    creds: &Credentials,
) -> Result<HttpRequest> {
    let host = addr.to_string();
    let mut signed = http::Request::builder()
        .method(http::Method::GET)
        .uri(path)
        .header("host", &host)
        .header(STACK_MUTATION, stack_header)
        .body(bytes::Bytes::new())
        .unwrap();
    sign_request(&mut signed, creds, TEST_REGION, "iam", now_secs())?;

    let mut req = HttpRequest::get(format!("https://{addr}{path}"));
    for (name, value) in signed.headers() {
        if name.as_str().eq_ignore_ascii_case("host") {
            continue;
        }
        req = req
            .header(name.as_str(), value.to_str().unwrap())
            .map_err(Error::backend)?;
    }
    req.header("x-forwarded-proto", "https")
        .map_err(Error::backend)
}

fn read_control_item(table: &dyn TablePort, table_id: TableId, sk: &str) -> Result<Option<Item>> {
    Ok(table
        .get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(DIRECTORY_CONTROL.into()),
                sk: Some(KeyScalar::String(sk.into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?
        .item)
}

fn put_raw_item(table: &dyn TablePort, table_id: TableId, item: Item) -> Result<()> {
    table.put_item(&PutItemReq {
        table_id,
        item,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    Ok(())
}

/// A `TablePort` wrapper that injects errors on `_gamja.idp.directory` operations while
/// `fail` is set, leaving table schema/platform ensure unaffected.
struct FaultyDirectoryTable {
    inner: Arc<MemTable>,
    fail: Arc<AtomicBool>,
}

fn dir_table_name() -> TableName {
    TableName::parse(&idp_directory_spec().name).expect("valid idp_directory table name")
}

impl FaultyDirectoryTable {
    fn maybe_fail(&self, table_id: TableId) -> Result<()> {
        if self.fail.load(Ordering::Acquire)
            && self
                .inner
                .get_table_schema_by_name(&dir_table_name())
                .is_ok_and(|s| s.id == table_id)
        {
            return Err(Error::backend_message(
                "injected idp_directory table failure",
            ));
        }
        Ok(())
    }
}

impl TablePort for FaultyDirectoryTable {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.maybe_fail(req.table_id)?;
        self.inner.put_item(req)
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.maybe_fail(req.table_id)?;
        self.inner.get_item(req)
    }
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.maybe_fail(req.table_id)?;
        self.inner.update_item(req)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.maybe_fail(req.table_id)?;
        self.inner.delete_item(req)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.maybe_fail(req.table_id)?;
        self.inner.query(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.inner.batch_get(req)
    }
    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.inner.batch_write(req)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        for item in &req.items {
            let tid = match item.as_ref() {
                contracts::table::TransactWriteAction::Put { table_id, .. }
                | contracts::table::TransactWriteAction::Update { table_id, .. }
                | contracts::table::TransactWriteAction::Delete { table_id, .. }
                | contracts::table::TransactWriteAction::ConditionCheck { table_id, .. } => {
                    *table_id
                }
            };
            self.maybe_fail(tid)?;
        }
        self.inner.transact_write(req)
    }
    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.inner.prepare_transact_item(req)
    }
    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.inner.commit_transact(req)
    }
    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.inner.abort_transact(req)
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.maybe_fail(table_id)?;
        self.inner.table_metrics(table_id)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fresh_boot_initializes_empty_idp_directory_for_bound_workload_policy_read() -> Result<()> {
    let cluster = ConsoleCluster::start("idp-dir-fresh-boot", 77)?;
    let router = cluster
        .agent
        .table_router()
        .expect("agent exposes table_router in test-support");

    // 0. Fresh store: `_gamja.idp.directory` does not exist yet.
    assert!(matches!(
        router.get_table_schema_by_name(&dir_table_name()),
        Err(Error::NotFound)
    ));

    // 1. Start real `gamja-id` (`IdVaultNode`) and `gamja-console-admin` on the fresh store.
    //    NO test-side initialization of `_gamja.idp.directory` (`ensure_scim_lookup_index_ready`
    //    is never called by this test) and NO directory mutation occurs before the policy read.
    let id_pki = cluster.dir.path().join("id-vault-pki");
    sign_and_write_leaf(
        &cluster.ca,
        &id_pki,
        cluster.next_serial(),
        PeerRole::IdVault,
        "id-vault-1",
    )?;
    let id_node = IdVaultNode::start(id_vault_cluster_cfg(
        &cluster.ctrl_seed,
        &id_pki,
        "id-vault-1",
    ))
    .await?;
    wait_phase(&id_node, NodePhase::Ready, Duration::from_secs(30)).await;

    let (admin, _origin) = cluster
        .start_admin(
            "console-admin-idp",
            "Bootstrap-Admin-Pass-1234!",
            None,
            |_| {},
        )
        .await?;
    let authority = admin.authority().expect("admin authority").clone();

    // 2. Configure a local Ed25519 workload OIDC issuer, bound operator role, and an allowed
    //    existing IAM policy in namespace `acme` (still zero mutations to `_gamja.idp.directory`).
    let idp = MockOidcIdp::builder()
        .ed25519([0x42u8; 32], "k8s-key-1")
        .audience("gamja-sts")
        .jwks_path("/openid/v1/jwks")
        .start()
        .await;
    let issuer = idp.issuer.clone();
    let signing_key = idp.signing_key();

    authority
        .replace_admin_issuers(
            vec![WorkloadOidcIssuerConfig {
                name: "cluster".into(),
                issuer_url: issuer.clone(),
                enabled: true,
                audiences: vec!["gamja-sts".into()],
                allowed_algorithms: vec!["EdDSA".into()],
                operator_bindings: vec![OperatorBinding {
                    cluster_uid: "cluster-a".into(),
                    namespace: "tenant-a".into(),
                    service_account: OPERATOR_SA.into(),
                    audience: "gamja-sts".into(),
                    account: "acme".into(),
                    role_arn: "arn:gamja:iam::acme:role/TenantARole".into(),
                }],
                ..Default::default()
            }],
            || async {
                let mut runtime = ExternalAuthRuntimeConfig::default();
                runtime.config.revision = u64::MAX;
                Ok(runtime)
            },
        )
        .await?;

    let root = ActorAuthority::root();
    authority.authz_store().upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "acme".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    authority.authz_store().upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "acme".into(),
            name: "existing-policy".into(),
            description: Some("pre-existing allowed policy".into()),
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": ["s3:GetObject"],
                    "Resource": "*"
                }]
            })
            .to_string(),
        },
    )?;
    authority.authz_store().upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "acme".into(),
            name: "operator-read".into(),
            description: None,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": ["iam:GetPolicy", "stack:*"],
                    "Resource": "*"
                }]
            })
            .to_string(),
        },
    )?;
    authority.authz_store().upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "acme".into(),
            name: "TenantARole".into(),
            description: None,
            trust_policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "sts:AssumeRoleWithWebIdentity",
                    "Condition": {
                        "StringEquals": {
                            "gamja:sub": format!("system:serviceaccount:tenant-a:{OPERATOR_SA}")
                        }
                    }
                }]
            })
            .to_string(),
            attached_policies: vec!["operator-read".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    authority.sync_authz_epoch()?;

    // 3. Exchange a real EdDSA workload JWT at `IdVaultNode` via `AssumeRoleWithWebIdentity`.
    let now = now_secs();
    let jwt = signing_key.sign(&json!({
        "iss": issuer,
        "sub": format!("system:serviceaccount:tenant-a:{OPERATOR_SA}"),
        "aud": "gamja-sts",
        "kubernetes.io": {
            "namespace": "tenant-a",
            "serviceaccount": { "name": OPERATOR_SA }
        },
        "iat": now - 5,
        "exp": now + 600,
    }));
    let sts_body = format!(
        "Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn={}&RoleSessionName=preview-op&WebIdentityToken={}",
        url::form_urlencoded::byte_serialize(b"arn:gamja:iam::acme:role/TenantARole")
            .collect::<String>(),
        url::form_urlencoded::byte_serialize(jwt.as_bytes()).collect::<String>(),
    );
    let sts_req = HttpRequest::post(format!("https://{}/", id_node.http_addr()))
        .header("content-type", "application/x-www-form-urlencoded")
        .map_err(Error::backend)?
        .header("x-forwarded-proto", "https")
        .map_err(Error::backend)?
        .body(sts_body.into_bytes());
    let sts_resp = cluster
        .edge_client
        .send(sts_req)
        .await
        .map_err(Error::backend)?;
    assert_eq!(
        sts_resp.status,
        200,
        "STS AssumeRoleWithWebIdentity failed: status={} body={:?}",
        sts_resp.status,
        sts_resp.text()
    );
    let xml = xmltree::Element::parse(&sts_resp.body[..]).expect("parse STS XML");
    let creds_el = xml
        .get_child("AssumeRoleWithWebIdentityResult")
        .and_then(|r| r.get_child("Credentials"))
        .expect("STS Credentials element");
    let creds = Credentials {
        access_key_id: xml_child_text(creds_el, &["AccessKeyId"]),
        secret_access_key: xml_child_text(creds_el, &["SecretAccessKey"]).into(),
        session_token: Some(xml_child_text(creds_el, &["SessionToken"]).into()),
        expires_at: None,
    };
    assert!(creds.access_key_id.starts_with("ASIA"));

    // 4. Acquire a stack lease and derive the principal-bound public lease token.
    let (cli_cert, cli_key) = ConsoleCluster::sign_leaf_bytes(
        &cluster.ca,
        cluster.next_serial(),
        PeerRole::CliAdmin,
        "cli-admin-idp",
    )?;
    let pool = AgentPool::direct(
        AgentEndpoint::direct(cluster.agent.rpc_addr()),
        AgentPoolConfig::mtls(cluster.ca.cert_pem().as_bytes(), &cli_cert, &cli_key)?,
    )?;
    let registry = StackRegistryClient::new(pool, vec![]);
    let target = StackTarget::new("acme", "preview", "main");
    let lease = registry
        .acquire_lease(
            &target,
            "preview-operator",
            LeaseIntent::Apply,
            Duration::from_secs(60),
        )
        .await
        .map_err(|e| Error::backend_message(format!("acquire_lease failed: {e:?}")))?;

    let session = authority
        .signing_session(&creds.access_key_id)
        .await?
        .expect("STS signing session");
    let principal = session.authz_principal().expect("authz principal");
    let mut public_lease = lease.clone();
    public_lease.token = contracts::stack_rpc::publication::Publication {
        session: contracts::stack_rpc::publication::SigningSession::verified(&creds.access_key_id)?,
        account: principal.namespace(),
        arn: principal.arn(),
        userid: principal.userid(),
        region: TEST_REGION,
        target: &target,
        destroy: false,
    }
    .issue(&lease, &lease.token)?;

    // 5. Read the allowed existing IAM policy with the bound workload session BEFORE any
    //    directory mutation. Must return 200 OK with the policy document (not 401).
    let observe = Observe {
        target: target.clone(),
        lease: public_lease.clone(),
        kind: Kind::IamPolicy,
        name: "existing-policy".into(),
    };
    let obs_req = send_signed_observe_request(
        admin.http_addr(),
        "/auth/v1/authz/policies/acme/existing-policy",
        &observe.encode()?,
        &creds,
    )?;
    let obs_resp = cluster
        .edge_client
        .send(obs_req)
        .await
        .map_err(Error::backend)?;
    assert_eq!(
        obs_resp.status,
        200,
        "bound workload IAM policy GET failed with status {} body={:?}",
        obs_resp.status,
        obs_resp.text()
    );
    let observed: Option<Observation<Value>> =
        serde_json::from_slice(&obs_resp.body).expect("parse observation");
    let observed = observed.expect("existing policy must be observed");
    assert_eq!(observed.document["name"], "existing-policy");
    assert_eq!(observed.document["namespace"], "acme");

    // 6. Invalid evidence must still be rejected:
    //    (a) Tampered workload lease evidence is rejected with 401.
    let mut bad_observe = observe.clone();
    bad_observe.lease.token = "tampered-lease-token".into();
    let bad_lease_req = send_signed_observe_request(
        admin.http_addr(),
        "/auth/v1/authz/policies/acme/existing-policy",
        &bad_observe.encode()?,
        &creds,
    )?;
    let bad_lease_resp = cluster
        .edge_client
        .send(bad_lease_req)
        .await
        .map_err(Error::backend)?;
    assert_eq!(
        bad_lease_resp.status,
        401,
        "tampered lease evidence must be rejected with 401, got {} body={:?}",
        bad_lease_resp.status,
        bad_lease_resp.text()
    );

    //    (b) Corrupting `DIRECTORY_READY` to an invalid version fails closed with 503
    //        (proving no read-time repair or fallback).
    let dir_tid = router.get_table_schema_by_name(&dir_table_name())?.id;
    let router_corrupt = router.clone();
    tokio::task::spawn_blocking(move || {
        put_raw_item(
            router_corrupt.as_ref(),
            dir_tid,
            BTreeMap::from([
                ("pk".into(), AttributeValue::S(DIRECTORY_CONTROL.into())),
                ("sk".into(), AttributeValue::S(DIRECTORY_READY.into())),
                ("v".into(), AttributeValue::S("0".into())),
            ]),
        )
    })
    .await
    .expect("corrupt directory ready")?;
    let bad_evidence_req = send_signed_observe_request(
        admin.http_addr(),
        "/auth/v1/authz/policies/acme/existing-policy",
        &observe.encode()?,
        &creds,
    )?;
    let bad_evidence_resp = cluster
        .edge_client
        .send(bad_evidence_req)
        .await
        .map_err(Error::backend)?;
    assert_eq!(
        bad_evidence_resp.status,
        503,
        "corrupt DIRECTORY_READY evidence must fail closed with 503, got {} body={:?}",
        bad_evidence_resp.status,
        bad_evidence_resp.text()
    );

    id_node.shutdown().await?;
    admin.shutdown().await?;
    tokio::task::spawn_blocking(move || drop(cluster))
        .await
        .expect("teardown");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_id_vault_initializers_converge_and_restart_preserves_rows_and_revision()
-> Result<()> {
    let mem = Arc::new(MemTable::default());
    let svcs = MultiplexServices::new().with_table(
        TableServices::new(mem.clone())
            .with_directory(mem.clone())
            .with_platform_ensure(mem.clone()),
    );
    let pki = ClusterTestPki::new();
    let dir = tempfile::tempdir().map_err(Error::backend)?;
    let ca = pki.ca_pem().as_bytes();
    let (srv_cert, srv_key) = pki.leaf(PeerRole::Agent, "agent-1");
    let (id1_cert, id1_key) = pki.leaf(PeerRole::IdVault, "id-vault-1");
    let (id2_cert, id2_key) = pki.leaf(PeerRole::IdVault, "id-vault-2");
    let id1_tls = dir.path().join("id1-tls");
    let id2_tls = dir.path().join("id2-tls");
    write_pki_files_atomic(&id1_tls, ca, id1_cert.as_bytes(), id1_key.as_bytes())?;
    write_pki_files_atomic(&id2_tls, ca, id2_cert.as_bytes(), id2_key.as_bytes())?;

    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        svcs,
        srv_cert.as_bytes(),
        srv_key.as_bytes(),
        ca,
    )?;

    // Start two `IdVaultNode` instances concurrently against the same fresh empty store.
    let (n1, n2) = tokio::try_join!(
        IdVaultNode::start(id_vault_direct_cfg(agent.address(), &id1_tls)),
        IdVaultNode::start(id_vault_direct_cfg(agent.address(), &id2_tls)),
    )?;
    tokio::join!(
        wait_phase(&n1, NodePhase::Ready, Duration::from_secs(20)),
        wait_phase(&n2, NodePhase::Ready, Duration::from_secs(20)),
    );

    let dir_tid = mem.get_table_schema_by_name(&dir_table_name())?.id;
    let ready = read_control_item(mem.as_ref(), dir_tid, DIRECTORY_READY)?
        .expect("DIRECTORY_READY must exist after boot");
    assert_eq!(ready.get("v"), Some(&AttributeValue::S("1".into())));
    let revision_before = read_control_item(mem.as_ref(), dir_tid, DIRECTORY_REVISION)?
        .expect("DIRECTORY_REVISION must exist after boot");
    let rev_payload = revision_before
        .get("payload")
        .cloned()
        .expect("DIRECTORY_REVISION payload");

    // Persist a valid directory row before restart.
    let valid_row = BTreeMap::from([
        ("pk".into(), AttributeValue::S("TENANT#acme".into())),
        ("sk".into(), AttributeValue::S("META".into())),
        (
            "payload".into(),
            AttributeValue::S(r#"{"tenant":"acme"}"#.into()),
        ),
    ]);
    put_raw_item(mem.as_ref(), dir_tid, valid_row.clone())?;

    n1.shutdown().await?;
    n2.shutdown().await?;

    // Restart a fresh `IdVaultNode` against the same store.
    let n3 = IdVaultNode::start(id_vault_direct_cfg(agent.address(), &id1_tls)).await?;
    wait_phase(&n3, NodePhase::Ready, Duration::from_secs(20)).await;

    let revision_after = read_control_item(mem.as_ref(), dir_tid, DIRECTORY_REVISION)?
        .expect("DIRECTORY_REVISION must persist across restart");
    assert_eq!(
        revision_after.get("payload"),
        Some(&rev_payload),
        "restart must preserve existing DIRECTORY_REVISION"
    );
    let stored_row = mem
        .get_item(&GetItemReq {
            table_id: dir_tid,
            key: TableKey {
                pk: KeyScalar::String("TENANT#acme".into()),
                sk: Some(KeyScalar::String("META".into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?
        .item;
    assert_eq!(
        stored_row,
        Some(valid_row),
        "restart must preserve valid directory rows"
    );

    n3.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_partial_and_nonempty_unindexed_directory_blocks_readiness_untouched()
-> Result<()> {
    #[derive(Clone, Copy)]
    enum BadState {
        MalformedMarker,
        PartialReadyOnly,
        PartialRevisionOnly,
        NonemptyUnindexed,
    }

    for case in [
        BadState::MalformedMarker,
        BadState::PartialReadyOnly,
        BadState::PartialRevisionOnly,
        BadState::NonemptyUnindexed,
    ] {
        let mem = Arc::new(MemTable::default());
        let dir_tid =
            id_vault::tables::ensure_vault_tables(mem.as_ref(), mem.as_ref())?.idp_directory;

        let mut seeded: Vec<Item> = Vec::new();
        match case {
            BadState::MalformedMarker => {
                seeded.push(BTreeMap::from([
                    ("pk".into(), AttributeValue::S(DIRECTORY_CONTROL.into())),
                    ("sk".into(), AttributeValue::S(DIRECTORY_READY.into())),
                    ("v".into(), AttributeValue::S("corrupt".into())),
                ]));
                seeded.push(BTreeMap::from([
                    ("pk".into(), AttributeValue::S(DIRECTORY_CONTROL.into())),
                    ("sk".into(), AttributeValue::S(DIRECTORY_REVISION.into())),
                    ("payload".into(), AttributeValue::S("rev-before".into())),
                ]));
            }
            BadState::PartialReadyOnly => {
                seeded.push(BTreeMap::from([
                    ("pk".into(), AttributeValue::S(DIRECTORY_CONTROL.into())),
                    ("sk".into(), AttributeValue::S(DIRECTORY_READY.into())),
                    ("v".into(), AttributeValue::S("1".into())),
                ]));
            }
            BadState::PartialRevisionOnly => {
                seeded.push(BTreeMap::from([
                    ("pk".into(), AttributeValue::S(DIRECTORY_CONTROL.into())),
                    ("sk".into(), AttributeValue::S(DIRECTORY_REVISION.into())),
                    ("payload".into(), AttributeValue::S("rev-only".into())),
                ]));
            }
            BadState::NonemptyUnindexed => {
                seeded.push(BTreeMap::from([
                    ("pk".into(), AttributeValue::S("TENANT#legacy".into())),
                    ("sk".into(), AttributeValue::S("META".into())),
                    (
                        "payload".into(),
                        AttributeValue::S(r#"{"tenant":"legacy"}"#.into()),
                    ),
                ]));
            }
        }
        for item in &seeded {
            put_raw_item(mem.as_ref(), dir_tid, item.clone())?;
        }

        let svcs = MultiplexServices::new().with_table(
            TableServices::new(mem.clone())
                .with_directory(mem.clone())
                .with_platform_ensure(mem.clone()),
        );
        let pki = ClusterTestPki::new();
        let dir = tempfile::tempdir().map_err(Error::backend)?;
        let ca = pki.ca_pem().as_bytes();
        let (srv_cert, srv_key) = pki.leaf(PeerRole::Agent, "agent-1");
        let (id_cert, id_key) = pki.leaf(PeerRole::IdVault, "id-vault-1");
        let id_tls = dir.path().join("id-tls");
        write_pki_files_atomic(&id_tls, ca, id_cert.as_bytes(), id_key.as_bytes())?;

        let agent = start_multiplex_tls(
            ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            svcs,
            srv_cert.as_bytes(),
            srv_key.as_bytes(),
            ca,
        )?;
        let node = IdVaultNode::start(id_vault_direct_cfg(agent.address(), &id_tls)).await?;

        // Give the converge loop multiple retry cycles (initial backoff is 50ms -> 100ms -> 200ms).
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(
            node.phase(),
            NodePhase::Bootstrapping,
            "invalid directory state must block readiness"
        );
        assert!(
            probe_loopback(&format!(
                "http://{}/readyz",
                node.metrics_addr().expect("metrics")
            ))
            .is_err(),
            "/readyz must stay unhealthy when directory state is invalid"
        );

        // Verify the table contents are completely untouched (no repair, no new control rows).
        let after = mem
            .scan(&ScanReq {
                table_id: dir_tid,
                index_name: None,
                consistent_read: true,
                limit: 100,
                exclusive_start_key: None,
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                segment: 0,
                total_segments: 1,
            })?
            .items;
        assert_eq!(
            after.len(),
            seeded.len(),
            "invalid directory state must not be mutated or repaired"
        );
        for item in &seeded {
            assert!(
                after.contains(item),
                "seeded item must remain untouched: {item:?}"
            );
        }

        node.shutdown().await?;
        agent.shutdown()?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn injected_table_error_blocks_id_vault_service_publication() -> Result<()> {
    let mem = Arc::new(MemTable::default());
    let fail = Arc::new(AtomicBool::new(true));
    let faulty = Arc::new(FaultyDirectoryTable {
        inner: mem.clone(),
        fail: fail.clone(),
    });
    let svcs = MultiplexServices::new().with_table(
        TableServices::new(faulty)
            .with_directory(mem.clone())
            .with_platform_ensure(mem.clone()),
    );

    let pki = ClusterTestPki::new();
    let dir = tempfile::tempdir().map_err(Error::backend)?;
    let ca = pki.ca_pem().as_bytes();
    let (srv_cert, srv_key) = pki.leaf(PeerRole::Agent, "agent-1");
    let (id_cert, id_key) = pki.leaf(PeerRole::IdVault, "id-vault-1");
    let (edge_cert, edge_key) = pki.leaf(PeerRole::Edge, "edge-1");
    let id_tls = dir.path().join("id-tls");
    write_pki_files_atomic(&id_tls, ca, id_cert.as_bytes(), id_key.as_bytes())?;

    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        svcs,
        srv_cert.as_bytes(),
        srv_key.as_bytes(),
        ca,
    )?;
    let edge_client = cluster_peer_http_client(edge_cert.as_bytes(), edge_key.as_bytes(), ca);

    let node = IdVaultNode::start(id_vault_direct_cfg(agent.address(), &id_tls)).await?;
    tokio::time::sleep(Duration::from_millis(600)).await;

    // While `_gamja.idp.directory` fails, the service must NOT be published.
    assert_eq!(node.phase(), NodePhase::Bootstrapping);
    assert!(
        probe_loopback(&format!(
            "http://{}/readyz",
            node.metrics_addr().expect("metrics")
        ))
        .is_err(),
        "/readyz must fail while directory init errors"
    );
    let resp = edge_client
        .send(HttpRequest::get(format!(
            "https://{}/v1/sys/health",
            node.http_addr()
        )))
        .await
        .map_err(Error::backend)?;
    assert_eq!(
        resp.status,
        503,
        "unpublished service must return 503, got {} body={:?}",
        resp.status,
        resp.text()
    );

    // Clearing the injected fault lets the converge loop retry, initialize the index, and
    // publish the service cleanly.
    fail.store(false, Ordering::Release);
    wait_phase(&node, NodePhase::Ready, Duration::from_secs(20)).await;
    probe_loopback(&format!(
        "http://{}/readyz",
        node.metrics_addr().expect("metrics")
    ))?;

    let dir_tid = mem.get_table_schema_by_name(&dir_table_name())?.id;
    assert_eq!(
        read_control_item(mem.as_ref(), dir_tid, DIRECTORY_READY)?
            .and_then(|item| item.get("v").cloned()),
        Some(AttributeValue::S("1".into()))
    );

    node.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
