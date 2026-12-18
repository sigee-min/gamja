//! Empty-store stack bootstrap & recovery contract tests (#2781).
//!
//! Boots real `gamja-controller`, `gamja-agent`, and `gamja-console-admin` on a
//! fresh store without pre-seeding `auth_policies`, `auth_resource_policies`, or
//! `shield_quarantine`.

use crate::console_e2e::ConsoleCluster;
use auth::{sigv4::sign_request, static_key::CreateStaticKeyRequest};
use contracts::{
    controller::PeerRole,
    headers::STACK_MUTATION,
    stack_rpc::{
        LeaseIntent, StackTarget,
        iam::{Observation, Observe},
        mutation::{Action, Kind, MutationContext},
    },
    table::{
        TableName,
        platform_specs::{
            auth_policies_spec, auth_resource_policies_spec, auth_sessions_spec,
            shield_quarantine_spec, stack_registry_spec,
        },
    },
};
use model::{Error, Result};
use serde_json::{Value, json};
use stack::engine::StackStatePort;
use stack_client::StackRegistryClient;
use std::time::Duration;
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, http_client::HttpRequest,
    public_client::credentials::Credentials,
};

fn table_present(agent: &gamja_agent::AgentNode, name: &str) -> Result<bool> {
    let router = agent
        .table_router()
        .expect("agent exposes table_router in test-support");
    match router.get_table_schema_by_name(&TableName::parse(name)?) {
        Ok(_) => Ok(true),
        Err(Error::NotFound) => Ok(false),
        Err(err) => Err(err),
    }
}

const TEST_REGION: &str = "us-east-1";

fn send_signed_console_request(
    method: http::Method,
    addr: std::net::SocketAddr,
    path: &str,
    origin: Option<&str>,
    stack_header: &str,
    body: bytes::Bytes,
    creds: &Credentials,
) -> Result<HttpRequest> {
    let host = addr.to_string();
    let mut signed = http::Request::builder()
        .method(method.clone())
        .uri(path)
        .header("host", &host)
        .header(STACK_MUTATION, stack_header);
    if let Some(origin) = origin {
        signed = signed.header("origin", origin);
    }
    let mut signed = signed.body(body.clone()).unwrap();
    sign_request(
        &mut signed,
        creds,
        TEST_REGION,
        "iam",
        model::time::now_secs(),
    )?;

    let url = format!("https://{addr}{path}");
    let mut req = match method {
        http::Method::GET => HttpRequest::get(url),
        http::Method::POST => HttpRequest::post(url),
        other => panic!("unsupported method {other}"),
    };
    for (name, value) in signed.headers() {
        let key = name.as_str();
        if key.eq_ignore_ascii_case("host") {
            continue;
        }
        req = req
            .header(key, value.to_str().unwrap())
            .map_err(Error::backend)?;
    }
    req = req
        .header("x-forwarded-proto", "https")
        .map_err(Error::backend)?;
    if !body.is_empty() {
        req = req
            .header("content-type", "application/json")
            .map_err(Error::backend)?
            .body(body.to_vec());
    }
    Ok(req)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_store_stack_bootstrap_enables_first_bound_observe_and_apply() -> Result<()> {
    let cluster = ConsoleCluster::start("stack-bootstrap-empty", 71)?;
    // 0. Before Console boots, all five platform tables are absent on the empty store.
    for spec in [
        auth_sessions_spec(),
        auth_policies_spec(),
        auth_resource_policies_spec(),
        shield_quarantine_spec(),
        stack_registry_spec(),
    ] {
        assert!(!table_present(&cluster.agent, &spec.name)?);
    }

    let (admin, origin) = cluster
        .start_admin(
            "console-admin-bootstrap",
            "Bootstrap-Admin-Pass-1234!",
            None,
            |_| {},
        )
        .await?;
    let authority = admin.authority().expect("admin authority").clone();

    // 1. After Console Authority boots on the empty store, shield_quarantine and
    //    stack_registry are still absent (Console only has read access to
    //    shield_quarantine).
    assert!(table_present(&cluster.agent, &auth_sessions_spec().name)?);
    assert!(!table_present(
        &cluster.agent,
        &shield_quarantine_spec().name
    )?);
    assert!(!table_present(&cluster.agent, &stack_registry_spec().name)?);

    // Creating a root static key does not create shield_quarantine.
    let key = authority
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: "stack-bootstrap-key".into(),
            description: "empty-store bootstrap test".into(),
            namespace: None,
            role_arn: None,
            policy_json: Some(
                json!({
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                })
                .to_string(),
            ),
            expires_at: None,
        })
        .await?;
    let creds = Credentials {
        access_key_id: key.access_key,
        secret_access_key: key.secret_access_key,
        session_token: None,
        expires_at: None,
    };
    assert!(!table_present(
        &cluster.agent,
        &shield_quarantine_spec().name
    )?);

    // 2. Acquire the first stack lease through the production agent registry path.
    let (cli_cert, cli_key) = ConsoleCluster::sign_leaf_bytes(
        &cluster.ca,
        cluster.next_serial(),
        PeerRole::CliAdmin,
        "cli-admin-1",
    )?;
    let pool = AgentPool::direct(
        AgentEndpoint::direct(cluster.agent.rpc_addr()),
        AgentPoolConfig::mtls(cluster.ca.cert_pem().as_bytes(), &cli_cert, &cli_key)?,
    )?;
    let registry = StackRegistryClient::new(pool, vec![]);
    let target = StackTarget::new("root", "app", "main");

    // Pre-bootstrap read-only list/get must not create stack_registry or shield_quarantine.
    assert!(
        registry
            .list("root", String::new(), None)
            .await
            .map_err(|e| Error::backend_message(format!("list failed: {e:?}")))?
            .0
            .is_empty()
    );
    assert_eq!(
        registry
            .get(&target)
            .await
            .map_err(|e| Error::backend_message(format!("get failed: {e:?}")))?
            .1
            .generation,
        0
    );
    assert!(!table_present(
        &cluster.agent,
        &shield_quarantine_spec().name
    )?);
    assert!(!table_present(&cluster.agent, &stack_registry_spec().name)?);

    // Pre-existing policy data and epoch must be preserved across first stack bootstrap.
    let pre_epoch = authority.authz_store().epoch()?;
    let lease = registry
        .acquire_lease(
            &target,
            "bootstrap-holder",
            LeaseIntent::Apply,
            Duration::from_secs(60),
        )
        .await
        .map_err(|e| Error::backend_message(format!("acquire_lease failed: {e:?}")))?;
    assert_eq!(authority.authz_store().epoch()?, pre_epoch);
    assert!(table_present(
        &cluster.agent,
        &shield_quarantine_spec().name
    )?);
    assert!(table_present(&cluster.agent, &stack_registry_spec().name)?);

    // Derive the principal-bound public lease token just like stack-client.
    let region = "us-east-1";
    let session = authority
        .signing_session(&creds.access_key_id)
        .await?
        .expect("static key signing session");
    let principal = session.authz_principal().expect("authz principal");
    let mut public_lease = lease.clone();
    public_lease.token = contracts::stack_rpc::publication::Publication {
        session: contracts::stack_rpc::publication::SigningSession::verified(&creds.access_key_id)?,
        account: principal.namespace(),
        arn: principal.arn(),
        userid: principal.userid(),
        region,
        target: &target,
        destroy: false,
    }
    .issue(&lease, &lease.token)?;

    // 3. First bound SigV4 observation of an absent policy must reach ordinary
    //    absence (HTTP 200 + null), never HTTP 429 / FeatureNotActive.
    let observe = Observe {
        target: target.clone(),
        lease: public_lease.clone(),
        kind: Kind::IamPolicy,
        name: "app-read".into(),
    };
    let obs_req = send_signed_console_request(
        http::Method::GET,
        admin.http_addr(),
        "/auth/v1/authz/policies/root/app-read",
        None,
        &observe.encode()?,
        bytes::Bytes::new(),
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
        "first bound observe failed with status {} body={:?}",
        obs_resp.status,
        obs_resp.text()
    );
    let observed: Option<Observation<Value>> =
        serde_json::from_slice(&obs_resp.body).expect("parse observation");
    assert!(observed.is_none(), "expected ordinary absence for app-read");

    // 4. First bound SigV4 apply (Create IamPolicy) must succeed through the
    //    production bootstrap path.
    let body = bytes::Bytes::from_static(
        br#"{"name":"app-read","namespace":"root","policy_json":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}}"#,
    );
    let mutation = MutationContext {
        target: target.clone(),
        lease: public_lease.clone(),
        kind: Kind::IamPolicy,
        logical: "app-read".into(),
        name: "app-read".into(),
        action: Action::Create,
        expected_revision: None,
        operation_id: "11".repeat(32),
        dependencies: Default::default(),
        payload: model::ChunkId::from_bytes(&body).0,
    };
    let apply_req = send_signed_console_request(
        http::Method::POST,
        admin.http_addr(),
        "/auth/v1/authz/policies",
        Some(&origin),
        &mutation.encode(&body)?,
        body,
        &creds,
    )?;
    let apply_resp = cluster
        .edge_client
        .send(apply_req)
        .await
        .map_err(Error::backend)?;
    assert!(
        apply_resp.status.is_success(),
        "first bound apply failed with status {} body={:?}",
        apply_resp.status,
        apply_resp.text()
    );

    // Subsequent observation sees the created policy.
    let obs2_req = send_signed_console_request(
        http::Method::GET,
        admin.http_addr(),
        "/auth/v1/authz/policies/root/app-read",
        None,
        &observe.encode()?,
        bytes::Bytes::new(),
        &creds,
    )?;
    let obs2_resp = cluster
        .edge_client
        .send(obs2_req)
        .await
        .map_err(Error::backend)?;
    assert_eq!(obs2_resp.status, 200);
    let observed2: Option<Observation<Value>> =
        serde_json::from_slice(&obs2_resp.body).expect("parse post-apply observation");
    assert!(observed2.is_some(), "expected created policy observation");

    admin.shutdown().await?;
    cluster.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn established_store_missing_guard_table_denies_without_recreating() -> Result<()> {
    let cluster = ConsoleCluster::start("stack-bootstrap-recovery", 72)?;
    let (admin, origin) = cluster
        .start_admin(
            "console-admin-recovery",
            "Recovery-Admin-Pass-1234!",
            None,
            |_| {},
        )
        .await?;
    let authority = admin.authority().expect("admin authority").clone();
    let key = authority
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: "stack-recovery-key".into(),
            description: "recovery missing-table test".into(),
            namespace: None,
            role_arn: None,
            policy_json: Some(
                json!({
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                })
                .to_string(),
            ),
            expires_at: None,
        })
        .await?;
    let creds = Credentials {
        access_key_id: key.access_key,
        secret_access_key: key.secret_access_key,
        session_token: None,
        expires_at: None,
    };

    let (cli_cert, cli_key) = ConsoleCluster::sign_leaf_bytes(
        &cluster.ca,
        cluster.next_serial(),
        PeerRole::CliAdmin,
        "cli-admin-recovery",
    )?;
    let pool = AgentPool::direct(
        AgentEndpoint::direct(cluster.agent.rpc_addr()),
        AgentPoolConfig::mtls(cluster.ca.cert_pem().as_bytes(), &cli_cert, &cli_key)?,
    )?;
    let registry = StackRegistryClient::new(pool, vec![]);
    let target = StackTarget::new("root", "app", "main");
    let lease = registry
        .acquire_lease(
            &target,
            "recovery-holder",
            LeaseIntent::Apply,
            Duration::from_secs(60),
        )
        .await
        .map_err(|e| Error::backend_message(format!("acquire_lease failed: {e:?}")))?;

    let region = "us-east-1";
    let session = authority
        .signing_session(&creds.access_key_id)
        .await?
        .expect("static key signing session");
    let principal = session.authz_principal().expect("authz principal");
    let mut public_lease = lease.clone();
    public_lease.token = contracts::stack_rpc::publication::Publication {
        session: contracts::stack_rpc::publication::SigningSession::verified(&creds.access_key_id)?,
        account: principal.namespace(),
        arn: principal.arn(),
        userid: principal.userid(),
        region,
        target: &target,
        destroy: false,
    }
    .issue(&lease, &lease.token)?;

    // Drop shield_quarantine on the established store to simulate an unavailable
    // authorization guard table during recovery.
    let router = cluster
        .agent
        .table_router()
        .expect("agent exposes table_router in test-support");
    let quarantine_schema =
        router.get_table_schema_by_name(&TableName::parse(&shield_quarantine_spec().name)?)?;
    let router_c = router.clone();
    tokio::task::spawn_blocking(move || router_c.delete_table(quarantine_schema.id))
        .await
        .expect("join delete_table")?;
    assert!(!table_present(
        &cluster.agent,
        &shield_quarantine_spec().name
    )?);

    // Bound SigV4 observation and apply must deny before effects and must NOT recreate
    // the missing guard table.
    let observe = Observe {
        target: target.clone(),
        lease: public_lease.clone(),
        kind: Kind::IamPolicy,
        name: "app-read".into(),
    };
    let obs_req = send_signed_console_request(
        http::Method::GET,
        admin.http_addr(),
        "/auth/v1/authz/policies/root/app-read",
        None,
        &observe.encode()?,
        bytes::Bytes::new(),
        &creds,
    )?;
    let obs_resp = cluster
        .edge_client
        .send(obs_req)
        .await
        .map_err(Error::backend)?;
    assert_eq!(obs_resp.status, 429);
    assert!(!table_present(
        &cluster.agent,
        &shield_quarantine_spec().name
    )?);

    let body = bytes::Bytes::from_static(
        br#"{"name":"app-read","namespace":"root","policy_json":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}}"#,
    );
    let mutation = MutationContext {
        target: target.clone(),
        lease: public_lease,
        kind: Kind::IamPolicy,
        logical: "app-read".into(),
        name: "app-read".into(),
        action: Action::Create,
        expected_revision: None,
        operation_id: "22".repeat(32),
        dependencies: Default::default(),
        payload: model::ChunkId::from_bytes(&body).0,
    };
    let apply_req = send_signed_console_request(
        http::Method::POST,
        admin.http_addr(),
        "/auth/v1/authz/policies",
        Some(&origin),
        &mutation.encode(&body)?,
        body,
        &creds,
    )?;
    let apply_resp = cluster
        .edge_client
        .send(apply_req)
        .await
        .map_err(Error::backend)?;
    assert_eq!(apply_resp.status, 429);
    assert!(!table_present(
        &cluster.agent,
        &shield_quarantine_spec().name
    )?);
    // Even after deleting shield_quarantine, the policy row was not written and
    // shield_quarantine was never recreated.
    assert!(
        authority
            .authz_store()
            .get_policy("root", "app-read")?
            .is_none(),
        "denied apply must produce no side effects"
    );

    admin.shutdown().await?;
    cluster.shutdown().await;
    Ok(())
}

struct LeaseFence {
    target: StackTarget,
    lease: contracts::stack_rpc::Lease,
}

#[async_trait::async_trait]
impl stack::engine::MutationFence for LeaseFence {
    fn target(&self) -> &StackTarget {
        &self.target
    }
    fn lease(&self) -> contracts::stack_rpc::Lease {
        self.lease.clone()
    }
    async fn checkpoint(&self) -> std::result::Result<(), stack::engine::StateError> {
        Ok(())
    }
}

async fn derive_public_lease(
    authority: &auth::Authority,
    lease: &contracts::stack_rpc::Lease,
    target: &StackTarget,
    creds: &Credentials,
) -> Result<contracts::stack_rpc::Lease> {
    let session = authority
        .signing_session(&creds.access_key_id)
        .await?
        .expect("static key signing session");
    let principal = session.authz_principal().expect("authz principal");
    let mut public_lease = lease.clone();
    public_lease.token = contracts::stack_rpc::publication::Publication {
        session: contracts::stack_rpc::publication::SigningSession::verified(&creds.access_key_id)?,
        account: principal.namespace(),
        arn: principal.arn(),
        userid: principal.userid(),
        region: TEST_REGION,
        target,
        destroy: false,
    }
    .issue(lease, &lease.token)?;
    Ok(public_lease)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_origin_stack_iam_mutations_and_security_invariants() -> Result<()> {
    use crate::console_e2e::ConsoleSession;
    use crate::stack_support::StaticCreds;
    use http_body_util::{BodyExt, Full};
    use hyper::{body::Incoming, service::service_fn};
    use hyper_util::rt::TokioIo;
    use stack::{
        engine::{DependencyBinding, Digest, Live, ResourceAddr, ResourceKind, Review},
        lower::{MainTarget, lower},
        spec::{StackSpec, validate},
    };
    use stack_client::DriverSet;
    use std::sync::Arc;
    use transport::{
        http_client::{HttpClient, HttpClientConfig},
        public_client::PublicClient,
    };

    const ADMIN_ORIGIN: &str = "https://admin.split.example.test";
    const ADMIN_PW: &str = "Split-Origin-Admin-1234!";

    let cluster = ConsoleCluster::start("stack-split-origin", 73)?;
    let (admin, _) = cluster
        .start_admin("console-admin-split", ADMIN_PW, None, |cfg| {
            cfg.public_origin = ADMIN_ORIGIN.into();
        })
        .await?;
    let authority = admin.authority().expect("admin authority").clone();
    let admin_addr = admin.http_addr();

    let allow_key = authority
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: "stack-split-allow".into(),
            description: "split origin allow key".into(),
            namespace: None,
            role_arn: None,
            policy_json: Some(
                json!({
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                })
                .to_string(),
            ),
            expires_at: None,
        })
        .await?;
    let creds = Credentials {
        access_key_id: allow_key.access_key,
        secret_access_key: allow_key.secret_access_key,
        session_token: None,
        expires_at: None,
    };
    let deny_key = authority
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: "stack-split-deny".into(),
            description: "split origin deny key".into(),
            namespace: None,
            role_arn: None,
            policy_json: Some(
                json!({
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Deny", "Action": "iam:CreatePolicy", "Resource": "*"}]
                })
                .to_string(),
            ),
            expires_at: None,
        })
        .await?;
    let deny_creds = Credentials {
        access_key_id: deny_key.access_key,
        secret_access_key: deny_key.secret_access_key,
        session_token: None,
        expires_at: None,
    };

    let (cli_cert, cli_key) = ConsoleCluster::sign_leaf_bytes(
        &cluster.ca,
        cluster.next_serial(),
        PeerRole::CliAdmin,
        "cli-admin-split",
    )?;
    let pool = AgentPool::direct(
        AgentEndpoint::direct(cluster.agent.rpc_addr()),
        AgentPoolConfig::mtls(cluster.ca.cert_pem().as_bytes(), &cli_cert, &cli_key)?,
    )?;
    let registry = StackRegistryClient::new(pool, vec![]);
    let target = StackTarget::new("root", "split-app", "main");
    let lease = registry
        .acquire_lease(
            &target,
            "split-holder",
            LeaseIntent::Apply,
            Duration::from_secs(60),
        )
        .await
        .map_err(|e| Error::backend_message(format!("acquire_lease failed: {e:?}")))?;

    let public_lease = derive_public_lease(&authority, &lease, &target, &creds).await?;
    let deny_lease = derive_public_lease(&authority, &lease, &target, &deny_creds).await?;

    // Loopback data/edge proxy with a distinct origin from ADMIN_ORIGIN that records
    // whether Origin appeared on the wire and forwards requests over Edge mTLS.
    let wire_origins: Arc<parking_lot::Mutex<Vec<(String, String, bool)>>> =
        Arc::new(parking_lot::Mutex::new(Vec::new()));
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let proxy_origin = format!("http://{}", proxy_listener.local_addr()?);
    let edge_fwd = cluster.edge_client.clone();
    let seen_wire = wire_origins.clone();
    let proxy_task = tokio::spawn(async move {
        loop {
            let (socket, _) = streaming::net::accept_resilient(&proxy_listener).await;
            let edge_fwd = edge_fwd.clone();
            let seen_wire = seen_wire.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<Incoming>| {
                    let edge_fwd = edge_fwd.clone();
                    let seen_wire = seen_wire.clone();
                    async move {
                        let (parts, body) = req.into_parts();
                        let path = parts
                            .uri
                            .path_and_query()
                            .map_or("/", |pq| pq.as_str())
                            .to_owned();
                        let has_origin = parts.headers.contains_key(http::header::ORIGIN);
                        seen_wire
                            .lock()
                            .push((parts.method.to_string(), path.clone(), has_origin));
                        let body_bytes = body.collect().await.unwrap().to_bytes();
                        let mut fwd =
                            HttpRequest::new(parts.method, format!("https://{admin_addr}{path}"));
                        for (name, value) in &parts.headers {
                            if matches!(
                                name.as_str(),
                                "connection" | "content-length" | "transfer-encoding"
                            ) {
                                continue;
                            }
                            fwd = fwd.header(name.as_str(), value.to_str().unwrap()).unwrap();
                        }
                        fwd = fwd.header("x-forwarded-proto", "https").unwrap();
                        if !body_bytes.is_empty() {
                            fwd = fwd.body(body_bytes.to_vec());
                        }
                        let resp = edge_fwd.send(fwd).await.unwrap();
                        let mut out = http::Response::builder().status(resp.status);
                        for (k, v) in &resp.headers {
                            out = out.header(k.as_str(), v);
                        }
                        Ok::<_, std::convert::Infallible>(out.body(Full::new(resp.body)).unwrap())
                    }
                });
                let _ = transport::http_server::hardened_http1_builder()
                    .serve_connection(TokioIo::new(socket), svc)
                    .await;
            });
        }
    });

    // 1. Exercise the real signed stack-client driver for IamPolicy and IamRole across
    //    distinct data (proxy_origin) and admin (ADMIN_ORIGIN) origins.
    let api = Arc::new(
        PublicClient::new(
            &proxy_origin,
            TEST_REGION,
            Arc::new(StaticCreds(creds.clone())),
            Arc::new(auth::sigv4::SigV4Signer),
            HttpClient::new(HttpClientConfig::default()).map_err(Error::backend)?,
        )
        .map_err(Error::backend)?,
    );
    let drivers = DriverSet::standard(api);
    let spec: StackSpec = serde_json::from_value(json!({
        "apiVersion": "stack.gamja.io/v1alpha1",
        "name": "split-app",
        "iam": {
            "policies": {
                "reader": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]
                }
            },
            "roles": {
                "worker": {
                    "policies": ["reader"],
                    "trust": {
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [{
                                "Effect": "Allow",
                                "Principal": "*",
                                "Action": "sts:AssumeRoleWithWebIdentity"
                            }]
                        }
                    }
                }
            }
        }
    }))
    .unwrap();
    let graph = lower(
        &validate(&spec).unwrap(),
        &MainTarget {
            account: "root",
            region: TEST_REGION,
        },
    )
    .unwrap();
    let fence = LeaseFence {
        target: target.clone(),
        lease: public_lease.clone(),
    };

    let policy_node = graph
        .node(&ResourceAddr::new(ResourceKind::IamPolicy, "reader"))
        .unwrap();
    let policy_driver = drivers.get(ResourceKind::IamPolicy).unwrap();
    let policy_id = policy_driver
        .create(policy_node, &[], &Digest("33".repeat(32)), &fence)
        .await
        .map_err(|e| Error::backend_message(format!("driver policy create failed: {e:?}")))?;
    let mut review = Review {
        fence: Some(&fence),
        ..Default::default()
    };
    assert!(matches!(
        policy_driver
            .describe(policy_node, Some(&policy_id), &mut review)
            .await
            .map_err(|e| Error::backend_message(format!("driver policy describe failed: {e:?}")))?,
        Live::Present { .. }
    ));

    let role_node = graph
        .node(&ResourceAddr::new(ResourceKind::IamRole, "worker"))
        .unwrap();
    let role_driver = drivers.get(ResourceKind::IamRole).unwrap();
    let role_id = role_driver
        .create(
            role_node,
            &[DependencyBinding {
                addr: policy_node.addr.clone(),
                id: policy_id,
            }],
            &Digest("44".repeat(32)),
            &fence,
        )
        .await
        .map_err(|e| Error::backend_message(format!("driver role create failed: {e:?}")))?;
    let mut role_review = Review {
        fence: Some(&fence),
        ..Default::default()
    };
    assert!(matches!(
        role_driver
            .describe(role_node, Some(&role_id), &mut role_review)
            .await
            .map_err(|e| Error::backend_message(format!("driver role describe failed: {e:?}")))?,
        Live::Present { .. }
    ));

    let wire = wire_origins.lock().clone();
    assert!(
        wire.iter()
            .any(|(m, p, _)| m == "POST" && p == "/auth/v1/authz/policies")
            && wire
                .iter()
                .any(|(m, p, _)| m == "POST" && p == "/auth/v1/authz/roles"),
        "expected policy and role POSTs on the wire, saw {wire:?}"
    );
    assert!(
        wire.iter().all(|(_, _, has_origin)| !has_origin),
        "stack IAM driver must not synthesize Origin on the wire: {wire:?}"
    );

    // Helper to send a signed stack IAM policy mutation with arbitrary headers/overrides.
    let send_raw_stack = |name: &str,
                          extra_headers: &[(&str, &str)],
                          sign_creds: &Credentials,
                          ctx_lease: &contracts::stack_rpc::Lease,
                          tamper_sig: bool,
                          tamper_body: bool,
                          ctx_name_override: Option<&str>| {
        let body = bytes::Bytes::from(
            json!({
                "name": name,
                "namespace": "root",
                "policy_json": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]
                }
            })
            .to_string(),
        );
        let mutation = MutationContext {
            target: target.clone(),
            lease: ctx_lease.clone(),
            kind: Kind::IamPolicy,
            logical: ctx_name_override.unwrap_or(name).into(),
            name: ctx_name_override.unwrap_or(name).into(),
            action: Action::Create,
            expected_revision: None,
            operation_id: model::hex::encode(&model::ChunkId::from_bytes(name.as_bytes()).0),
            dependencies: Default::default(),
            payload: model::ChunkId::from_bytes(&body).0,
        };
        let host = admin_addr.to_string();
        let mut signed = http::Request::builder()
            .method(http::Method::POST)
            .uri("/auth/v1/authz/policies")
            .header("host", &host)
            .header(STACK_MUTATION, mutation.encode(&body).unwrap());
        for (k, v) in extra_headers {
            signed = signed.header(*k, *v);
        }
        let mut signed = signed.body(body.clone()).unwrap();
        sign_request(
            &mut signed,
            sign_creds,
            TEST_REGION,
            "iam",
            model::time::now_secs(),
        )
        .unwrap();
        if tamper_sig {
            let mut authz = signed.headers()[http::header::AUTHORIZATION]
                .to_str()
                .unwrap()
                .to_owned();
            let last = authz.pop().unwrap();
            authz.push(if last == '0' { '1' } else { '0' });
            signed
                .headers_mut()
                .insert(http::header::AUTHORIZATION, authz.parse().unwrap());
        }
        let wire_body = if tamper_body {
            bytes::Bytes::from(
                json!({
                    "name": name,
                    "namespace": "root",
                    "policy_json": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                    }
                })
                .to_string(),
            )
        } else {
            body
        };
        let mut req = HttpRequest::post(format!("https://{admin_addr}/auth/v1/authz/policies"));
        for (k, v) in signed.headers() {
            if k.as_str().eq_ignore_ascii_case("host") {
                continue;
            }
            req.headers.append(k.clone(), v.clone());
        }
        req.header("x-forwarded-proto", "https")
            .unwrap()
            .header("content-type", "application/json")
            .unwrap()
            .body(wire_body.to_vec())
    };

    // 2. A single matching admin Origin still succeeds.
    let match_resp = cluster
        .edge_client
        .send(send_raw_stack(
            "matching-origin",
            &[("origin", ADMIN_ORIGIN)],
            &creds,
            &public_lease,
            false,
            false,
            None,
        ))
        .await
        .map_err(Error::backend)?;
    assert_eq!(
        match_resp.status,
        200,
        "matching admin Origin must succeed: {:?}",
        match_resp.text()
    );
    assert!(
        authority
            .authz_store()
            .get_policy("root", "matching-origin")?
            .is_some()
    );

    // 3. GET observe behavior is unchanged (absent Origin and mismatched Origin on GET).
    for obs_origin in [None, Some(proxy_origin.as_str())] {
        let obs = Observe {
            target: target.clone(),
            lease: public_lease.clone(),
            kind: Kind::IamPolicy,
            name: "matching-origin".into(),
        };
        let obs_req = send_signed_console_request(
            http::Method::GET,
            admin_addr,
            "/auth/v1/authz/policies/root/matching-origin",
            obs_origin,
            &obs.encode()?,
            bytes::Bytes::new(),
            &creds,
        )?;
        let obs_resp = cluster
            .edge_client
            .send(obs_req)
            .await
            .map_err(Error::backend)?;
        assert_eq!(
            obs_resp.status, 200,
            "GET observe with origin={obs_origin:?}"
        );
        let observed: Option<Observation<Value>> = serde_json::from_slice(&obs_resp.body).unwrap();
        assert!(observed.is_some());
    }

    // 4. Security invariants: every invalid/disallowed variant must be rejected without publication.
    let gate_reject_cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("reject-bad-origin", vec![("origin", &proxy_origin)]),
        (
            "reject-dup-origin",
            vec![("origin", ADMIN_ORIGIN), ("origin", ADMIN_ORIGIN)],
        ),
        ("reject-null-origin", vec![("origin", "null")]),
        (
            "reject-cookie",
            vec![("cookie", "gamja_console_session=fake")],
        ),
        ("reject-csrf", vec![("x-csrf-token", "fake-csrf")]),
    ];
    for (name, extra) in gate_reject_cases {
        let resp = cluster
            .edge_client
            .send(send_raw_stack(
                name,
                &extra,
                &creds,
                &public_lease,
                false,
                false,
                None,
            ))
            .await
            .map_err(Error::backend)?;
        assert_eq!(
            resp.status,
            403,
            "{name}: expected 403 from stack_gate, got {} body={:?}",
            resp.status,
            resp.text()
        );
        assert_eq!(resp.text().as_deref(), Ok("invalid stack request"));
        assert!(
            authority.authz_store().get_policy("root", name)?.is_none(),
            "{name}: rejected mutation must not publish"
        );
    }

    let auth_reject_cases = [
        ("reject-bad-sig", &creds, &public_lease, true, false, None),
        ("reject-bad-body", &creds, &public_lease, false, true, None),
        (
            "reject-bad-stack-bind",
            &creds,
            &public_lease,
            false,
            false,
            Some("other-policy"),
        ),
        (
            "reject-denied-iam",
            &deny_creds,
            &deny_lease,
            false,
            false,
            None,
        ),
    ];
    for (name, c, l, bad_sig, bad_body, ctx_override) in auth_reject_cases {
        let resp = cluster
            .edge_client
            .send(send_raw_stack(
                name,
                &[],
                c,
                l,
                bad_sig,
                bad_body,
                ctx_override,
            ))
            .await
            .map_err(Error::backend)?;
        assert!(
            matches!(resp.status.as_u16(), 400 | 401 | 403),
            "{name}: expected 400/401/403, got {} body={:?}",
            resp.status,
            resp.text()
        );
        assert!(
            authority.authz_store().get_policy("root", name)?.is_none(),
            "{name}: rejected mutation must not publish"
        );
    }

    // 5. Ordinary browser mutation without Origin must still be rejected by CSRF guard.
    let session = ConsoleSession::login_local(
        cluster.edge_client.clone(),
        admin_addr,
        ADMIN_ORIGIN,
        ADMIN_PW,
    )
    .await?;
    let browser_no_origin = HttpRequest::post(format!(
        "https://{admin_addr}/auth/v1/authz/policies"
    ))
    .header("x-forwarded-proto", "https")
    .unwrap()
    .header("cookie", session.cookie().unwrap())
    .unwrap()
    .header("x-csrf-token", session.csrf().unwrap())
    .unwrap()
    .header("content-type", "application/json")
    .unwrap()
    .body(
        json!({
            "name": "browser-no-origin",
            "namespace": "root",
            "policy_json": {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]
            }
        })
        .to_string(),
    );
    let browser_resp = cluster
        .edge_client
        .send(browser_no_origin)
        .await
        .map_err(Error::backend)?;
    assert_eq!(
        browser_resp.status,
        401,
        "browser mutation without Origin must still fail CSRF: {:?}",
        browser_resp.text()
    );
    assert!(
        authority
            .authz_store()
            .get_policy("root", "browser-no-origin")?
            .is_none(),
        "rejected browser mutation must not publish"
    );

    proxy_task.abort();
    admin.shutdown().await?;
    cluster.shutdown().await;
    Ok(())
}
