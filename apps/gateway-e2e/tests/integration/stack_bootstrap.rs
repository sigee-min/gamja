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
