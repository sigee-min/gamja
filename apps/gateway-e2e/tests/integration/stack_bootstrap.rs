//! Empty-store stack bootstrap & recovery contract tests (#2781).
//!
//! Boots real `gamja-controller`, `gamja-agent`, and `gamja-console-admin` on a
//! fresh store without pre-seeding `auth_policies`, `auth_resource_policies`, or
//! `shield_quarantine`.

use crate::{
    cluster::{direct_agent_pool, sign_leaf_bytes},
    common::auth_helpers::{bind_public_lease, mint_akia_creds_root, signed_stack_http_request},
    console_e2e::ConsoleCluster,
};
use contracts::{
    controller::PeerRole,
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
use gamja_gateway::nfs::{NfsGatewayConfig, NfsGatewayNode};
use gateway_kit::GatewayConfigSpec;
use model::{Error, Result};
use serde_json::Value;
use stack::engine::StackStatePort;
use stack_client::StackRegistryClient;
use std::time::Duration;
use transport::public_client::credentials::Credentials;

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
const ROOT_ALL_POLICY: &str =
    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_store_bootstrap_enables_bound_iam_and_a_missing_guard_table_denies() -> Result<()> {
    let compose = |key: &str| {
        include_str!("../../../../tools/deploy/docker/.env.example")
            .lines()
            .filter_map(|line| line.split_once('='))
            .find(|(name, _)| name.starts_with("GAMJA_NFS_") && *name == key)
            .map(|(_, value)| value.to_owned())
    };
    let cluster = ConsoleCluster::start_with_agent_config("stack-bootstrap-empty", 71, |cfg| {
        cfg.apply_env_with(compose).unwrap();
    })?;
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

    // The NFS root named by the Compose defaults opens now that the console has started.
    let mut nfs = NfsGatewayConfig::default();
    nfs.apply_env_with(compose)?;
    assert!(nfs.root_dataset.is_some());
    nfs.base.bind.set_port(0);
    nfs.base.metrics_bind = None;
    nfs.base.bootstrap = Some(transport::BootstrapSettings {
        controller_seeds: vec![cluster.ctrl_seed.clone()],
        pki_dir: Some(cluster.issue_pki_dir(PeerRole::GatewayNfs, "gw-nfs")?),
        node_id: Some("gw-nfs".into()),
        ..Default::default()
    });
    tokio::task::block_in_place(|| NfsGatewayNode::start(nfs, None)?.shutdown())?;

    // Creating a root static key does not create shield_quarantine.
    let creds = mint_akia_creds_root(&authority, "stack-bootstrap-key", ROOT_ALL_POLICY).await;
    assert!(!table_present(
        &cluster.agent,
        &shield_quarantine_spec().name
    )?);

    // 2. Acquire the first stack lease through the production agent registry path.
    let (cli_cert, cli_key) = sign_leaf_bytes(
        &cluster.ca,
        cluster.next_serial(),
        PeerRole::CliAdmin,
        "cli-admin-1",
    )?;
    let pool = direct_agent_pool(
        cluster.agent.rpc_addr(),
        cluster.ca.cert_pem().as_bytes(),
        &cli_cert,
        &cli_key,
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
    let public_lease = bind_public_lease(&authority, &creds, TEST_REGION, &target, &lease).await?;

    // 3. First bound SigV4 observation of an absent policy must reach ordinary
    //    absence (HTTP 200 + null), never HTTP 429 / FeatureNotActive.
    let obs_resp = send_observe_policy(
        &cluster,
        admin.http_addr(),
        &target,
        &public_lease,
        "app-read",
        &creds,
    )
    .await?;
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
    let apply_resp = send_create_policy(
        &cluster,
        admin.http_addr(),
        &origin,
        &target,
        &public_lease,
        ("app-read", "11".repeat(32)),
        &creds,
    )
    .await?;
    assert!(
        apply_resp.status.is_success(),
        "first bound apply failed with status {} body={:?}",
        apply_resp.status,
        apply_resp.text()
    );

    // Subsequent observation sees the created policy.
    let obs2_resp = send_observe_policy(
        &cluster,
        admin.http_addr(),
        &target,
        &public_lease,
        "app-read",
        &creds,
    )
    .await?;
    assert_eq!(obs2_resp.status, 200);
    let observed2: Option<Observation<Value>> =
        serde_json::from_slice(&obs2_resp.body).expect("parse post-apply observation");
    assert!(observed2.is_some(), "expected created policy observation");

    // 5. Drop shield_quarantine on the established store to simulate an unavailable
    //    authorization guard table. The console restarts, so it has never resolved the table.
    admin.shutdown().await?;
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

    let (admin, origin) = cluster
        .start_admin(
            "console-admin-recovery",
            "Bootstrap-Admin-Pass-1234!",
            None,
            |_| {},
        )
        .await?;
    let authority = admin.authority().expect("admin authority").clone();

    // Bound SigV4 observation and apply must deny before effects and must NOT recreate
    // the missing guard table.
    let obs_resp = send_observe_policy(
        &cluster,
        admin.http_addr(),
        &target,
        &public_lease,
        "app-read",
        &creds,
    )
    .await?;
    assert_eq!(obs_resp.status, 429);
    assert!(!table_present(
        &cluster.agent,
        &shield_quarantine_spec().name
    )?);

    let apply_resp = send_create_policy(
        &cluster,
        admin.http_addr(),
        &origin,
        &target,
        &public_lease,
        ("app-denied", "22".repeat(32)),
        &creds,
    )
    .await?;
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
            .get_policy("root", "app-denied")?
            .is_none(),
        "denied apply must produce no side effects"
    );

    cluster.shutdown(vec![Box::pin(admin.shutdown())]).await
}

async fn send_observe_policy(
    cluster: &ConsoleCluster,
    admin_addr: std::net::SocketAddr,
    target: &StackTarget,
    lease: &contracts::stack_rpc::Lease,
    name: &str,
    creds: &Credentials,
) -> model::Result<transport::http_client::HttpResponse> {
    let observe = Observe {
        target: target.clone(),
        lease: lease.clone(),
        kind: Kind::IamPolicy,
        name: name.into(),
    };
    let req = signed_stack_http_request(
        http::Method::GET,
        admin_addr,
        &format!("/auth/v1/authz/policies/root/{name}"),
        TEST_REGION,
        None,
        &observe.encode()?,
        bytes::Bytes::new(),
        creds,
    )?;
    cluster.edge_client.send(req).await.map_err(Error::backend)
}

async fn send_create_policy(
    cluster: &ConsoleCluster,
    admin_addr: std::net::SocketAddr,
    origin: &str,
    target: &StackTarget,
    lease: &contracts::stack_rpc::Lease,
    (name, operation_id): (&str, String),
    creds: &Credentials,
) -> model::Result<transport::http_client::HttpResponse> {
    let body = bytes::Bytes::from(format!(
        r#"{{"name":"{name}","namespace":"root","policy_json":{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}]}}}}"#,
    ));
    let mutation = MutationContext {
        target: target.clone(),
        lease: lease.clone(),
        kind: Kind::IamPolicy,
        logical: name.into(),
        name: name.into(),
        action: Action::Create,
        expected_revision: None,
        operation_id,
        dependencies: Default::default(),
        payload: model::ChunkId::from_bytes(&body).0,
    };
    let req = signed_stack_http_request(
        http::Method::POST,
        admin_addr,
        "/auth/v1/authz/policies",
        TEST_REGION,
        Some(origin),
        &mutation.encode(&body)?,
        body,
        creds,
    )?;
    cluster.edge_client.send(req).await.map_err(Error::backend)
}
