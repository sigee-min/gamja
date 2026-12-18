#![cfg(feature = "table")]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Controlled-clock integration tests for signed stack user-table Create
//! single reauthorization after proven sole second-boundary expiry (#2840).

use auth::{
    Authority, Config, ReadonlyAuthorityOpen,
    authz::{
        ActorAuthority, AuthzRequest, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput,
    },
    sigv4::{SigV4Request, sign_request},
    static_key::CreateStaticKeyRequest,
};
use contracts::{
    headers::STACK_MUTATION,
    stack_rpc::{
        self, Lease, StackTarget,
        mutation::{
            Action, Effect, Kind, MutationContext, ServiceCall, ServiceOwner, ServiceReply,
        },
    },
    table::{
        AttributeType, KeyAttribute, KeySchema, PlatformTableClient, TableOwnership, TableSpec,
        platform_specs::{
            auth_policies_spec, auth_resource_policies_spec, auth_sessions_spec,
            shield_quarantine_spec,
        },
    },
    test_support::MemTable,
};
use gateway_kit::{http::test_support::ClusterTestPki, sigv4::GatewaySigV4Authorizer};
use model::{
    Error,
    time::{Clock, ManualClock},
};
use pki::PeerRole;
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, CustomRouteFuture, CustomRouteHandler,
    ExtensionContext, ExtensionRbacPolicy, ExtensionRoute, MultiplexRouter, MultiplexServices,
    RpcServiceExtension, ServerConfig, public_client::credentials::Credentials,
    start_multiplex_tls,
};

const REGION: &str = "us-east-1";
const START_MS: u64 = 1_700_000_000_999;
const SECOND_BOUNDARY_MS: u64 = 1_700_000_001_000;
const SIGN_SECS: u64 = 1_700_000_000;
const LEASE_EXPIRES_MS: u64 = SECOND_BOUNDARY_MS + 60_000;

#[derive(Clone, Copy)]
enum OwnerMode {
    ExpireOnceThenPublish,
    AlwaysExpireSecondBoundary,
    GenericUnauthorized,
    OutcomeUnknown,
}

struct ObservedCall {
    valid_before_boundary: bool,
    expired_at_boundary: bool,
    valid_after_boundary: bool,
    sole_competing: Option<u64>,
    operation_id: String,
    account: String,
    ownership: Option<TableOwnership>,
}

struct ControlledOwner {
    clock: Arc<ManualClock>,
    mode: parking_lot::Mutex<OwnerMode>,
    on_first_expire: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    calls: AtomicUsize,
    committed: AtomicUsize,
    observed: parking_lot::Mutex<Vec<ObservedCall>>,
}

impl ServiceOwner for ControlledOwner {
    fn execute(&self, request: ServiceCall) -> model::Result<ServiceReply> {
        let call_idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let ownership = match &request.effect {
            Effect::CreateTable { spec, .. } => Some(spec.ownership.clone()),
            _ => None,
        };
        let before = ManualClock::new(START_MS);
        let at_boundary = ManualClock::new(SECOND_BOUNDARY_MS);
        let after_boundary = ManualClock::new(SECOND_BOUNDARY_MS + 500);
        self.observed.lock().push(ObservedCall {
            valid_before_boundary: request.evaluation.guards.check_deadline(&before).is_ok(),
            expired_at_boundary: request
                .evaluation
                .guards
                .check_deadline(&at_boundary)
                .is_err(),
            valid_after_boundary: request
                .evaluation
                .guards
                .check_deadline(&after_boundary)
                .is_ok(),
            sole_competing: request
                .evaluation
                .guards
                .sole_second_boundary_deadline(LEASE_EXPIRES_MS),
            operation_id: request.evaluation.context.operation_id.clone(),
            account: request.evaluation.account.clone(),
            ownership,
        });
        let mode = *self.mode.lock();
        match mode {
            OwnerMode::ExpireOnceThenPublish if call_idx == 0 => {
                self.clock.advance_ms(1);
                assert_eq!(self.clock.now_ms(), SECOND_BOUNDARY_MS);
                if let Some(hook) = self.on_first_expire.lock().take() {
                    hook();
                }
                Ok(ServiceReply::SecondBoundaryExpired)
            }
            OwnerMode::ExpireOnceThenPublish => {
                self.committed.fetch_add(1, Ordering::SeqCst);
                Ok(ServiceReply::Published("table-inc-1".into()))
            }
            OwnerMode::AlwaysExpireSecondBoundary => {
                self.clock.advance_ms(1);
                if let Some(hook) = self.on_first_expire.lock().take() {
                    hook();
                }
                Ok(ServiceReply::SecondBoundaryExpired)
            }
            OwnerMode::GenericUnauthorized => Err(Error::Unauthorized),
            OwnerMode::OutcomeUnknown => Err(Error::outcome_unknown("ambiguous controller state")),
        }
    }
}

fn user_table_spec(name: &str) -> TableSpec {
    TableSpec {
        name: name.into(),
        ownership: TableOwnership::user("acme"),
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
        throughput: Default::default(),
        created_at_ms: START_MS,
        incarnation: 0,
        stream_specification: None,
    }
}

fn sign_stack_request(
    service: &str,
    key: &auth::static_key::StaticKeyCreated,
    ctx: &MutationContext,
    body: &[u8],
) -> http::HeaderMap {
    let mut req = http::Request::builder()
        .method(http::Method::POST)
        .uri("/")
        .header("host", "127.0.0.1:44444")
        .header(STACK_MUTATION, ctx.encode(body).unwrap())
        .body(bytes::Bytes::copy_from_slice(body))
        .unwrap();
    sign_request(
        &mut req,
        &Credentials {
            access_key_id: key.access_key.clone(),
            secret_access_key: key.secret_access_key.clone(),
            session_token: None,
            expires_at: None,
        },
        REGION,
        service,
        SIGN_SECS,
    )
    .unwrap();
    req.into_parts().0.headers
}

struct SqsStubHandler;
impl CustomRouteHandler for SqsStubHandler {
    fn handle(&self, _ctx: ExtensionContext) -> CustomRouteFuture {
        Box::pin(async { Err(Error::Unauthorized) })
    }
}
struct SqsStubExtension;
impl RpcServiceExtension for SqsStubExtension {
    fn name(&self) -> &str {
        "sqs-stub"
    }
    fn register(&self, router: &mut MultiplexRouter) -> model::Result<()> {
        router.register(ExtensionRoute::new(
            contracts::sqs::SqsOperation::CreateQueue.rpc_path(),
            ExtensionRbacPolicy::roles([PeerRole::GatewaySqs]),
            Arc::new(SqsStubHandler),
        ))?;
        Ok(())
    }
}

#[tokio::test]
async fn signed_stack_create_table_reauthorizes_once_and_rejects_ineligible_cases() {
    let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
    tables
        .ensure_tables(&[
            auth_sessions_spec(),
            auth_policies_spec(),
            auth_resource_policies_spec(),
            shield_quarantine_spec(),
        ])
        .unwrap();

    let make_cfg = || {
        let mut cfg = Config::new("http://127.0.0.1:44444").unwrap();
        cfg.network.allow_insecure_loopback = true;
        cfg
    };
    let bootstrap = Authority::new(tables.clone(), make_cfg()).await.unwrap();
    bootstrap
        .authz_store()
        .upsert_namespace(
            &ActorAuthority::root(),
            UpsertNamespaceInput {
                namespace: "acme".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )
        .unwrap();

    // Non-root role in namespace "acme" backed by a managed policy (mirrors preview deployer).
    bootstrap
        .authz_store()
        .upsert_policy(
            &ActorAuthority::root(),
            UpsertPolicyInput {
                namespace: "acme".into(),
                name: "PreviewDeployerPolicy".into(),
                description: Some("table and queue policy".into()),
                policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:CreateTable","dynamodb:DeleteTable","sqs:CreateQueue"],"Resource":"*"}]}"#.into(),
            },
        )
        .unwrap();
    bootstrap
        .authz_store()
        .upsert_role(
            &ActorAuthority::root(),
            UpsertRoleInput {
                namespace: "acme".into(),
                name: "GamjaPreviewDeployer".into(),
                description: Some("preview deployer".into()),
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Resource":"*"}]}"#.into(),
                attached_policies: vec!["PreviewDeployerPolicy".into()],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();

    let valid_key = bootstrap
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: "acme-preview-deployer".into(),
            description: "non-root preview deployer".into(),
            namespace: Some("acme".into()),
            role_arn: Some("arn:gamja:iam::acme:role/GamjaPreviewDeployer".into()),
            policy_json: None,
            expires_at: None,
        })
        .await
        .unwrap();

    // Non-root static key whose inline policy expires at 2023-11-14T22:13:21Z == SECOND_BOUNDARY_MS.
    let expiring_key = bootstrap
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: "acme-expiring-deployer".into(),
            description: "expires at second boundary".into(),
            namespace: Some("acme".into()),
            role_arn: Some("arn:gamja:iam::acme:role/GamjaPreviewDeployer".into()),
            policy_json: Some(
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:CreateTable","Resource":"*","Condition":{"DateLessThan":{"aws:CurrentTime":"2023-11-14T22:13:21Z"}}}]}"#
                    .into(),
            ),
            expires_at: None,
        })
        .await
        .unwrap();

    // Non-root static key whose credential expires at a future whole second (competing tie).
    let tied_expiry_secs = model::time::now_secs() + 3600;
    let tied_cred_key = bootstrap
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: "acme-tied-cred".into(),
            description: "credential expires at second boundary".into(),
            namespace: Some("acme".into()),
            role_arn: Some("arn:gamja:iam::acme:role/GamjaPreviewDeployer".into()),
            policy_json: None,
            expires_at: Some(tied_expiry_secs),
        })
        .await
        .unwrap();

    bootstrap.quiesce(Duration::from_secs(2)).await.unwrap();

    let clock = ManualClock::arc(START_MS);
    let ReadonlyAuthorityOpen::Ready(authority) =
        Authority::open_readonly_classified(tables.clone(), Box::new(make_cfg()), clock.clone())
            .await
            .unwrap()
    else {
        panic!("expected initialized authority");
    };

    let owner = Arc::new(ControlledOwner {
        clock: clock.clone(),
        mode: parking_lot::Mutex::new(OwnerMode::ExpireOnceThenPublish),
        on_first_expire: parking_lot::Mutex::new(None),
        calls: AtomicUsize::new(0),
        committed: AtomicUsize::new(0),
        observed: parking_lot::Mutex::new(Vec::new()),
    });
    let pki = ClusterTestPki::new();
    let (agent_cert, agent_key) = pki.leaf_bytes(PeerRole::Agent, "table-reauth-agent");
    let (gw_cert, gw_key) = pki.leaf_bytes(PeerRole::GatewayTable, "table-reauth-gw");
    let server = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default()
            .with_publications(owner.clone())
            .with_table(transport::TableServices::new(Arc::new(MemTable::new())))
            .with_extension(&SqsStubExtension)
            .unwrap(),
        &agent_cert,
        &agent_key,
        pki.ca_pem().as_bytes(),
    )
    .unwrap();
    let pool = AgentPool::direct(
        AgentEndpoint::direct(server.address()),
        AgentPoolConfig::mtls(pki.ca_pem().as_bytes(), &gw_cert, &gw_key).unwrap(),
    )
    .unwrap();

    let mut gw =
        GatewaySigV4Authorizer::new(REGION, &["dynamodb", "sqs"], 300, Some(authority.clone()));
    gw.stack_pool = Some(pool);

    let target = StackTarget {
        account: "acme".into(),
        stack: "preview".into(),
        target: "main".into(),
    };
    let make_ctx =
        |kind: Kind, action: Action, logical: &str, name: &str, op: &str, body: &[u8]| {
            MutationContext {
                target: target.clone(),
                lease: Lease {
                    holder: "preview-operator".into(),
                    token: "opaque".into(),
                    expires_at_ms: LEASE_EXPIRES_MS,
                },
                kind,
                logical: logical.into(),
                name: name.into(),
                action,
                expected_revision: None,
                operation_id: op.into(),
                dependencies: BTreeMap::new(),
                payload: model::ChunkId::from_bytes(body).0,
            }
        };
    let reset = |mode: OwnerMode| {
        clock.set_ms(START_MS);
        owner.calls.store(0, Ordering::SeqCst);
        owner.committed.store(0, Ordering::SeqCst);
        owner.observed.lock().clear();
        *owner.on_first_expire.lock() = None;
        *owner.mode.lock() = mode;
    };

    // 1. Retried-once success path for signed non-root stack user-table Create.
    reset(OwnerMode::ExpireOnceThenPublish);
    let body = br#"{"TableName":"preview-orders"}"#;
    let op1 = "11".repeat(32);
    let ctx = make_ctx(
        Kind::Table,
        Action::Create,
        "orders",
        "preview-orders",
        &op1,
        body,
    );
    let headers = sign_stack_request("dynamodb", &valid_key, &ctx, body);
    let req = SigV4Request {
        method: "POST",
        path: "/",
        query: "",
        headers: &headers,
        body,
    };
    let arn = format!("arn:gamja:dynamodb:{REGION}:acme:table/preview-orders");
    let raw = gw
        .publish_stack(
            req,
            AuthzRequest::new("dynamodb:CreateTable", &arn),
            Effect::CreateTable {
                spec: Box::new(user_table_spec("preview-orders")),
                partitions: 1,
            },
        )
        .await
        .expect("sole second-boundary expiry must reauthorize once and publish");
    let reply: ServiceReply = stack_rpc::decode(&raw).unwrap();
    assert!(matches!(reply, ServiceReply::Published(ref id) if id == "table-inc-1"));
    assert_eq!(owner.calls.load(Ordering::SeqCst), 2);
    assert_eq!(owner.committed.load(Ordering::SeqCst), 1);
    {
        let obs = owner.observed.lock();
        assert_eq!(obs.len(), 2);
        assert!(obs[0].valid_before_boundary && obs[0].expired_at_boundary);
        assert_eq!(obs[0].sole_competing, Some(LEASE_EXPIRES_MS));
        assert!(obs[1].valid_after_boundary);
        assert_eq!(obs[0].operation_id, op1);
        assert_eq!(obs[1].operation_id, op1);
        assert_eq!(obs[0].account, "acme");
        assert_eq!(obs[1].account, "acme");
        assert_eq!(obs[0].ownership, Some(TableOwnership::user("acme")));
        assert_eq!(obs[1].ownership, Some(TableOwnership::user("acme")));
    }

    // 2a. Permission expiring at the exact second boundary (DateLessThan):
    //     fresh reauth denies with Unauthorized (0 commits, 1 call).
    reset(OwnerMode::ExpireOnceThenPublish);
    let op2 = "22".repeat(32);
    let ctx2 = make_ctx(
        Kind::Table,
        Action::Create,
        "orders",
        "preview-orders",
        &op2,
        body,
    );
    let headers2 = sign_stack_request("dynamodb", &expiring_key, &ctx2, body);
    let err = gw
        .publish_stack(
            SigV4Request {
                method: "POST",
                path: "/",
                query: "",
                headers: &headers2,
                body,
            },
            AuthzRequest::new("dynamodb:CreateTable", &arn),
            Effect::CreateTable {
                spec: Box::new(user_table_spec("preview-orders")),
                partitions: 1,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Unauthorized), "got {err:?}");
    assert_eq!(owner.calls.load(Ordering::SeqCst), 1);
    assert_eq!(owner.committed.load(Ordering::SeqCst), 0);

    // 2b. Competing-deadline tie (credential expires_at == second_boundary):
    //     competing_deadline is NOT carried (sole_competing == None) and fresh reauth denies.
    let tied_boundary_ms = tied_expiry_secs * 1000;
    let tied_clock = ManualClock::arc(tied_boundary_ms - 1);
    let ReadonlyAuthorityOpen::Ready(tied_auth) = Authority::open_readonly_classified(
        tables.clone(),
        Box::new(make_cfg()),
        tied_clock.clone(),
    )
    .await
    .unwrap() else {
        panic!("expected initialized tied authority");
    };
    let mut tied_gw =
        GatewaySigV4Authorizer::new(REGION, &["dynamodb"], 300, Some(tied_auth.clone()));
    tied_gw.stack_pool = gw.stack_pool.clone();
    reset(OwnerMode::AlwaysExpireSecondBoundary);
    let op2b = "2b".repeat(32);
    let mut ctx2b = make_ctx(
        Kind::Table,
        Action::Create,
        "orders",
        "preview-orders",
        &op2b,
        body,
    );
    ctx2b.lease.expires_at_ms = tied_boundary_ms + 60_000;
    let mut req2b = http::Request::builder()
        .method(http::Method::POST)
        .uri("/")
        .header("host", "127.0.0.1:44444")
        .header(STACK_MUTATION, ctx2b.encode(body).unwrap())
        .body(bytes::Bytes::copy_from_slice(body))
        .unwrap();
    sign_request(
        &mut req2b,
        &Credentials {
            access_key_id: tied_cred_key.access_key.clone(),
            secret_access_key: tied_cred_key.secret_access_key.clone(),
            session_token: None,
            expires_at: None,
        },
        REGION,
        "dynamodb",
        tied_expiry_secs - 1,
    )
    .unwrap();
    let headers2b = req2b.into_parts().0.headers;
    *owner.on_first_expire.lock() = Some(Box::new(move || {
        tied_clock.advance_ms(1);
    }));
    let err = tied_gw
        .publish_stack(
            SigV4Request {
                method: "POST",
                path: "/",
                query: "",
                headers: &headers2b,
                body,
            },
            AuthzRequest::new("dynamodb:CreateTable", &arn),
            Effect::CreateTable {
                spec: Box::new(user_table_spec("preview-orders")),
                partitions: 1,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Unauthorized), "got {err:?}");
    assert_eq!(owner.calls.load(Ordering::SeqCst), 1);
    assert_eq!(owner.committed.load(Ordering::SeqCst), 0);
    assert_eq!(
        owner.observed.lock()[0].sole_competing,
        None,
        "competing-deadline tie must not carry competing_deadline"
    );
    tied_auth.quiesce(Duration::from_secs(2)).await.unwrap();

    // 3. Second SecondBoundaryExpired fails closed after at most 2 attempts (never leaked).
    reset(OwnerMode::AlwaysExpireSecondBoundary);
    let err = gw
        .publish_stack(
            req,
            AuthzRequest::new("dynamodb:CreateTable", &arn),
            Effect::CreateTable {
                spec: Box::new(user_table_spec("preview-orders")),
                partitions: 1,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Unauthorized), "got {err:?}");
    assert_eq!(owner.calls.load(Ordering::SeqCst), 2);
    assert_eq!(owner.committed.load(Ordering::SeqCst), 0);

    // 4. Unknown outcome never retries and preserves OutcomeUnknown.
    reset(OwnerMode::OutcomeUnknown);
    let err = gw
        .publish_stack(
            req,
            AuthzRequest::new("dynamodb:CreateTable", &arn),
            Effect::CreateTable {
                spec: Box::new(user_table_spec("preview-orders")),
                partitions: 1,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::OutcomeUnknown(_)), "got {err:?}");
    assert_eq!(owner.calls.load(Ordering::SeqCst), 1);

    // 5. Generic Unauthorized never retries.
    reset(OwnerMode::GenericUnauthorized);
    let err = gw
        .publish_stack(
            req,
            AuthzRequest::new("dynamodb:CreateTable", &arn),
            Effect::CreateTable {
                spec: Box::new(user_table_spec("preview-orders")),
                partitions: 1,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Unauthorized), "got {err:?}");
    assert_eq!(owner.calls.load(Ordering::SeqCst), 1);

    // 6. Non-Create table mutation (Delete) never carries competing_deadline and never retries.
    reset(OwnerMode::ExpireOnceThenPublish);
    let mut del_ctx = make_ctx(
        Kind::Table,
        Action::Delete("table-inc-1".into()),
        "orders",
        "preview-orders",
        &"44".repeat(32),
        body,
    );
    del_ctx.expected_revision = Some(1);
    let del_headers = sign_stack_request("dynamodb", &valid_key, &del_ctx, body);
    let err = gw
        .publish_stack(
            SigV4Request {
                method: "POST",
                path: "/",
                query: "",
                headers: &del_headers,
                body,
            },
            AuthzRequest::new("dynamodb:DeleteTable", &arn),
            Effect::Delete,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Unauthorized), "got {err:?}");
    assert_eq!(owner.calls.load(Ordering::SeqCst), 1);
    assert_eq!(owner.committed.load(Ordering::SeqCst), 0);
    assert_eq!(owner.observed.lock()[0].sole_competing, None);

    // 7. Non-Table (Queue Create) never carries competing_deadline and never retries.
    let (sqs_cert, sqs_key) = pki.leaf_bytes(PeerRole::GatewaySqs, "table-reauth-sqs");
    let sqs_pool = AgentPool::direct(
        AgentEndpoint::direct(server.address()),
        AgentPoolConfig::mtls(pki.ca_pem().as_bytes(), &sqs_cert, &sqs_key).unwrap(),
    )
    .unwrap();
    let mut sqs_gw = GatewaySigV4Authorizer::new(REGION, &["sqs"], 300, Some(authority.clone()));
    sqs_gw.stack_pool = Some(sqs_pool);
    reset(OwnerMode::ExpireOnceThenPublish);
    let q_body = br#"{"QueueName":"preview-jobs"}"#;
    let q_ctx = make_ctx(
        Kind::Queue,
        Action::Create,
        "jobs",
        "preview-jobs",
        &"55".repeat(32),
        q_body,
    );
    let q_headers = sign_stack_request("sqs", &valid_key, &q_ctx, q_body);
    let q_arn = format!("arn:gamja:sqs:{REGION}:acme:preview-jobs");
    let err = sqs_gw
        .publish_stack(
            SigV4Request {
                method: "POST",
                path: "/",
                query: "",
                headers: &q_headers,
                body: q_body,
            },
            AuthzRequest::new("sqs:CreateQueue", &q_arn),
            Effect::CreateQueue {
                attributes: BTreeMap::new(),
                tags: BTreeMap::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Unauthorized), "got {err:?}");
    assert_eq!(owner.calls.load(Ordering::SeqCst), 1);
    assert_eq!(owner.committed.load(Ordering::SeqCst), 0);
    assert_eq!(owner.observed.lock()[0].sole_competing, None);

    // 8. Revoking the grant between attempt 1 and attempt 2 prevents publication.
    reset(OwnerMode::ExpireOnceThenPublish);
    let rev_store = authority.authz_store().clone();
    *owner.on_first_expire.lock() = Some(Box::new(move || {
        rev_store
            .upsert_policy(
                &ActorAuthority::root(),
                UpsertPolicyInput {
                    namespace: "acme".into(),
                    name: "PreviewDeployerPolicy".into(),
                    description: Some("revoked create table".into()),
                    policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"dynamodb:CreateTable","Resource":"*"}]}"#.into(),
                },
            )
            .unwrap();
    }));
    let err = gw
        .publish_stack(
            req,
            AuthzRequest::new("dynamodb:CreateTable", &arn),
            Effect::CreateTable {
                spec: Box::new(user_table_spec("preview-orders")),
                partitions: 1,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Unauthorized), "got {err:?}");
    assert_eq!(owner.calls.load(Ordering::SeqCst), 1);
    assert_eq!(owner.committed.load(Ordering::SeqCst), 0);

    server.shutdown().unwrap();
    authority.quiesce(Duration::from_secs(2)).await.unwrap();
}
