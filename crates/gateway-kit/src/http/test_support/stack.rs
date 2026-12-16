//! Observe the exact mTLS frame and change one live authorization input
//! immediately before evaluating the forwarded transaction predicates.
use auth::{
    Authority,
    authz::{ActorAuthority, UpsertNamespaceInput},
};
use contracts::{
    authz::Arn,
    containers::{Container, Kind as ContainerKind, ownership::PolicyPlan},
    stack_rpc::mutation::{
        Action, Effect, Kind, MutationContext, ServiceCall, ServiceOwner, ServiceReply,
    },
    stack_rpc::{Lease, StackTarget},
    table::{PlatformTableClient, TransactWriteReq, platform_specs::*},
};
use model::{Error, Result};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

pub fn context(kind: Kind, action: Action, body: &[u8]) -> MutationContext {
    MutationContext {
        target: StackTarget::new("root", "catalog", "main"),
        lease: Lease {
            token: "test-attempt".into(),
            holder: "one".into(),
            expires_at_ms: u64::MAX,
        },
        kind,
        logical: "orders".into(),
        name: "orders".into(),
        expected_revision: (kind != Kind::Bucket
            && matches!(action, Action::Update(_) | Action::Delete(_)))
        .then_some(1),
        action,
        operation_id: "ab".repeat(32),
        dependencies: Default::default(),
        payload: model::ChunkId::from_bytes(body).0,
    }
}

#[derive(Default)]
pub enum Change {
    #[default]
    None,
    Policy,
    Resource,
}

pub struct Boundary {
    auth: Arc<Authority>,
    tables: PlatformTableClient,
    next: parking_lot::Mutex<Change>,
    functions: parking_lot::Mutex<std::collections::BTreeMap<String, ([u8; 32], String)>>,
    retired: parking_lot::Mutex<Option<(String, [u8; 32])>>,
    pub attempts: AtomicUsize,
    pub committed: AtomicUsize,
}

fn connect(
    role: pki::PeerRole,
    services: transport::MultiplexServices,
) -> Result<(transport::AgentPool, transport::ServerHandle)> {
    let pki = super::ClusterTestPki::new();
    let (cert, key) = pki.leaf(pki::PeerRole::Agent, "agent-1");
    let (client_cert, client_key) = pki.leaf(role, "gw-1");
    let ca = pki.ca_pem().as_bytes();
    let server = transport::start_multiplex_tls(
        transport::ServerConfig::mtls("127.0.0.1:0".parse().unwrap()),
        services,
        cert.as_bytes(),
        key.as_bytes(),
        ca,
    )?;
    let pool = transport::AgentPool::direct(
        transport::AgentEndpoint::direct(server.address()),
        transport::AgentPoolConfig::mtls(ca, client_cert.as_bytes(), client_key.as_bytes())?,
    )?;
    Ok((pool, server))
}

impl Boundary {
    pub fn serve(
        self: &Arc<Self>,
        role: pki::PeerRole,
    ) -> Result<(transport::AgentPool, transport::ServerHandle)> {
        self.prepare()?;
        connect(
            role,
            transport::MultiplexServices::default()
                .with_publications(self.clone())
                .with_table(transport::TableServices::new(self.tables.tables().clone())),
        )
    }

    pub fn new(auth: Arc<Authority>, tables: PlatformTableClient) -> Arc<Self> {
        Arc::new(Self {
            auth,
            tables,
            next: Default::default(),
            functions: Default::default(),
            retired: Default::default(),
            attempts: Default::default(),
            committed: Default::default(),
        })
    }

    pub fn prepare(&self) -> Result<()> {
        self.tables.ensure_tables(&[
            auth_policies_spec(),
            auth_resource_policies_spec(),
            auth_sessions_spec(),
            shield_quarantine_spec(),
        ])?;
        Ok(())
    }

    pub fn arm(&self, change: Change) {
        *self.next.lock() = change;
    }

    pub fn deny(&self, deny: bool) -> Result<()> {
        self.auth.authz_store().upsert_namespace(&ActorAuthority::root(),UpsertNamespaceInput{
            namespace:"root".into(),display_name:None,description:None,
            boundary_policy_json:deny.then(||r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}"#.into()),
        })?;
        Ok(())
    }

    fn commit(
        &self,
        guards: &contracts::stack_rpc::mutation::EpochGuards,
        deadline: u64,
        actions: Vec<contracts::table::TransactWriteAction>,
    ) -> Result<()> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        self.revoke()?;
        let (guarded, _) =
            guards.guard(actions, deadline, |spec| self.tables.ensure_table(&spec))?;
        self.tables
            .tables()
            .transact_write(&TransactWriteReq::untokenized(guarded))?;
        self.committed.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn revoke(&self) -> Result<()> {
        match std::mem::take(&mut *self.next.lock()) {
            Change::None => Ok(()),
            Change::Policy => self.deny(true),
            Change::Resource => {
                let store = self.auth.authz_store();
                let bucket = "unrelated";
                let owner = match store.get_bucket_owner(bucket)? {
                    Some(o) => o,
                    None => store.record_bucket_owner(bucket, "root", "55:1")?,
                };
                let doc = serde_json::json!({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Deny",
                        "Action": contracts::iam_actions::s3::GET_OBJECT,
                        "Resource": Arn::s3_object(bucket, "*").to_aws_arn(),
                        "Principal": "*"
                    }]
                });
                store.write_bucket_policy(
                    &ActorAuthority::root(),
                    bucket,
                    owner.active_instance(bucket)?,
                    None,
                    Some(doc.to_string()),
                )?;
                Ok(())
            }
        }
    }
}

pub fn function_plan(access: &str) -> Result<contracts::stack_rpc::function::Observe> {
    use contracts::stack_rpc::publication::{Publication, SigningSession};
    let mut c = context(Kind::Function, Action::Create, &[]);
    c.lease.token = "42".repeat(32);
    c.lease.holder = "planner".into();
    c.lease.token = Publication {
        session: SigningSession::verified(access)?,
        account: "root",
        arn: &format!("arn:gamja:iam::root:static/{access}"),
        userid: access,
        region: "us-east-1",
        target: &c.target,
        destroy: false,
    }
    .issue(&c.lease, "sealed")?;
    Ok(contracts::stack_rpc::function::Observe {
        target: c.target,
        lease: c.lease,
        logical: c.logical,
        name: c.name,
    })
}

impl ServiceOwner for Boundary {
    fn observe_function(
        &self,
        e: contracts::stack_rpc::mutation::Evaluated<contracts::stack_rpc::function::Observe>,
    ) -> Result<Option<contracts::stack_rpc::function::LiveRow>> {
        let c = e.context;
        contracts::stack_rpc::publication::Publication {
            session: e.session,
            account: &e.account,
            arn: &e.arn,
            userid: &e.userid,
            region: &e.region,
            target: &c.target,
            destroy: false,
        }
        .verify(&c.lease, &"42".repeat(32))?;
        let row = c.read(
            self.tables.tables().as_ref(),
            self.tables
                .resolve_readonly(&function_functions_spec().name)?
                .ok_or(Error::Unauthorized)?,
        )?;
        if row.is_some() && c.logical != "orders" {
            return Err(Error::conflict("Function ownership conflict"));
        }
        Ok(row)
    }

    fn observe_iam(
        &self,
        e: contracts::stack_rpc::mutation::Evaluated<contracts::stack_rpc::iam::Observe>,
    ) -> Result<Option<contracts::stack_rpc::iam::Observation<Vec<u8>>>> {
        assert_eq!(e.region, "eu-west-2");
        e.context.entity()?.read(
            self.tables.tables().as_ref(),
            self.tables
                .resolve_readonly(&auth_policies_spec().name)?
                .ok_or(Error::Unauthorized)?,
        )
    }

    fn execute(&self, call: ServiceCall) -> Result<ServiceReply> {
        let e = call.evaluation;
        let c = e.context;
        assert_eq!(e.account, "root");
        if matches!(
            c.kind,
            Kind::IamPolicy
                | Kind::IamRole
                | Kind::Function
                | Kind::FunctionCode
                | Kind::EventSourceMapping
        ) {
            assert_eq!(
                e.region,
                if matches!(c.kind, Kind::IamRole | Kind::IamPolicy) {
                    "eu-west-2"
                } else {
                    "us-east-1"
                }
            );
            let (id, actions) = match call.effect {
                Effect::Recover
                    if c.action == Action::Recover
                        && matches!(c.kind, Kind::IamPolicy | Kind::IamRole) =>
                {
                    return Ok(ServiceReply::Missing);
                }
                Effect::InspectReceipt
                    if matches!(
                        c.kind,
                        Kind::Function | Kind::FunctionCode | Kind::EventSourceMapping
                    ) =>
                {
                    return match self.functions.lock().get(&c.operation_id) {
                        Some((digest, id)) if digest == &c.intent_digest()? => {
                            Ok(ServiceReply::Published(id.clone()))
                        }
                        Some(_) => Err(Error::conflict("operation changed")),
                        None => Ok(ServiceReply::Missing),
                    };
                }
                Effect::RecoverEsm(uuid)
                    if c.action == Action::Recover && c.kind == Kind::EventSourceMapping =>
                {
                    return match self.functions.lock().get(&c.operation_id) {
                        Some((digest, id))
                            if digest == &c.intent_digest()? && id == &uuid =>
                        {
                            Ok(ServiceReply::Recovered {
                                incarnation: id.clone(),
                                revision: 1,
                                binding: contracts::stack_rpc::mutation::LiveBinding::EventSourceMapping {
                                    source_arn: c
                                        .dependencies
                                        .get("sourceArn")
                                        .cloned()
                                        .unwrap_or_default(),
                                    function_arn: contracts::authz::Arn::function(
                                        &e.region,
                                        &c.target.account,
                                        &c.name,
                                        None,
                                    )
                                    .to_gamja_arn(),
                                },
                            })
                        }
                        Some(_) => Err(Error::conflict("operation changed")),
                        None => Ok(ServiceReply::Missing),
                    };
                }
                Effect::InspectReceipt => return Ok(ServiceReply::Missing),
                Effect::Iam(image) => image.publication(
                    &c,
                    &e.guards,
                    self.tables.ensure_table(&auth_policies_spec())?,
                )?,
                Effect::Function(image) => (
                    image.instance.clone(),
                    image.publication(&c, |spec| self.tables.ensure_table(&spec))?,
                ),
                Effect::EventSourceMapping(image) => (
                    image.uuid.clone(),
                    image.publication(&c, &e.region, |spec| self.tables.ensure_table(&spec))?,
                ),
                _ => return Err(Error::Unauthorized),
            };
            self.commit(&e.guards, c.lease.expires_at_ms, actions)?;
            if matches!(
                c.kind,
                Kind::Function | Kind::FunctionCode | Kind::EventSourceMapping
            ) {
                self.functions
                    .lock()
                    .insert(c.operation_id.clone(), (c.intent_digest()?, id.clone()));
            }
            return Ok(ServiceReply::Published(id));
        }
        assert_eq!(e.region, "us-east-1");
        assert_eq!(c.name, "orders");
        assert!(!e.userid.is_empty());
        let delete = c.kind == Kind::Bucket && matches!(c.action, Action::Delete(_));
        let receipt = (c.operation_id.clone(), c.intent_digest()?);
        if delete && self.retired.lock().as_ref() == Some(&receipt) {
            return Ok(ServiceReply::Published("10:1".into()));
        }
        let bucket = Container {
            kind: ContainerKind::Bucket,
            name: c.name.clone(),
            id: c.name.clone(),
            dataset: 10,
            revision: 1,
            slot: 0,
            read_only: false,
            creation_token: (c.kind == Kind::BucketPolicy || delete)
                .then(|| contracts::containers::bucket_creation_token(&c.name, 1, 1)),
        };
        if matches!(call.effect, Effect::Recover) {
            assert!(c.action == Action::Recover);
            if matches!(c.kind, Kind::Bucket | Kind::BucketPolicy | Kind::AutoIndex) {
                let store = self.auth.authz_store();
                let owner = store
                    .get_bucket_owner(&c.name)?
                    .ok_or(Error::Unauthorized)?;
                let instance = owner.active_instance(&c.name)?;
                let revision = if c.kind == Kind::BucketPolicy {
                    store
                        .resource_policy_for(&c.name, Some(instance))?
                        .ok_or(Error::Unauthorized)?
                        .revision
                } else {
                    instance.revision
                };
                return Ok(ServiceReply::Recovered {
                    incarnation: instance.id(),
                    revision,
                    binding: contracts::stack_rpc::mutation::LiveBinding::Bucket {
                        generation: instance.owner_generation,
                    },
                });
            }
            return Ok(ServiceReply::Missing);
        }
        let table = self.tables.ensure_table(&auth_resource_policies_spec())?;
        let actions = match (c.kind, call.effect) {
            (Kind::Bucket | Kind::BucketPolicy, Effect::InspectBucket) => {
                return Ok(ServiceReply::Candidate(bucket));
            }
            (Kind::Bucket, Effect::Bucket(image)) if delete => {
                image.retire(&bucket, table, &e.guards)?
            }
            (Kind::Bucket, Effect::Bucket(image)) => {
                vec![image.activate(&bucket, table, &e.guards)?.1]
            }
            (Kind::BucketPolicy, Effect::Bucket(image)) => {
                match image.plan(&bucket, table, &e.guards, c.action == Action::Create, false)? {
                    PolicyPlan::Publish(actions) => actions,
                    PolicyPlan::Close(close) => vec![close.into_action(&bucket)?],
                    PolicyPlan::Draining => return Err(Error::Unauthorized),
                }
            }
            (Kind::AutoIndex, Effect::AutoIndex(req)) => {
                assert_eq!(req.bucket, c.name);
                assert!(req.enabled);
                vec![]
            }
            (Kind::Queue, Effect::CreateQueue { .. })
            | (Kind::Table, Effect::CreateTable { .. } | Effect::Stream(_)) => vec![],
            _ => return Err(Error::Unauthorized),
        };
        self.commit(&e.guards, c.lease.expires_at_ms, actions)?;
        if delete {
            *self.retired.lock() = Some(receipt);
        }

        Ok(ServiceReply::Published(bucket.bucket_instance_id()))
    }
}

/// Exercise the normal HTTP router and role-checked agent connection together.
pub async fn exercise_json_gateway<F, SendRequest, Build, const N: usize>(
    role: pki::PeerRole,
    cases: [(Action, &str, &[u8]); N],
    build: Build,
) -> Result<()>
where
    Build: FnOnce(Arc<Authority>, transport::AgentPool) -> SendRequest,
    SendRequest: Fn(http::Request<http_body_util::Full<bytes::Bytes>>) -> F,
    F: Future<Output = http::Response<http_body_util::Full<bytes::Bytes>>>,
{
    use Ordering::SeqCst;
    use contracts::headers::STACK_MUTATION;
    use pki::PeerRole;
    use transport::{ExtensionRbacPolicy, ExtensionRoute, MultiplexServices, TableServices};
    let tables = Arc::new(contracts::test_support::MemTable::new());
    let platform = PlatformTableClient::from_unified(tables.clone());
    let (auth, ak, sk) = super::static_key_with_tables(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#,
        platform.clone(),
    )
    .await;
    let boundary = Boundary::new(auth.clone(), platform);
    boundary.prepare()?;
    let mut services = MultiplexServices::default()
        .with_publications(boundary.clone())
        .with_table(TableServices::new(tables));
    let kind = match role {
        PeerRole::GatewaySqs => {
            for path in [
                transport::client::sqs::PATH_SQS_CREATE_QUEUE,
                transport::client::sqs::PATH_SQS_GET_QUEUE_ATTRIBUTES,
            ] {
                services = services.with_route(ExtensionRoute::new(
                    path,
                    ExtensionRbacPolicy::roles([role]),
                    Arc::new(|_: transport::ExtensionContext| async {
                        panic!("stack request reached ordinary queue dispatch")
                    }),
                ))?;
            }
            Kind::Queue
        }
        PeerRole::GatewayTable => Kind::Table,
        _ => unreachable!(),
    };
    let (pool, server) = connect(role, services)?;
    let send = build(auth, pool);
    for (index, (action, target, body)) in cases.into_iter().enumerate() {
        let mut c = context(kind, action, body);
        c.operation_id = format!("{:064x}", index + 1);
        let sign = |c: &MutationContext, target: &str, body: &[u8]| {
            let mut req = super::signed_h2_request(
                8443,
                &ak,
                &sk,
                &super::SignedCall {
                    method: http::Method::POST,
                    path: "/",
                    region: "us-east-1",
                    service: c.service().sigv4_name(),
                    headers: &[
                        (STACK_MUTATION, &c.encode(body).unwrap()),
                        ("x-amz-target", target),
                        ("content-type", "application/x-amz-json-1.0"),
                    ],
                    body,
                },
            );
            req.headers_mut()
                .insert("host", "localhost:8443".parse().unwrap());
            super::attach_edge_request_id(&mut req);
            req
        };
        let signed = |c: &MutationContext| sign(c, target, body);
        let mut tampered = signed(&c);
        c.target.account = "other".into();
        tampered
            .headers_mut()
            .insert(STACK_MUTATION, c.encode(body)?.parse().unwrap());
        assert!(!send(tampered).await.status().is_success());
        assert!(!send(signed(&c)).await.status().is_success());
        c.target.account = "root".into();
        let unsupported = match kind {
            Kind::Table => "DynamoDB_20120810.ListTables",
            Kind::Queue => "AmazonSQS.ListQueues",
            _ => unreachable!(),
        };
        assert!(
            !send(sign(&c, unsupported, body))
                .await
                .status()
                .is_success()
        );
        let start = index * 3;
        assert_eq!(boundary.attempts.load(SeqCst), start);
        boundary.arm(Change::Policy);
        assert!(!send(signed(&c)).await.status().is_success());
        assert_eq!(boundary.attempts.load(SeqCst), start + 1);
        assert!(!send(signed(&c)).await.status().is_success());
        assert_eq!(boundary.attempts.load(SeqCst), start + 1);
        if c.action == Action::Create {
            let (read,params):(&str,&[u8])=match kind{
                Kind::Table=>("DynamoDB_20120810.DescribeTable",br#"{"TableName":"orders"}"#),
                Kind::Queue=>("AmazonSQS.GetQueueAttributes",br#"{"QueueUrl":"https://localhost/root/orders","AttributeNames":["QueueArn"]}"#),
                _=>unreachable!(),
            };
            c.action = Action::Recover;
            assert!(!send(sign(&c, read, params)).await.status().is_success());
            boundary.deny(false)?;
            let response = send(sign(&c, read, params)).await;
            assert!(response.status().is_success(), "{response:?}");
            c.action = Action::Create;
        } else {
            boundary.deny(false)?;
        }
        boundary.arm(Change::Resource);
        assert!(!send(signed(&c)).await.status().is_success());
        assert_eq!(boundary.attempts.load(SeqCst), start + 2);
        assert_eq!(boundary.committed.load(SeqCst), index);
        let reply = send(signed(&c)).await;
        assert!(reply.status().is_success(), "{reply:?}");
        assert_eq!(boundary.committed.load(SeqCst), index + 1);
    }
    drop(send);
    server.shutdown()
}
