//! Exercise the real engine and SigV4 client against controlled service replies.
use super::*;
mod identity;
use base64::{Engine as _, engine::general_purpose::STANDARD};

use http::Response;
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use stack::{
    lower::lower,
    spec::{StackSpec, validate},
    test_support::memory_state::InMemoryStackState,
};
use transport::{
    http_client::{HttpClient, HttpClientConfig},
    public_client::credentials::{CredentialError, CredentialProvider, Credentials},
};
const REGION: &str = "us-east-1";
const SECRET: &str = "arn:gamja:secretsmanager:us-east-1:000000000000:secret:shop/db";
struct Provider;
#[async_trait]
impl CredentialProvider for Provider {
    async fn credentials(&self) -> std::result::Result<Credentials, CredentialError> {
        Ok(Credentials {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: contracts::SecretString::new("test-key"),
            session_token: None,
            expires_at: None,
        })
    }
}
fn target() -> StackTarget {
    StackTarget {
        account: "root".into(),
        stack: "shop".into(),
        target: "main".into(),
    }
}
fn graph(input: Value) -> ResourceGraph {
    let spec: StackSpec = serde_json::from_value(input).unwrap();
    lower(
        &validate(&spec).unwrap(),
        &MainTarget {
            account: "root",
            region: REGION,
        },
    )
    .unwrap()
}
type Reply = Response<Full<Bytes>>;
fn bytes(b: impl Into<Bytes>) -> Reply {
    Response::new(Full::new(b.into()))
}
fn reply(r: ServiceReply) -> Reply {
    bytes(stack_rpc::encode(&r).unwrap())
}
async fn serve(run: impl Fn(Wire) -> Reply + Send + Sync + 'static) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let run = Arc::new(run);
    tokio::spawn(async move {
        loop {
            let (socket, _) = streaming::net::accept_resilient(&listener).await;
            let run = run.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let run = run.clone();
                    async move {
                        let (parts, body) = req.into_parts();
                        let req =
                            Request::from_parts(parts, body.collect().await.unwrap().to_bytes());
                        Ok::<_, std::convert::Infallible>(run(req))
                    }
                });
                let _ = transport::http_server::hardened_http1_builder()
                    .serve_connection(TokioIo::new(socket), svc)
                    .await;
            });
        }
    });
    url
}
async fn client(run: impl Fn(Wire) -> Reply + Send + Sync + 'static) -> Arc<PublicClient> {
    let url = serve(move |req| {
        let signature = req.headers()[http::header::AUTHORIZATION].to_str().unwrap();
        assert!(signature.starts_with("AWS4-HMAC-SHA256 "));
        if req.headers().contains_key(headers::STACK_MUTATION) {
            assert!(signature.contains(headers::STACK_MUTATION));
        }
        run(req)
    })
    .await;
    Arc::new(
        PublicClient::new(
            &url,
            REGION,
            Arc::new(Provider),
            Arc::new(auth::sigv4::SigV4Signer),
            HttpClient::new(HttpClientConfig::default()).unwrap(),
        )
        .unwrap(),
    )
}
fn context(r: &Wire) -> MutationContext {
    MutationContext::decode(
        r.headers()[headers::STACK_MUTATION].to_str().unwrap(),
        r.body(),
    )
    .unwrap()
}
async fn deploy(g: &ResourceGraph, s: &InMemoryStackState, d: &DriverRegistry) -> ApplyReport {
    let report = apply(&target(), g, s, d, &ApplyOptions::default())
        .await
        .unwrap();
    assert!(report.failed.is_none(), "{:?}", report.failed);
    report
}

#[derive(Default)]
struct Bucket {
    id: Option<String>,
    generation: Option<u64>,
    revision: u64,
    enabled: bool,
    writes: Vec<bool>,
    lost_disable: Option<(String, [u8; 32])>,
}
impl Bucket {
    fn respond(&mut self, r: Wire) -> Reply {
        if r.method() == Method::HEAD {
            let Some(id) = &self.id else {
                return Response::builder()
                    .status(404)
                    .body(Full::default())
                    .unwrap();
            };
            let mut res = Response::builder()
                .header(headers::RESOURCE_INCARNATION, id)
                .header(headers::RESOURCE_REVISION, "1");
            if let Some(g) = self.generation {
                res = res.header(headers::BUCKET_OWNER_GENERATION, g);
            }
            return res.body(Full::default()).unwrap();
        }
        if r.uri().query().is_none() {
            assert_eq!(r.method(), Method::PUT);
            assert!(self.id.replace("22:1".into()).is_none());
            return reply(ServiceReply::Published("22:1".into()));
        }
        assert_eq!(r.uri().query(), Some("gamja-auto-index"));
        let incarnation = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        if r.method() == Method::GET {
            return bytes(json!({"bucket":"assets","policy_id":contracts::auto_rag::bucket_auto_index_policy_id("assets").unwrap(),
 "target_table":"docs","enabled":self.enabled,"revision":self.revision,"incarnation":(self.revision>0).then_some(incarnation),
 "max_object_bytes":1024,"state":"disabled","indexed":42,"pending":0,"failed":0,"generation":91,"provider_fingerprint":""}).to_string());
        }
        assert_eq!(r.method(), Method::PUT);
        let c = context(&r);
        assert_eq!(c.dependencies["bucketGeneration"], "7");
        assert_eq!(c.dependencies["bucket"], "22:1");
        if let Some((operation, digest)) = &self.lost_disable {
            assert_eq!(operation, &c.operation_id);
            assert_eq!(digest, &c.intent_digest().unwrap());
            return reply(ServiceReply::Published("22:1".into()));
        }
        if self.revision == 0 {
            assert!(matches!(c.action, Action::Create))
        } else {
            assert!(matches!(c.action,Action::Update(ref id) if id=="22:1"));
            assert_eq!(c.expected_revision, Some(self.revision));
            assert_eq!(c.dependencies["incarnation"], incarnation);
        }
        let doc: contracts::auto_rag::PutBucketAutoIndexReq =
            serde_json::from_slice(r.body()).unwrap();
        assert_eq!(r.body().as_ref(), serde_json::to_vec(&doc).unwrap());
        self.enabled = doc.enabled;
        self.writes.push(doc.enabled);
        self.revision += 1;
        if self.writes.len() == 4 {
            self.lost_disable = Some((c.operation_id.clone(), c.intent_digest().unwrap()));
            return Response::builder()
                .status(409)
                .body(Full::default())
                .unwrap();
        }
        reply(ServiceReply::Published("22:1".into()))
    }
}
#[tokio::test]
async fn created_and_adopted_index_prune_before_orphan_and_reject_recreation() {
    for adopted in [true, false] {
        let bucket = Arc::new(Mutex::new(Bucket {
            id: adopted.then(|| "22:1".into()),
            generation: Some(7),
            ..Default::default()
        }));
        let remote = bucket.clone();
        let d = DriverSet::standard(client(move |r| remote.lock().respond(r)).await);
        let s = InMemoryStackState::new();
        let spec = |enabled| {
            graph(
                json!({"apiVersion":"stack.gamja.io/v1alpha1","name":"shop","buckets":{"assets":{"adopt":adopted,"autoIndex":{"enabled":enabled}}}}),
            )
        };
        deploy(&spec(true), &s, &d).await;
        deploy(&spec(false), &s, &d).await;
        deploy(&spec(true), &s, &d).await;
        let inventory = s.load(&target()).await.unwrap();
        assert!(
            check_destroy(&inventory)
                .unwrap_err()
                .to_string()
                .contains("apply")
        );
        assert_eq!(inventory.inventory().len(), 2);
        let empty = ResourceGraph::new(vec![]).unwrap();
        for (id, generation) in [
            ("23:1", Some(7)),
            ("22:1", None),
            ("22:1", Some(0)),
            ("22:1", Some(8)),
        ] {
            {
                let mut b = bucket.lock();
                b.id = Some(id.into());
                b.generation = generation;
            }
            assert!(
                apply(&target(), &empty, &s, &d, &Default::default())
                    .await
                    .is_err()
            );
            assert_eq!(
                s.load(&target()).await.unwrap().inventory(),
                inventory.inventory()
            );
        }
        bucket.lock().generation = Some(7);
        let first = apply(&target(), &empty, &s, &d, &Default::default())
            .await
            .unwrap();
        assert!(first.failed.is_some());
        let interrupted = s.load(&target()).await.unwrap();
        assert_eq!(interrupted.inventory().len(), 2);
        assert_eq!(interrupted.pending().len(), 1);
        let r = deploy(&empty, &s, &d).await;
        assert_eq!(r.resumed_pending, 1);
        assert_eq!(
            r.applied.iter().map(|a| a.addr.kind).collect::<Vec<_>>(),
            [ResourceKind::Bucket]
        );
        assert!(s.load(&target()).await.unwrap().inventory().is_empty());
        let b = bucket.lock();
        assert_eq!(b.writes, [true, false, true, false]);
        assert_eq!(b.id.as_deref(), Some("22:1"));
    }
}

const ROLE: &str = "arn:gamja:iam::root:role/runner";
fn input(code: Value) -> Value {
    let trust = json!({
        "Version":"2012-10-17",
        "Statement":[{"Effect":"Allow","Action":iam_actions::sts::ASSUME_ROLE,
                      "Principal":{"Service":contracts::authz::LAMBDA_SERVICE_PRINCIPAL}}]
    });
    json!({
        "apiVersion":"stack.gamja.io/v1alpha1","name":"shop","codeBucket":"artifacts",
        "iam":{"roles":{"worker":{"name":"runner","trust":{"document":trust}}}},
        "functions":{"orders":{
            "runtime":"nodejs22.x","handler":"index.handler","code":code,"role":"worker",
            "secrets":{"DB_PASSWORD":{"secretArn":SECRET}}
        }}
    })
}
#[derive(Default)]
struct Compute {
    role: Option<Value>,
    config: Option<Value>,
    instance: String,
    updates: usize,
    config_updates: usize,
    direct: String,
    receipt: Option<(String, [u8; 32], String)>,
    recoveries: usize,
}
impl Compute {
    fn respond(&mut self, r: Wire) -> Reply {
        let raw = r.headers()[headers::STACK_MUTATION].to_str().unwrap();
        if let Ok(read) = stack_rpc::iam::Observe::decode(raw) {
            assert_eq!(read.name, "runner");
            return bytes(
                serde_json::to_vec(&self.role.as_ref().map(|doc| stack_rpc::iam::Observation {
                    arn: ROLE.into(),
                    incarnation: Some(format!("{ROLE}/1")),
                    revision: 1,
                    document: doc,
                }))
                .unwrap(),
            );
        }
        if let Ok(read) = stack_rpc::function::Observe::decode(raw) {
            assert_eq!(r.method(), Method::GET);
            assert_eq!(r.uri().path(), "/2015-03-31/functions/orders");
            return bytes(
                stack_rpc::encode(&self.config.as_ref().map(|configuration| {
                    stack_rpc::function::Observation {
                        target: read.target,
                        logical: read.logical,
                        instance_id: self.instance.clone(),
                        configuration,
                    }
                }))
                .unwrap(),
            );
        }
        let c = context(&r);
        if c.action == Action::Recover {
            let (op, digest, pin) = self.receipt.as_ref().unwrap();
            assert_eq!(op, &c.operation_id);
            assert_eq!(digest, &c.intent_digest().unwrap());
            assert!(r.body().is_empty());
            self.recoveries += 1;
            return reply(ServiceReply::RecoveredFunction {
                incarnation: self.instance.clone(),
                arn: Arn::function(REGION, "root", "orders", None).to_gamja_arn(),
                revision_id: "rev".into(),
                code_sha256: Some(pin.clone()),
            });
        }
        if let Action::Delete(id) = c.action {
            assert_eq!(r.method(), Method::DELETE);
            if c.kind == Kind::Function {
                assert_eq!(id, self.instance);
                assert_eq!(
                    c.dependencies["RevisionId"],
                    self.config.take().unwrap()["RevisionId"]
                );
            } else {
                assert!(self.config.is_none());
                assert_eq!(id, format!("{ROLE}/1"));
                self.role = None;
            }
            return reply(ServiceReply::Published(id));
        }
        let mut body: Value = serde_json::from_slice(r.body()).unwrap();
        if c.kind == Kind::IamRole {
            assert_eq!(r.method(), Method::POST);
            assert_eq!(r.uri().path(), "/auth/v1/authz/roles");
            assert!(r.headers().contains_key(http::header::ORIGIN));
            for key in ["trust_policy_json", "inline_policy_json"] {
                body[key] = json!(body[key].to_string());
            }
            self.role = Some(body);
            return reply(ServiceReply::Published(format!("{ROLE}/1")));
        }
        let code = if c.action == Action::Create {
            &body["Code"]
        } else {
            &body
        };
        if let Some(pin) = c.dependencies.get("CodeSha256") {
            assert_eq!(code["S3Bucket"], "artifacts");
            if pin == "Inspect" {
                assert_eq!(code["S3Key"], "latest.zip");
                return reply(ServiceReply::FunctionCodeDigest(self.direct.clone()));
            }
            assert_eq!(c.dependencies[ROLE], format!("{ROLE}/1"));
            if code["S3Key"] == "latest.zip" {
                assert_eq!(pin, &self.direct)
            } else {
                let hex = model::hex::encode(&STANDARD.decode(pin).unwrap());
                assert_eq!(code["S3Key"], format!("stack-code/shop/orders/{hex}.zip"));
            }
            if c.action == Action::Create {
                self.instance = "first".into();
                self.receipt = Some((
                    c.operation_id.clone(),
                    c.intent_digest().unwrap(),
                    pin.clone(),
                ));
                body.as_object_mut().unwrap().remove("Code");
                body["FunctionArn"] =
                    json!(Arn::function(REGION, "root", "orders", None).to_aws_arn());
                body["RevisionId"] = json!("rev");
                body["CodeSha256"] = json!(pin);
                self.config = Some(body);
                return Response::builder()
                    .status(500)
                    .body(Full::default())
                    .unwrap();
            } else {
                assert!(c.kind == Kind::FunctionCode);
                assert_eq!(
                    c.dependencies["RevisionId"],
                    self.config.as_ref().unwrap()["RevisionId"]
                );
                self.updates += 1;
                let live = self.config.as_mut().unwrap();
                live["CodeSha256"] = json!(pin);
                live["RevisionId"] = json!(format!("code-{}", self.updates));
            }
            reply(ServiceReply::PublishedFunction {
                incarnation: self.instance.clone(),
                code_sha256: pin.clone(),
            })
        } else {
            assert!(r.uri().path().ends_with("/configuration"));
            self.config_updates += 1;
            let live = self.config.as_mut().unwrap();
            assert_eq!(live["RevisionId"], body["RevisionId"]);
            live.as_object_mut()
                .unwrap()
                .extend(body.as_object().unwrap().clone());
            live["RevisionId"] = json!("updated");
            reply(ServiceReply::Published(self.instance.clone()))
        }
    }
}
#[tokio::test]
async fn package_and_direct_code_are_pinned_and_replacement_is_never_touched() {
    for direct in [false, true] {
        let remote = Arc::new(Mutex::new(Compute::default()));
        let server = remote.clone();
        let api = client(move |req| server.lock().respond(req)).await;
        let d = DriverSet::standard(api);
        let s = InMemoryStackState::new();
        let build = |source: &[u8]| {
            let zip = stack::package::pack([("index.js", source)]).unwrap();
            remote.lock().direct = STANDARD.encode(model::crypto::sha256(&zip.bytes));
            graph(input(if direct {
                json!({"bucket":"artifacts","key":"latest.zip"})
            } else {
                json!({"sha256":zip.sha256})
            }))
        };
        let g = build(b"exports.handler=()=>1");
        assert!(
            apply(&target(), &g, &s, &d, &Default::default())
                .await
                .unwrap()
                .failed
                .is_some()
        );
        assert!(matches!(
            plan(&target(), &g, &s, &d, &Default::default()).await,
            Err(EngineError::ApplyRequired(_))
        ));
        deploy(&g, &s, &d).await;
        deploy(&g, &s, &d).await;
        let addr = ResourceAddr::new(ResourceKind::Function, "orders");
        assert_eq!(
            s.load(&target()).await.unwrap().inventory()[&addr]
                .id
                .as_str(),
            "first"
        );
        {
            let r = remote.lock();
            assert_eq!(r.updates, 0);
            assert_eq!(
                r.config.as_ref().unwrap()["Environment"]["Variables"],
                json!({"DB_PASSWORD_SECRET_ARN":SECRET})
            );
        }
        let changed = build(b"exports.handler=()=>2");
        deploy(&changed, &s, &d).await;
        deploy(&changed, &s, &d).await;
        {
            let mut r = remote.lock();
            assert_eq!(r.updates, 1);
            let config = r.config.as_mut().unwrap();
            config["RevisionId"] = json!("drift");
            config["Timeout"] = json!(19);
        }
        assert!(
            drift(&target(), &changed, &s, &d, &Default::default())
                .await
                .unwrap()
                .has_drift
        );
        deploy(&changed, &s, &d).await;
        {
            let mut r = remote.lock();
            assert_eq!((r.config_updates, r.updates, r.recoveries), (1, 1, 1));
            r.instance = "replacement".into();
        }
        for g in [&changed, &ResourceGraph::new(vec![]).unwrap()] {
            assert!(
                apply(&target(), g, &s, &d, &Default::default())
                    .await
                    .is_err()
            );
        }
        assert_eq!(
            s.load(&target()).await.unwrap().inventory()[&addr]
                .id
                .as_str(),
            "first"
        );
        remote.lock().instance = "first".into();
        deploy(&ResourceGraph::new(vec![]).unwrap(), &s, &d).await;
        assert!(remote.lock().role.is_none());
    }
}

#[tokio::test]
async fn signed_policy_drift_uses_live_epoch_and_rejects_replacement() {
    let input = json!({"apiVersion":"stack.gamja.io/v1alpha1","name":"shop",
    "iam":{"policies":{"reader":{"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":iam_actions::s3::GET_OBJECT,"Resource":"*"}
    ]}}}});
    let g = graph(input);
    let state = InMemoryStackState::new();
    let live = Arc::new(Mutex::new(None::<stack_rpc::iam::Observation<Value>>));
    let server = live.clone();
    let drivers = DriverSet::standard(
        client(move |req| {
            let mut row = server.lock();
            let arn = Arn::iam_policy("root", "reader").to_gamja_arn();
            if req.method() == Method::GET {
                let read = stack_rpc::iam::Observe::decode(
                    req.headers()[headers::STACK_MUTATION].to_str().unwrap(),
                )
                .unwrap();
                assert_eq!(read.entity().unwrap().arn, arn);
                return bytes(serde_json::to_vec(&*row).unwrap());
            }
            let c = context(&req);
            let owner = format!("{arn}/1");
            assert!(c.dependencies.is_empty());
            assert_eq!(c.expected_revision, row.as_ref().map(|r| r.revision));
            if req.method() == Method::DELETE {
                assert!(matches!(c.action,Action::Delete(id) if id==owner));
                *row = None;
            } else {
                if row.is_some() {
                    assert_eq!(req.method(), Method::PUT);
                    assert!(matches!(c.action,Action::Update(id) if id==owner));
                } else {
                    assert_eq!(req.method(), Method::POST);
                }
                let mut document: Value = serde_json::from_slice(req.body()).unwrap();
                document["policy_json"] = json!(document["policy_json"].to_string());
                *row = Some(stack_rpc::iam::Observation {
                    arn,
                    incarnation: Some(owner.clone()),
                    revision: 2,
                    document,
                });
            }
            reply(ServiceReply::Published(owner))
        })
        .await,
    );
    deploy(&g, &state, &drivers).await;
    assert!(
        !drift(&target(), &g, &state, &drivers, &Default::default())
            .await
            .unwrap()
            .has_drift
    );
    {
        let mut guard = live.lock();
        let row = guard.as_mut().unwrap();
        row.document["policy_json"] = json!("{}");
        row.revision = 12;
    }
    assert!(
        drift(&target(), &g, &state, &drivers, &Default::default())
            .await
            .unwrap()
            .has_drift
    );
    deploy(&g, &state, &drivers).await;
    let empty = ResourceGraph::new(vec![]).unwrap();
    let owner = live.lock().as_mut().unwrap().incarnation.take();
    assert!(
        apply(&target(), &empty, &state, &drivers, &Default::default())
            .await
            .is_err()
    );
    live.lock().as_mut().unwrap().incarnation = owner;
    deploy(&empty, &state, &drivers).await;
    assert!(live.lock().is_none());
}

#[tokio::test]
async fn check_destroy_rejects_s3_triggers_and_allows_esm_triggers() {
    let state = InMemoryStackState::new();
    let t = target();
    let lease = state
        .acquire_lease(&t, "h", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    // ESM trigger in inventory is allowed under destroy.
    state
        .journal(
            &t,
            &lease,
            JournalEntry::Committed {
                context: json!({"kind": "esm", "function": "worker"}),
                adopted: false,
                addr: ResourceAddr::new(ResourceKind::Trigger, "on-sqs"),
                id: "11111111-1111-4111-8111-111111111111".into(),
                digest: Digest("d1".into()),
                physical: "on-sqs".into(),
                deletion: DeletionPolicy::Delete,
                deps: vec![],
                bindings: vec![],
            },
        )
        .await
        .unwrap();
    let rec = state
        .commit(&t, &lease, 1, &Digest("s1".into()))
        .await
        .unwrap();
    assert!(check_destroy(&rec).is_ok());

    // S3 trigger in inventory blocks destroy with actionable message.
    state
        .journal(
            &t,
            &lease,
            JournalEntry::Committed {
                context: json!({"kind": "s3", "bucket": "shop-events", "bucketId": "b1"}),
                adopted: false,
                addr: ResourceAddr::new(ResourceKind::Trigger, "on-s3"),
                id: "b1/stack:shop:on-s3".into(),
                digest: Digest("d2".into()),
                physical: "on-s3".into(),
                deletion: DeletionPolicy::Delete,
                deps: vec![],
                bindings: vec![],
            },
        )
        .await
        .unwrap();
    let rec = state
        .commit(&t, &lease, 2, &Digest("s2".into()))
        .await
        .unwrap();
    let err = check_destroy(&rec).unwrap_err();
    assert!(
        err.to_string().contains("Remove S3 triggers"),
        "unexpected destroy error: {err}"
    );
}
