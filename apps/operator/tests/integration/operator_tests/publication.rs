mod lifecycle;
use super::{
    Arc, Bytes, Duration, Full, HttpClient, HttpClientConfig, HttpServerConfig, IdVaultService,
    NamespaceCredentials, Response, Result, StatusCode, json, now_secs, serve_api_http, watch,
};
use crate::support::{
    TestAgent, execute_sqs_gateway_op, open_sqs_gateway, static_credentials_provider,
};
use auth::sigv4::{SigV4Request, SigV4Signer};
use contracts::{
    headers,
    sqs::{GetQueueAttributesReq, GetQueueUrlReq, SqsPort},
};
use http_body_util::BodyExt;
use model::time::Clock;
use pki::PeerRole;
use stack::engine::*;
use transport::{
    AgentPool,
    public_client::{PublicClient, credentials::CredentialProvider},
};

const REGION: &str = "us-east-1";
const ROLE: &str = "arn:gamja:iam::acme:role/TenantARole";

#[derive(Default)]
struct Faults {
    create: parking_lot::Mutex<Option<(StatusCode, &'static [u8])>>,
    registry_read: parking_lot::Mutex<bool>,
    /// Registry mutations and queue deletions the server was asked for.
    writes: std::sync::atomic::AtomicUsize,
}

pub(super) struct Agent {
    pub(super) inner: TestAgent,
    pub(super) vault: AgentPool,
    queues: AgentPool,
}

impl Agent {
    pub(super) fn start() -> Result<Self> {
        let inner = TestAgent::start("stack-agent", 256 << 20, now_secs() * 1000)?;
        let vault = inner.peer(PeerRole::IdVault)?;
        let queues = inner.peer(PeerRole::GatewaySqs)?;
        Ok(Self {
            inner,
            vault,
            queues,
        })
    }
}

async fn local(svc: &IdVaultService, name: &str) -> Result<Arc<dyn CredentialProvider>> {
    static_credentials_provider(svc, name, "acme", ROLE).await
}

struct Fence(StackTarget, Lease);
#[async_trait::async_trait]
impl MutationFence for Fence {
    fn target(&self) -> &StackTarget {
        &self.0
    }
    fn lease(&self) -> Lease {
        self.1.clone()
    }
    async fn checkpoint(&self) -> std::result::Result<(), StateError> {
        Ok(())
    }
}

async fn queue(
    gateway: &gateway_kit::sigv4::GatewaySigV4Authorizer,
    req: SigV4Request<'_>,
) -> Result<Vec<u8>> {
    execute_sqs_gateway_op(gateway, "acme", REGION, now_secs(), req, |name| {
        assert!(matches!(name, "local" | "operator" | "work" | "keep"))
    })
    .await
}

pub(super) async fn exercise(
    mut agent: Agent,
    svc: &Arc<IdVaultService>,
    creds: &Arc<NamespaceCredentials>,
    other: &NamespaceCredentials,
    registry: &str,
    lifecycle: bool,
) -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    // The in-process verifier reads the Agent's authoritative tables directly.
    // Publication still crosses the GatewaySqs mTLS boundary on every attempt.
    let verifier = super::ManualClock::arc(agent.inner.clock.now_ms());
    let new_gateway = async |agent: &Agent| {
        open_sqs_gateway(
            &agent.inner.node,
            "http://127.0.0.1:8084",
            REGION,
            agent.queues.clone(),
            verifier.clone(),
        )
        .await
    };
    let gateway = Arc::new(parking_lot::Mutex::new(Some(new_gateway(&agent).await?)));
    let slot = gateway.clone();
    let (lost, mut replies) = tokio::sync::mpsc::unbounded_channel();
    let lose = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let drop_reply = lose.clone();
    let faults: Arc<Faults> = Arc::default();
    let fault = faults.clone();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = calls.clone();
    let indexed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let vault = svc.clone();
    let (stop, rx) = watch::channel(false);
    let server = tokio::spawn(serve_api_http(
        listener,
        None,
        // Keep idle fixture sockets out of the next reconcile.
        HttpServerConfig::api(4, Duration::from_secs(5), Duration::from_millis(200))
            .with_http1_reuse_reserve(0),
        rx,
        move |req, peer| {
            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let svc = vault.clone();
            let lost = lost.clone();
            let drop_reply = drop_reply.clone();
            let fault = fault.clone();
            let indexed = indexed.clone();
            let gateway = slot.lock().clone().expect("running");
            async move {
                let target = req.headers().get(headers::amz::TARGET);
                if target.is_some_and(|v| v == "AmazonSQS.DeleteQueue") {
                    fault
                        .writes
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                if req
                    .uri()
                    .path()
                    .starts_with(contracts::public_api::STACK_PATH)
                {
                    use contracts::stack_rpc::{self, Call, Operation::GetDeployment};
                    let (parts, body) = req.into_parts();
                    let bytes = body.collect().await.expect("registry body").to_bytes();
                    let call: Call<stack::registry::Registry> =
                        stack_rpc::decode(&bytes).expect("registry call");
                    if !matches!(call.op, GetDeployment { .. }) {
                        fault
                            .writes
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    if std::mem::take(&mut *fault.registry_read.lock()) {
                        assert!(matches!(
                            call.op,
                            GetDeployment {
                                state_only: false,
                                ..
                            }
                        ));
                        return Response::builder()
                            .status(StatusCode::SERVICE_UNAVAILABLE)
                            .body(Full::new(Bytes::new()))
                            .expect("registry unavailable");
                    }
                    let req = http::Request::from_parts(parts, Full::new(bytes));
                    let ip = peer.map(|a| a.ip());
                    return id_vault::http::handle_http_body(svc, req, ip, None).await;
                }
                if req.uri().path() == "/operator-docs" {
                    use contracts::stack_rpc::{
                        self,
                        mutation::{Action, MutationContext, ServiceReply},
                    };
                    use std::sync::atomic::Ordering::SeqCst;
                    let (parts, body) = req.into_parts();
                    let mut reply = Response::builder();
                    let bytes = match parts.method {
                        http::Method::HEAD => {
                            reply = reply
                                .header(headers::RESOURCE_INCARNATION, "91:1")
                                .header(headers::RESOURCE_REVISION, "1")
                                .header(headers::BUCKET_OWNER_GENERATION, "1");
                            vec![]
                        }
                        http::Method::GET => {
                            let on = indexed.load(SeqCst);
                            json!({"bucket":"operator-docs","policy_id":"bucket.operator-docs","target_table":"rag.operator-docs","enabled":on,
                                "revision":u64::from(on),"incarnation":on.then_some("01ARZ3NDEKTSV4RRFFQ69G5FAV"),
                                "state":"ready","indexed":1,"pending":0,"failed":0,"generation":0,"provider_fingerprint":"","max_object_bytes":1}).to_string().into_bytes()
                        }
                        http::Method::PUT => {
                            let body = body.collect().await.expect("body").to_bytes();
                            let header = &parts.headers[headers::STACK_MUTATION];
                            let c =
                                MutationContext::decode(header.to_str().expect("context"), &body)
                                    .expect("signed PUT");
                            assert_eq!(parts.uri.query(), Some("gamja-auto-index"));
                            let on = c.action == Action::Create;
                            assert!(on || matches!(c.action, Action::DisableRetain(_)));
                            assert_ne!(indexed.swap(on, SeqCst), on);
                            stack_rpc::encode(&ServiceReply::Published("91:1".into()))
                                .expect("reply")
                        }
                        _ => panic!("unexpected bucket mutation"),
                    };
                    return reply.body(Full::new(bytes.into())).expect("response");
                }
                if !req
                    .headers()
                    .get(headers::amz::TARGET)
                    .is_some_and(|v| v.as_bytes().starts_with(b"AmazonSQS."))
                {
                    return id_vault::http::handle_hyper_request(
                        svc,
                        req,
                        peer.map(|a| a.ip()),
                        None,
                    )
                    .await;
                }
                let (parts, body) = req.into_parts();
                let bytes = body.collect().await.expect("body").to_bytes();
                if parts
                    .headers
                    .get(headers::amz::TARGET)
                    .map(|v| v.as_bytes())
                    == Some(b"AmazonSQS.CreateQueue")
                    && let Some((status, payload)) = fault.create.lock().take()
                {
                    return Response::builder()
                        .status(status)
                        .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
                        .body(Full::new(Bytes::from_static(payload)))
                        .expect("fault response");
                }
                let request = SigV4Request {
                    method: parts.method.as_str(),
                    path: parts.uri.path(),
                    query: "",
                    headers: &parts.headers,
                    body: &bytes,
                };
                match queue(&gateway, request).await {
                    Ok(bytes)
                        if request.headers[headers::amz::TARGET] == "AmazonSQS.CreateQueue"
                            && drop_reply.swap(false, std::sync::atomic::Ordering::SeqCst) =>
                    {
                        let contracts::stack_rpc::mutation::ServiceReply::Published(id) =
                            contracts::stack_rpc::decode(&bytes).expect("reply")
                        else {
                            panic!("missing receipt")
                        };
                        lost.send(id).expect("capture");
                        Response::builder()
                            .status(StatusCode::BAD_GATEWAY)
                            .body(Full::new(Bytes::new()))
                            .expect("lost response")
                    }
                    Ok(bytes) => Response::new(Full::new(Bytes::from(bytes))),
                    Err(model::Error::NotFound) => Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .body(Full::new(Bytes::from_static(
                            br#"{"__type":"QueueDoesNotExist"}"#,
                        )))
                        .expect("missing"),
                    Err(model::Error::Unauthorized) => Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .body(Full::new(Bytes::new()))
                        .expect("response"),
                    Err(e) => panic!("unexpected gateway error {e}"),
                }
            }
        },
    ));
    let operator: Arc<dyn CredentialProvider> =
        creds.for_namespace("tenant-a", ROLE).expect("operator");
    let second: Arc<dyn CredentialProvider> = other
        .for_namespace("tenant-a", ROLE)
        .expect("second operator");
    assert!(
        operator.credentials().await.expect("session").access_key_id
            != second.credentials().await.expect("session").access_key_id
    );
    let client = |endpoint: &str, provider: Arc<dyn CredentialProvider>| {
        Arc::new(
            PublicClient::new(
                endpoint,
                REGION,
                provider,
                Arc::new(SigV4Signer),
                HttpClient::new(HttpClientConfig::default()).expect("http"),
            )
            .expect("client"),
        )
    };

    if lifecycle {
        Box::pin(lifecycle::exercise(
            &calls,
            &agent,
            creds,
            &endpoint,
            client(&endpoint, operator.clone()),
            client(&endpoint, local(svc, "cli").await?),
            &faults,
        ))
        .await?;
        let _ = stop.send(true);
        server.await.expect("server")?;
        return agent.inner.node.shutdown();
    }
    for (name, provider, other) in [
        (
            "local",
            local(svc, "local").await?,
            local(svc, "other").await?,
        ),
        ("operator", operator, second),
    ] {
        let foreign = stack_client::DriverSet::standard(client(&endpoint, other));
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()).finish()?;
        let state =
            stack_client::StackRegistryClient::public(client(registry, provider.clone()), gz);
        let drivers = stack_client::DriverSet::standard(client(&endpoint, provider));
        let d = drivers.get(ResourceKind::Queue).expect("driver");
        let t = StackTarget::new("acme", name, "main");
        let ttl = Duration::from_secs(60);
        let l = state
            .acquire_lease(&t, "one", LeaseIntent::Apply, ttl)
            .await
            .expect("acquire");
        // Renewal must issue a distinct expiry for the swapped-token check.
        agent.inner.clock.advance_secs(1);
        verifier.advance_secs(1);
        let mut fence = Fence(
            t.clone(),
            state.renew_lease(&t, &l, ttl).await.expect("renew"),
        );
        let node = |delay: &str| {
            ResourceNode::new(
                ResourceAddr::new(ResourceKind::Queue, name),
                name,
                json!({"name":name,"attributes":{"DelaySeconds":delay}}),
                vec![],
                DeletionPolicy::Delete,
                false,
            )
            .expect("queue")
        };
        let n = node("1");
        let op = canonical_json_digest(&(&t, fence.1.acquisition_id(), &n.addr, PendingOp::Create))
            .expect("identity");
        let denied = foreign.get(ResourceKind::Queue).expect("driver");
        let absent = async |agent: &Agent| {
            let err = agent
                .queues
                .sqs_client()
                .expect("sqs")
                .get_queue_url(&GetQueueUrlReq {
                    namespace: "acme".into(),
                    queue_name: name.into(),
                    ..Default::default()
                })
                .await
                .expect_err("no unauthorized or residual queue");
            assert_eq!(err.code, contracts::sqs::SqsErrorCode::NonExistentQueue);
        };
        let mut swapped = fence.lease();
        swapped.token = swapped
            .token
            .replace(swapped.sealed_token()?, l.sealed_token()?);
        for invalid in [
            swapped,
            Lease {
                expires_at_ms: fence.1.expires_at_ms + 1,
                ..fence.lease()
            },
            Lease {
                token: l.sealed_token()?.into(),
                ..fence.lease()
            },
        ] {
            let bad = Fence(t.clone(), invalid);
            assert!(matches!(
                d.create(&n, &[], &op, &bad).await,
                Err(DriverError::AccessDenied { .. })
            ));
        }
        assert!(matches!(
            denied.create(&n, &[], &op, &fence).await,
            Err(DriverError::AccessDenied { .. })
        ));
        // An Allow expires at the next whole second. Deliver it exactly
        // at that boundary while the lease is still live.
        agent.inner.clock.advance_secs(1);
        assert!(matches!(
            d.recover_create(&n, &op, &[], Some(&fence)).await,
            Err(DriverError::AccessDenied { .. })
        ));
        verifier.advance_secs(1);
        assert!(matches!(
            d.recover_create(&n, &op, &[], Some(&fence)).await,
            Ok(Live::Absent)
        ));
        absent(&agent).await;
        lose.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            d.create(&n, &[], &op, &fence).await,
            Err(DriverError::Failed { .. })
        ));
        let id = PhysicalId(replies.try_recv().expect("committed before loss"));
        assert!(matches!(
            denied.recover_create(&n, &op, &[], Some(&fence)).await,
            Err(DriverError::AccessDenied { .. })
        ));
        gateway.lock().take();
        agent.inner.node.shutdown()?;
        agent.inner.node = gamja_agent::AgentNode::start_with_clock(
            agent.inner.config.clone(),
            agent.inner.clock.clone(),
        )?;
        let fresh = new_gateway(&agent).await?;
        *gateway.lock() = Some(fresh);
        fence.1 = state
            .renew_lease(&t, &fence.1, ttl)
            .await
            .expect("renew after restart");
        assert_eq!(l.acquisition_id(), fence.1.acquisition_id());

        let Live::Present {
            id: found,
            observed,
            ..
        } = d
            .recover_create(&n, &op, &[], Some(&fence))
            .await
            .expect("recover")
        else {
            panic!("missing")
        };
        assert_eq!(found, id);
        assert_eq!(d.create(&n, &[], &op, &fence).await.expect("retry"), id);
        assert!(matches!(
            denied.recover_create(&n, &op, &[], Some(&fence)).await,
            Err(DriverError::AccessDenied { .. })
        ));
        let next = node("2");
        let update = canonical_json_digest(&(
            &t,
            fence.1.acquisition_id(),
            &next.addr,
            PendingOp::Update { id: id.clone() },
        ))
        .expect("update operation");
        d.update(&next, &id, &update, &d.diff(&next, &observed), &[], &fence)
            .await
            .expect("update");
        let Live::Present { observed, .. } = d
            .describe(&next, Some(&id), &mut Default::default())
            .await
            .expect("updated")
        else {
            panic!("missing update")
        };
        assert_eq!(observed["attributes"]["DelaySeconds"], "2");
        d.delete(&next, &id, None, &fence).await.expect("delete");
        state.commit(&t, &fence.1, 1, &op).await.expect("commit");
        state.release_lease(&t, &fence.1).await.expect("release");
        assert!(matches!(
            d.create(&n, &[], &op, &fence).await,
            Err(DriverError::AccessDenied { .. })
        ));
        let destroy = state.managed("cli".into(), true, true);
        let replacement = Fence(
            t.clone(),
            destroy
                .acquire_lease(&t, "one", LeaseIntent::Apply, ttl)
                .await
                .expect("takeover"),
        );
        assert_ne!(replacement.1.acquisition_id(), l.acquisition_id());
        for rejected in [&fence, &replacement] {
            assert!(matches!(
                d.create(&n, &[], &op, rejected).await,
                Err(DriverError::AccessDenied { .. })
            ));
        }
        absent(&agent).await;
        if name == "operator" {
            svc.authority
                .replace_admin_issuers(vec![], || async {
                    let mut runtime = contracts::ops::ExternalAuthRuntimeConfig::default();
                    runtime.config.revision = u64::MAX;
                    Ok(runtime)
                })
                .await?;
            assert!(matches!(
                d.recover_create(&n, &op, &[], Some(&replacement)).await,
                Err(DriverError::AccessDenied { .. })
            ));
            assert!(destroy.release_lease(&t, &replacement.1).await.is_err());
        } else {
            destroy
                .release_lease(&t, &replacement.1)
                .await
                .expect("release destroy");
        }
    }
    let _ = stop.send(true);
    server.await.expect("server")?;
    agent.inner.node.shutdown()
}
