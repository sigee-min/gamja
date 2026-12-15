mod lifecycle;
use super::{
    Arc, Bytes, Duration, Full, HttpClient, HttpClientConfig, HttpServerConfig, IdVaultService,
    NamespaceCredentials, Response, Result, StatusCode, json, now_secs, serve_api_http, watch,
};
use auth::sigv4::{SigV4Request, SigV4Signer};
use contracts::{
    authz::Arn,
    headers,
    iam_actions::sqs as actions,
    sqs::{GetQueueAttributesReq, GetQueueUrlReq, SqsPort},
    stack_rpc::mutation::Effect,
};
use gamja_agent::{AgentConfig, AgentNode};
use gateway_kit::{
    http::test_support::ClusterTestPki,
    sigv4::{GatewaySigV4Authorizer, QuarantineMode, SigV4AuthzInput},
};
use http_body_util::BodyExt;
use model::time::Clock;
use pki::PeerRole;
use stack::engine::*;
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig,
    bootstrap::write_pki_files_atomic,
    public_client::{
        PublicClient,
        credentials::{CredentialError, CredentialProvider, Credentials},
    },
};

const REGION: &str = "us-east-1";
const ROLE: &str = "arn:gamja:iam::acme:role/TenantARole";

pub(super) struct Agent {
    clock: Arc<super::FakeClock>,
    _dir: tempfile::TempDir,
    config: AgentConfig,
    pub(super) node: AgentNode,
    pub(super) vault: AgentPool,
    queues: AgentPool,
}

impl Agent {
    pub(super) fn start() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("stack.img");
        drop(pool::Pool::create_image(
            &img,
            256 << 20,
            volume::Limits::default(),
        )?);
        let pki = ClusterTestPki::new();
        let ca = pki.ca_pem().as_bytes();
        let tls = dir.path().join("tls");
        let (cert, key) = pki.leaf_bytes(PeerRole::Agent, "stack-agent");
        write_pki_files_atomic(&tls, ca, &cert, &key)?;
        let mut config = AgentConfig::from_env_with(|k| match k {
            "GAMJA_NODE_ID" => Some("stack-agent".into()),
            "GAMJA_DEVICES" => Some(img.to_str().expect("path").into()),
            "GAMJA_AGENT_BIND" => Some("127.0.0.1:0".into()),
            "GAMJA_METRICS_BIND" => Some("off".into()),
            "GAMJA_TLS_DIR" => Some(tls.to_str().expect("path").into()),
            _ => None,
        })?;
        let clock = super::FakeClock::new_ms(now_secs() * 1000);
        let node = AgentNode::start_with_clock(config.clone(), clock.clone())?;
        config.network.rpc_bind = node.rpc_addr();
        let peer = |role| {
            let (cert, key) = pki.leaf_bytes(role, "client");
            AgentPool::direct(
                AgentEndpoint::direct(node.rpc_addr()),
                AgentPoolConfig::mtls(ca, &cert, &key)?,
            )
        };
        Ok(Self {
            clock,
            vault: peer(PeerRole::IdVault)?,
            queues: peer(PeerRole::GatewaySqs)?,
            _dir: dir,
            config,
            node,
        })
    }
}

struct Local(Credentials);
#[async_trait::async_trait]
impl CredentialProvider for Local {
    async fn credentials(&self) -> std::result::Result<Credentials, CredentialError> {
        Ok(self.0.clone())
    }
}
async fn local(svc: &IdVaultService, name: &str) -> Result<Arc<dyn CredentialProvider>> {
    let key = svc
        .authority
        .create_static_key_as_root(auth::static_key::CreateStaticKeyRequest {
            name: name.into(),
            namespace: Some("acme".into()),
            role_arn: Some(ROLE.into()),
            ..Default::default()
        })
        .await?;
    Ok(Arc::new(Local(Credentials {
        access_key_id: key.access_key,
        secret_access_key: key.secret_access_key,
        session_token: None,
        expires_at: None,
    })))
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

async fn queue(gateway: &GatewaySigV4Authorizer, req: SigV4Request<'_>) -> Result<Vec<u8>> {
    let body: serde_json::Value = serde_json::from_slice(req.body).expect("json");
    let url = body["QueueUrl"].as_str().unwrap_or_default();
    let parsed = contracts::sqs::parse_queue_url_parts(url, "root").ok();
    let name = body["QueueName"]
        .as_str()
        .or_else(|| {
            parsed
                .as_ref()
                .filter(|(ns, _)| ns == "acme")
                .map(|(_, n)| n.as_str())
        })
        .ok_or(model::Error::Unauthorized)?;
    assert!(matches!(name, "local" | "operator" | "work" | "keep"));
    let op = req.headers[headers::amz::TARGET].to_str().expect("target");
    let arn = Arn::sqs_queue(REGION, "acme", name).to_gamja_arn();
    let (action, effect) = match op {
        "AmazonSQS.CreateQueue" => (
            actions::CREATE_QUEUE,
            Some(Effect::CreateQueue {
                attributes: serde_json::from_value(body["Attributes"].clone()).expect("attrs"),
                tags: Default::default(),
            }),
        ),
        "AmazonSQS.GetQueueUrl" => (actions::GET_QUEUE_URL, None),
        "AmazonSQS.GetQueueAttributes" => (
            actions::GET_QUEUE_ATTRIBUTES,
            req.headers
                .contains_key(headers::STACK_MUTATION)
                .then_some(Effect::Recover),
        ),
        "AmazonSQS.SetQueueAttributes" => (
            actions::SET_QUEUE_ATTRIBUTES,
            Some(Effect::SetQueueAttributes(
                serde_json::from_value(body["Attributes"].clone()).expect("attrs"),
            )),
        ),
        "AmazonSQS.DeleteQueue" => (actions::DELETE_QUEUE, Some(Effect::Delete)),
        _ => return Err(model::Error::Unauthorized),
    };
    if let Some(effect) = effect {
        // IAM evidence expires at the next whole second. Start the real
        // authorization with room for the Agent's synchronous disk writes.
        let remaining = 1000 - model::time::now_ms() % 1000;
        if remaining < 350 {
            tokio::time::sleep(Duration::from_millis(remaining)).await;
        }
        return gateway
            .publish_stack(req, auth::authz::AuthzRequest::new(action, &arn), effect)
            .await;
    }
    gateway
        .verify_and_authorize_with_freshness(
            req,
            QuarantineMode::AlwaysBlock,
            now_secs(),
            SigV4AuthzInput {
                action: action.into(),
                resource_arn: arn,
                ..Default::default()
            },
            auth::VerificationFreshness::LiveControlPlane,
        )
        .await
        .map_err(|_| model::Error::Unauthorized)?;
    let sqs = gateway.stack_pool.as_ref().expect("pool").sqs_client()?;
    let value = if action == actions::GET_QUEUE_URL {
        let r = sqs
            .get_queue_url(&GetQueueUrlReq {
                namespace: "acme".into(),
                queue_name: name.into(),
                ..Default::default()
            })
            .await
            .map_err(|e| {
                assert_eq!(e.code, contracts::sqs::SqsErrorCode::NonExistentQueue);
                model::Error::NotFound
            })?;
        json!({"QueueUrl":r.queue_url})
    } else {
        let r = sqs
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: url.into(),
                attribute_names: vec!["All".into()],
            })
            .await
            .expect("read");
        json!({"Attributes":r.attributes,"GamjaRevision":r.revision,"GamjaGeneration":r.generation})
    };
    Ok(value.to_string().into_bytes())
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
    let verifier = super::FakeClock::new_ms(agent.clock.now_ms());
    let new_gateway = |agent: &Agent| {
        let tables = contracts::table::PlatformTableClient::from_unified(
            agent.node.table_router().expect("router"),
        );
        let pool = agent.queues.clone();
        let clock = verifier.clone();
        async move {
            let mut cfg = auth::Config::new("http://127.0.0.1:8084")?;
            cfg.network.allow_insecure_loopback = true;
            cfg.authz.security_max_staleness_secs = 3600;
            let auth::ReadonlyAuthorityOpen::Ready(auth) =
                auth::Authority::open_readonly_classified(tables, Box::new(cfg), clock).await?
            else {
                panic!("vault must be initialized before gateway startup")
            };
            auth.sync_authz_epoch()?;
            let mut g = GatewaySigV4Authorizer::new(REGION, &["sqs"], 300, Some(auth));
            g.stack_pool = Some(pool);
            Ok::<_, model::Error>(g)
        }
    };
    let gateway = Arc::new(parking_lot::Mutex::new(Some(new_gateway(&agent).await?)));
    let slot = gateway.clone();
    let (lost, mut replies) = tokio::sync::mpsc::unbounded_channel();
    let lose = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let drop_reply = lose.clone();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = calls.clone();
    let vault = svc.clone();
    let (stop, rx) = watch::channel(false);
    let server = tokio::spawn(serve_api_http(
        listener,
        None,
        HttpServerConfig::api(4, Duration::from_secs(5), Duration::from_millis(200)),
        rx,
        move |req, peer| {
            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let svc = vault.clone();
            let lost = lost.clone();
            let drop_reply = drop_reply.clone();
            let gateway = slot.lock().clone().expect("running");
            async move {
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
        ))
        .await?;
        let _ = stop.send(true);
        server.await.expect("server")?;
        return agent.node.shutdown();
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
        agent.clock.advance_secs(1);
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
        agent.clock.advance_secs(1);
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
        agent.node.shutdown()?;
        agent.node = AgentNode::start_with_clock(agent.config.clone(), agent.clock.clone())?;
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
    agent.node.shutdown()
}
