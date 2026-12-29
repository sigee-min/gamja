use super::{
    plane::{classify_function_plane, freshness_for_function_route, plane_rejection_response},
    service::GatewayService,
};
use crate::function::{FunctionGatewayConfig, auth_sigv4, s3_code::S3CodeClient};
use auth::{
    authz::{ServiceInvocationClaims, VerifiedServiceInvocation, mint_service_principal},
    sigv4::SigV4Request,
};
use bytes::Bytes;
use contracts::s3_events::{FUNCTION_S3_EVENT_INVOKE_PATH, FunctionS3EventInvocation};
use function::{
    FunctionError, FunctionResult,
    aws::{
        LambdaHttpRequest, LambdaHttpResponse, execute,
        router::{LambdaRoute, MatchedRequest, body_too_large},
        types::InvocationType,
        wire::X_AMZ_INVOCATION_TYPE,
    },
};
use gateway_kit::{
    ByteBudget,
    http::{
        BodyCollectError, BodyLimit, BodyReadError, ClusterTlsSlot, HttpServerConfig,
        collect_budgeted_body, request_id, serve_api_http, with_request_id_span,
    },
    plane::{PlaneClass, PlaneIsolation, PreAuthPermit},
    sigv4::{GatewaySigV4Authorizer, QuarantineMode},
};
use http::{Method, Request, Response, request::Parts};
use http_body_util::Full;
use hyper::body::{Body, Incoming};
use model::{Error, Result};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::watch,
    time::{Instant, timeout, timeout_at},
};

const MIN_BODY_BUDGET_BYTES: usize = 128 * 1024 * 1024;

enum StackAccess {
    Publish(auth::sigv4::stack::StackAllow),
    Observe(auth::sigv4::stack::StackAllow<contracts::stack_rpc::function::Observe>),
}

pub struct FunctionGatewayApp {
    service: Arc<GatewayService>,
    verifier: GatewaySigV4Authorizer,
    s3_client: S3CodeClient,
    plane: Arc<PlaneIsolation>,
    request_timeout: Duration,
    body_budget: Arc<ByteBudget>,
}

impl FunctionGatewayApp {
    pub fn new(
        service: Arc<GatewayService>,
        verifier: GatewaySigV4Authorizer,
        config: &FunctionGatewayConfig,
    ) -> Result<Arc<Self>> {
        let plane = PlaneIsolation::new(
            config
                .base
                .effective_plane_isolation(config.max_active_requests),
        )?;
        Self::with_plane(service, verifier, config, plane)
    }

    pub fn with_plane(
        service: Arc<GatewayService>,
        verifier: GatewaySigV4Authorizer,
        config: &FunctionGatewayConfig,
        plane: Arc<PlaneIsolation>,
    ) -> Result<Arc<Self>> {
        let request_timeout = Duration::from_secs(config.request_timeout_seconds);
        let body_budget = Arc::new(ByteBudget::new(
            config.max_body_bytes.max(MIN_BODY_BUDGET_BYTES),
        ));
        let s3_client = S3CodeClient::new(
            config.region.clone(),
            config.internal_gateways.s3_endpoint.as_deref(),
            request_timeout,
            Arc::clone(&body_budget),
        )?;
        Ok(Arc::new(Self {
            service,
            verifier,
            s3_client,
            plane,
            request_timeout,
            body_budget,
        }))
    }

    pub fn plane(&self) -> &Arc<PlaneIsolation> {
        &self.plane
    }

    pub(super) async fn drain(&self, remaining: Duration) -> Result<()> {
        let deadline = Instant::now() + remaining;
        timeout(remaining, self.plane.drain())
            .await
            .map_err(|_| Error::backend_message("Lambda requests exceeded the drain deadline"))?;
        self.service
            .shutdown_invocation_writer(deadline.saturating_duration_since(Instant::now()))
            .await;
        Ok(())
    }

    async fn handle(
        self: Arc<Self>,
        request: Request<Incoming>,
        peer: Option<SocketAddr>,
    ) -> LambdaHttpResponse {
        let (parts, body) = request.into_parts();
        let Ok(req_id) = request_id(&parts) else {
            return LambdaHttpResponse::empty(http::StatusCode::SERVICE_UNAVAILABLE);
        };
        let id = req_id.to_string();
        with_request_id_span(req_id, async move {
            self.handle_request(parts, body, peer, req_id, &id)
                .await
                .unwrap_or_else(|error| LambdaHttpResponse::error(&error, &id))
        })
        .await
    }

    async fn handle_request(
        self: Arc<Self>,
        parts: Parts,
        body: Incoming,
        peer: Option<SocketAddr>,
        req_id: contracts::RequestId,
        id: &str,
    ) -> FunctionResult<LambdaHttpResponse> {
        let deadline = Instant::now() + self.request_timeout;
        let preauth = match self.plane.try_acquire_preauth() {
            Ok(permit) => permit,
            Err(rej) => return Ok(plane_rejection_response(rej, id)),
        };
        let verified_peer = gateway_kit::http::verified_peer(&parts.extensions);
        let s3_event = parts.uri.path() == FUNCTION_S3_EVENT_INVOKE_PATH;
        if parts
            .headers
            .contains_key(contracts::headers::STACK_MUTATION)
            && (s3_event || self.verifier.has_service_invocation_headers(&parts.headers))
        {
            return Ok(LambdaHttpResponse::empty(http::StatusCode::FORBIDDEN));
        }
        if s3_event {
            if parts.method != Method::POST || parts.uri.query().is_some() {
                return Ok(LambdaHttpResponse::empty(http::StatusCode::NOT_FOUND));
            }
            if transport::authorize_function_s3_event(verified_peer).is_err() {
                return Ok(LambdaHttpResponse::empty(http::StatusCode::FORBIDDEN));
            }
        } else if verified_peer
            .is_some_and(|peer| peer.role == contracts::controller::PeerRole::Agent)
        {
            return Ok(LambdaHttpResponse::empty(http::StatusCode::FORBIDDEN));
        } else if !self.verifier.has_service_invocation_headers(&parts.headers) {
            match timeout_at(
                deadline,
                self.verifier.has_active_credential(&parts.headers),
            )
            .await
            {
                Ok(Ok(true)) => {}
                Ok(Ok(false)) => {
                    return Err(FunctionError::AccessDenied(
                        "Missing or invalid AWS credentials".into(),
                    ));
                }
                Ok(Err(error)) => return Err(FunctionError::from(error)),
                Err(_) => return Err(deadline_error()),
            }
        }
        let transport = self.verifier.resolve_edge_transport(
            peer.map(|addr| addr.ip()),
            verified_peer,
            &parts.headers,
        );
        let matched = MatchedRequest::new(LambdaHttpRequest {
            request_id: id.to_owned(),
            method: parts.method,
            path: parts.uri.path().to_owned(),
            query: parts.uri.query().unwrap_or_default().to_owned(),
            headers: parts.headers,
            body: Bytes::new(),
        });
        let exact_size = body.size_hint().exact();
        let limit = matched.body_limit(self.service.policy(), exact_size)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        let budgeted = collect_budgeted_body(
            body,
            exact_size,
            BodyLimit::Upfront(limit),
            &self.body_budget,
            remaining,
        )
        .await
        .map_err(|err| map_body_collect_err(err, limit))?;
        let req = matched.with_body(budgeted.clone_bytes());
        // Keep tracking invocations and writes if the connection drops or the response times out.
        let task = tokio::spawn(with_request_id_span(req_id, async move {
            let _budgeted = budgeted;
            if s3_event {
                self.dispatch_s3_event(preauth, req, req_id, transport)
                    .await
            } else {
                self.dispatch(preauth, req, req_id, transport).await
            }
        }));
        match timeout_at(deadline, task).await {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => Err(FunctionError::Service(error.to_string())),
            Err(_) => Err(deadline_error()),
        }
    }

    async fn dispatch(
        &self,
        preauth: PreAuthPermit,
        matched: MatchedRequest,
        req_id: contracts::RequestId,
        transport: gateway_kit::security::FrontDoorTransport,
    ) -> FunctionResult<LambdaHttpResponse> {
        let req = matched.request();
        if self.verifier.has_service_invocation_headers(&req.headers) {
            if req.headers.contains_key(contracts::headers::STACK_MUTATION) {
                return Ok(LambdaHttpResponse::empty(http::StatusCode::FORBIDDEN));
            }
            return self
                .dispatch_service_invocation(preauth, matched, req_id, transport)
                .await;
        }
        let kind = matched.plane_kind();
        let plane_class = classify_function_plane(kind);
        let freshness = freshness_for_function_route(kind);
        let sig_request = SigV4Request {
            method: req.method.as_str(),
            path: &req.path,
            query: &req.query,
            headers: &req.headers,
            body: &req.body,
        };
        // POST includes Invoke, which can produce side effects through the execution role.
        let is_write = req.method != Method::GET;
        let session = self
            .verifier
            .verify_session_at_with_freshness(
                sig_request,
                QuarantineMode::WriteOrConfiguredReads { is_write },
                model::time::now_secs(),
                freshness,
            )
            .await
            .map_err(auth_sigv4::map_error)?;
        let signed = req
            .headers
            .contains_key(contracts::headers::STACK_MUTATION)
            .then(|| req.clone());
        let classified = matched.classify(self.service.region(), session.namespace())?;
        let stack = if let Some(raw) = signed {
            let route = classified.authorization();
            if route.target_function_arn.is_some() {
                return Ok(LambdaHttpResponse::empty(http::StatusCode::FORBIDDEN));
            }
            let request = SigV4Request {
                method: raw.method.as_str(),
                path: &raw.path,
                query: &raw.query,
                headers: &raw.headers,
                body: &raw.body,
            };
            let mut check = auth::authz::AuthzRequest::new(route.action, &route.resource_arn);
            check.source_ip = transport.source_ip;
            check.secure_transport = transport.secure_transport;
            let allow = if raw
                .headers
                .get(contracts::headers::STACK_MUTATION)
                .is_some_and(|v| {
                    v.as_bytes()
                        .starts_with(contracts::stack_rpc::function::Observe::PREFIX.as_bytes())
                }) {
                if !matches!(classified.route(), LambdaRoute::GetFunction(t) if t.qualifier.is_none())
                {
                    return Ok(LambdaHttpResponse::empty(http::StatusCode::FORBIDDEN));
                }
                self.verifier
                    .authorize_function_read(request, check)
                    .await
                    .map(StackAccess::Observe)
            } else {
                self.verifier
                    .authorize_stack(request, check, |_, _| async { Ok(None) })
                    .await
                    .map(StackAccess::Publish)
            };
            let Ok(allow) = allow else {
                return Ok(LambdaHttpResponse::empty(http::StatusCode::FORBIDDEN));
            };
            let caller = match &allow {
                StackAccess::Publish(a) => a.caller(),
                StackAccess::Observe(a) => a.caller(),
            };
            if !session
                .session
                .authz_principal()
                .is_some_and(|p| p.arn() == caller.arn() && p.userid() == caller.userid())
            {
                return Ok(LambdaHttpResponse::empty(http::StatusCode::FORBIDDEN));
            }
            Some(allow)
        } else {
            None
        };
        let resource_policy = match classified.route() {
            LambdaRoute::Invoke { target, .. } => {
                self.service
                    .get_effective_policy_json(session.namespace(), target)
                    .await?
            }
            _ => None,
        };
        auth_sigv4::authorize(
            &self.verifier,
            &session,
            classified.authorization().clone(),
            resource_policy,
            transport,
            Some(req_id),
            freshness,
        )
        .await?;
        let _plane_permit = match preauth.handoff(plane_class) {
            Ok(permit) => permit,
            Err(rej) => return Ok(plane_rejection_response(rej, &req_id.to_string())),
        };
        let s3_fetcher = classified.s3_fetcher(|| self.s3_client.for_session(&session));
        if let Some(allow) = stack {
            let body = match allow {
                StackAccess::Publish(a)
                    if a.context().kind
                        == contracts::stack_rpc::mutation::Kind::EventSourceMapping =>
                {
                    Box::pin(self.stack_esm(a, classified)).await?
                }
                allow => {
                    Box::pin(self.stack_function(allow, classified, s3_fetcher.as_deref())).await?
                }
            };
            return Ok(LambdaHttpResponse {
                status: http::StatusCode::OK,
                headers: Default::default(),
                body,
            });
        }
        Ok(execute(&self.service, classified, s3_fetcher).await)
    }

    async fn stack_function(
        &self,
        allow: StackAccess,
        request: function::aws::router::ClassifiedLambdaRequest,
        fetcher: Option<&dyn function::ports::S3CodeFetcher>,
    ) -> FunctionResult<Bytes> {
        use contracts::stack_rpc::{
            self,
            function::CodeBinding,
            mutation::{Action, Effect, ServiceReply},
        };
        let allow = match allow {
            StackAccess::Publish(a) => a,
            StackAccess::Observe(a) => {
                let read = a.context().clone();
                let pool = self.verifier.stack_pool.as_ref().ok_or_else(|| {
                    FunctionError::Service("stack observation unavailable".into())
                })?;
                let row = pool.observe_stack_function(a.into_evaluation()).await?;
                let result = row
                    .map(|r| self.service.observe_stack(&read, r))
                    .transpose()?;
                return Ok(Bytes::from(stack_rpc::encode(&result)?));
            }
        };
        let digest = match allow.context().function_code()? {
            CodeBinding::Inspect => {
                let digest = self
                    .service
                    .inspect_stack_code(request, allow.context(), fetcher)
                    .await?;
                return Ok(Bytes::from(stack_rpc::encode(
                    &ServiceReply::FunctionCodeDigest(digest),
                )?));
            }
            CodeBinding::Pinned(digest) => Some(digest.to_owned()),
            CodeBinding::InlineOrAbsent => None,
        };
        let pool = self
            .verifier
            .stack_pool
            .as_ref()
            .ok_or_else(|| FunctionError::Service("stack publication unavailable".into()))?;
        let recover = allow.context().action == Action::Recover;
        let mut reply = publish_stack_with_receipt(
            pool,
            allow.into_evaluation(),
            if recover {
                Effect::Recover
            } else {
                Effect::InspectReceipt
            },
            !recover,
            |eval| async move {
                let c = eval.context.clone();
                self.service
                    .publish_stack(request, &c, fetcher, |image| {
                        publish_stack_effect(pool, eval, Effect::Function(Box::new(image)))
                    })
                    .await
            },
        )
        .await?;
        // InspectReceipt matches the entire intent, including the pin. Never
        // resolve the mutable key again to answer a committed retry.
        if let (Some(code_sha256), ServiceReply::Published(incarnation)) = (digest, &reply) {
            reply = ServiceReply::PublishedFunction {
                incarnation: incarnation.clone(),
                code_sha256,
            };
        }
        Ok(Bytes::from(stack_rpc::encode(&reply)?))
    }

    async fn stack_esm(
        &self,
        allow: auth::sigv4::stack::StackAllow,
        request: function::aws::router::ClassifiedLambdaRequest,
    ) -> FunctionResult<Bytes> {
        use contracts::stack_rpc::{
            self,
            mutation::{Action, Effect},
        };
        use function::aws::{esm_router::EsmRoute, router::LambdaRoute};
        let pool = self
            .verifier
            .stack_pool
            .as_ref()
            .ok_or_else(|| FunctionError::Service("stack publication unavailable".into()))?;
        let recover = allow.context().action == Action::Recover;
        let initial_effect = if recover {
            let LambdaRoute::EventSourceMapping(EsmRoute::Get(uuid)) = request.route() else {
                return Err(FunctionError::AccessDenied(
                    "invalid EventSourceMapping recovery route".into(),
                ));
            };
            Effect::RecoverEsm(uuid.clone())
        } else {
            Effect::InspectReceipt
        };
        let reply = publish_stack_with_receipt(
            pool,
            allow.into_evaluation(),
            initial_effect,
            !recover,
            |eval| async move {
                let c = eval.context.clone();
                self.service
                    .publish_stack_esm(request, &c, |image| {
                        publish_stack_effect(
                            pool,
                            eval,
                            Effect::EventSourceMapping(Box::new(image)),
                        )
                    })
                    .await
            },
        )
        .await?;
        Ok(Bytes::from(stack_rpc::encode(&reply)?))
    }

    async fn dispatch_service_invocation(
        &self,
        preauth: PreAuthPermit,
        matched: MatchedRequest,
        req_id: contracts::RequestId,
        transport: gateway_kit::security::FrontDoorTransport,
    ) -> FunctionResult<LambdaHttpResponse> {
        let req = matched.request();
        if !req.query.is_empty() {
            return Err(FunctionError::AccessDenied(
                "service invocations do not permit query parameters".into(),
            ));
        }
        let invocation_type = req
            .headers
            .get(X_AMZ_INVOCATION_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !matches!(invocation_type, "Event" | "DryRun") {
            return Err(FunctionError::AccessDenied(
                "service invocations require X-Amz-Invocation-Type Event or DryRun".into(),
            ));
        }
        let verified = self
            .verifier
            .verify_service_invocation_at(
                req.method.as_str(),
                &req.path,
                invocation_type,
                &req.headers,
                &req.body,
                model::time::now_secs(),
            )
            .map_err(auth_sigv4::map_error)?;
        self.dispatch_verified_service(preauth, matched, req_id, transport, verified)
            .await
    }

    async fn dispatch_s3_event(
        &self,
        preauth: PreAuthPermit,
        matched: MatchedRequest,
        req_id: contracts::RequestId,
        transport: gateway_kit::security::FrontDoorTransport,
    ) -> FunctionResult<LambdaHttpResponse> {
        let req = matched.request();
        let invocation: FunctionS3EventInvocation = serde_json::from_slice(&req.body)
            .map_err(|_| FunctionError::invalid("invalid S3 event invocation"))?;
        if contracts::validation::validate_bucket_name(&invocation.bucket).is_err() {
            return Err(FunctionError::invalid("invalid S3 source bucket"));
        }
        let source_account = invocation
            .source_account
            .clone()
            .ok_or_else(|| FunctionError::AccessDenied("OwnerUnverified".into()))?;
        let service_principal = "s3.amazonaws.com";
        let principal = mint_service_principal(service_principal, &source_account)
            .map_err(|_| FunctionError::AccessDenied("OwnerUnverified".into()))?;
        let verified = VerifiedServiceInvocation {
            principal,
            claims: ServiceInvocationClaims {
                service_principal: service_principal.to_owned(),
                source_arn: invocation.source_bucket_arn(),
                source_account,
            },
        };
        let target = model::encoding::uri_encode(invocation.function_arn.as_bytes());
        let mut req = LambdaHttpRequest {
            request_id: req.request_id.clone(),
            method: Method::POST,
            path: format!("/2015-03-31/functions/{target}/invocations"),
            query: String::new(),
            headers: http::HeaderMap::new(),
            body: Bytes::from(invocation.payload_json),
        };
        req.headers.insert(
            X_AMZ_INVOCATION_TYPE,
            http::HeaderValue::from_static("Event"),
        );
        let req = MatchedRequest::new(req);
        req.body_limit(self.service.policy(), Some(req.request().body.len() as u64))?;
        self.dispatch_verified_service(preauth, req, req_id, transport, verified)
            .await
    }

    async fn dispatch_verified_service(
        &self,
        preauth: PreAuthPermit,
        matched: MatchedRequest,
        req_id: contracts::RequestId,
        transport: gateway_kit::security::FrontDoorTransport,
        verified: VerifiedServiceInvocation,
    ) -> FunctionResult<LambdaHttpResponse> {
        let source_ns = verified.claims.source_account.clone();
        let classified = matched.classify(self.service.region(), &source_ns)?;
        let target = match classified.route() {
            LambdaRoute::Invoke { target, input }
                if matches!(
                    input.invocation_type,
                    InvocationType::Event | InvocationType::DryRun
                ) =>
            {
                target
            }
            _ => {
                return Err(FunctionError::AccessDenied(
                    "service principals may only invoke functions asynchronously or via DryRun"
                        .into(),
                ));
            }
        };
        let resource_policy = self
            .service
            .get_effective_policy_json(&source_ns, target)
            .await?;
        auth_sigv4::authorize_service(
            &self.verifier,
            &verified,
            classified.authorization().clone(),
            resource_policy,
            transport,
            Some(req_id),
        )
        .await?;
        let _plane_permit = match preauth.handoff(PlaneClass::Data) {
            Ok(permit) => permit,
            Err(rej) => return Ok(plane_rejection_response(rej, &req_id.to_string())),
        };
        Ok(execute(&self.service, classified, None).await)
    }
}

async fn publish_stack_with_receipt<F, Fut>(
    pool: &transport::AgentPool,
    evaluation: contracts::stack_rpc::mutation::Evaluated,
    initial_effect: contracts::stack_rpc::mutation::Effect,
    publish_if_missing: bool,
    publish: F,
) -> FunctionResult<contracts::stack_rpc::mutation::ServiceReply>
where
    F: FnOnce(contracts::stack_rpc::mutation::Evaluated) -> Fut,
    Fut: std::future::Future<Output = FunctionResult<String>>,
{
    use contracts::stack_rpc::mutation::{ServiceCall, ServiceReply};
    let call = ServiceCall {
        evaluation,
        effect: initial_effect,
    };
    let reply = pool.publish_stack_resource(&call).await?;
    if publish_if_missing && matches!(reply, ServiceReply::Missing) {
        let id = publish(call.evaluation).await?;
        Ok(ServiceReply::Published(id))
    } else {
        Ok(reply)
    }
}

async fn publish_stack_effect(
    pool: &transport::AgentPool,
    evaluation: contracts::stack_rpc::mutation::Evaluated,
    effect: contracts::stack_rpc::mutation::Effect,
) -> FunctionResult<String> {
    use contracts::stack_rpc::mutation::{ServiceCall, ServiceReply};
    match pool
        .publish_stack_resource(&ServiceCall { evaluation, effect })
        .await?
    {
        ServiceReply::Published(id) => Ok(id),
        _ => Err(FunctionError::Service(
            "unconfirmed stack publication".into(),
        )),
    }
}

fn map_body_collect_err(err: BodyCollectError, limit: usize) -> FunctionError {
    match err {
        BodyCollectError::BudgetExhausted => {
            FunctionError::TooManyRequests("Gateway in-flight body budget exhausted".into())
        }
        BodyCollectError::Read(BodyReadError::TooLarge) => body_too_large(limit),
        BodyCollectError::Read(BodyReadError::TimedOut) => deadline_error(),
        BodyCollectError::Read(BodyReadError::StreamFailed) => {
            FunctionError::invalid("Could not read Lambda request body")
        }
    }
}

fn deadline_error() -> FunctionError {
    FunctionError::Service("Lambda gateway request timed out".into())
}

/// Serve the Function API and its peer mTLS S3 event route.
pub async fn serve_http(
    listener: TcpListener,
    tls: Option<ClusterTlsSlot>,
    app: Arc<FunctionGatewayApp>,
    max_connections: usize,
    header_timeout: Duration,
    drain_timeout: Duration,
    stopping: watch::Receiver<bool>,
) -> Result<()> {
    serve_api_http(
        listener,
        tls,
        HttpServerConfig::api(max_connections, header_timeout, drain_timeout).with_allowed_roles([
            contracts::controller::PeerRole::Edge,
            contracts::controller::PeerRole::GatewayS3,
            contracts::controller::PeerRole::Agent,
        ]),
        stopping,
        move |request, peer| {
            let app = Arc::clone(&app);
            async move {
                let response = app.handle(request, peer).await;
                let mut http = Response::new(Full::<Bytes>::new(response.body));
                *http.status_mut() = response.status;
                *http.headers_mut() = response.headers;
                http
            }
        },
    )
    .await
}
