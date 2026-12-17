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
    FunctionError,
    aws::{
        LambdaHttpRequest, LambdaHttpResponse, execute,
        router::{LambdaRoute, MatchedRequest, body_too_large},
        types::InvocationType,
        wire::X_AMZ_INVOCATION_TYPE,
    },
};
use gateway_kit::{
    http::{ClusterTlsSlot, HttpServerConfig, request_id, serve_api_http, with_request_id_span},
    plane::{PlaneClass, PlaneIsolation, PreAuthPermit},
    sigv4::{GatewaySigV4Authorizer, QuarantineMode},
};
use http::{Method, Request, Response};
use http_body_util::Full;
use hyper::body::{Body, Incoming};
use model::{Error, Result};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use streaming::http::{BodyReadError, collect_limited_body};
use tokio::{
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    time::{Instant, timeout, timeout_at},
};

pub(crate) const BODY_PERMIT_BYTES: usize = 64 * 1024;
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
    body_budget: Arc<Semaphore>,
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
        let body_budget = Arc::new(Semaphore::new(
            config
                .max_body_bytes
                .max(MIN_BODY_BUDGET_BYTES)
                .div_ceil(BODY_PERMIT_BYTES),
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
            let deadline = Instant::now() + self.request_timeout;
            let preauth = match self.plane.try_acquire_preauth() {
                Ok(permit) => permit,
                Err(rej) => return plane_rejection_response(rej, &id),
            };
            let verified_peer = gateway_kit::http::verified_peer(&parts.extensions);
            let s3_event = parts.uri.path() == FUNCTION_S3_EVENT_INVOKE_PATH;
            if parts
                .headers
                .contains_key(contracts::headers::STACK_MUTATION)
                && (s3_event || self.verifier.has_service_invocation_headers(&parts.headers))
            {
                return LambdaHttpResponse::empty(http::StatusCode::FORBIDDEN);
            }
            if s3_event {
                if parts.method != Method::POST || parts.uri.query().is_some() {
                    return LambdaHttpResponse::empty(http::StatusCode::NOT_FOUND);
                }
                if transport::authorize_function_s3_event(verified_peer).is_err() {
                    return LambdaHttpResponse::empty(http::StatusCode::FORBIDDEN);
                }
            } else if verified_peer
                .is_some_and(|peer| peer.role == contracts::controller::PeerRole::Agent)
            {
                return LambdaHttpResponse::empty(http::StatusCode::FORBIDDEN);
            } else if !self.verifier.has_service_invocation_headers(&parts.headers) {
                match timeout_at(
                    deadline,
                    self.verifier.has_active_credential(&parts.headers),
                )
                .await
                {
                    Ok(Ok(true)) => {}
                    Ok(Ok(false)) => {
                        return LambdaHttpResponse::error(
                            &FunctionError::AccessDenied(
                                "Missing or invalid AWS credentials".into(),
                            ),
                            &id,
                        );
                    }
                    Ok(Err(error)) => {
                        return LambdaHttpResponse::error(&FunctionError::from(error), &id);
                    }
                    Err(_) => return LambdaHttpResponse::error(&deadline_error(), &id),
                }
            }
            let transport = self.verifier.resolve_edge_transport(
                peer.map(|addr| addr.ip()),
                gateway_kit::http::verified_peer(&parts.extensions),
                &parts.headers,
            );
            let matched = MatchedRequest::new(LambdaHttpRequest {
                request_id: id.clone(),
                method: parts.method,
                path: parts.uri.path().to_owned(),
                query: parts.uri.query().unwrap_or_default().to_owned(),
                headers: parts.headers,
                body: Bytes::new(),
            });
            let exact_size = body.size_hint().exact();
            let limit = match matched.body_limit(self.service.policy(), exact_size) {
                Ok(limit) => limit,
                Err(error) => return LambdaHttpResponse::error(&error, &id),
            };
            // HTTP framing guarantees the exact length when present. Chunked requests reserve
            // their entire route limit so concurrent streams cannot collectively overrun the budget.
            let reserved = exact_size.map_or(limit, |size| size as usize);
            let Ok(body_permit) = Arc::clone(&self.body_budget)
                .try_acquire_many_owned(reserved.div_ceil(BODY_PERMIT_BYTES) as u32)
            else {
                return LambdaHttpResponse::error(
                    &FunctionError::TooManyRequests(
                        "Gateway in-flight body budget exhausted".into(),
                    ),
                    &id,
                );
            };
            let body = match timeout_at(deadline, collect_limited_body(body, reserved)).await {
                Ok(Ok(body)) => body,
                Ok(Err(error)) => {
                    let error = if error == BodyReadError::TooLarge {
                        body_too_large(limit)
                    } else {
                        FunctionError::invalid("Could not read Lambda request body")
                    };
                    return LambdaHttpResponse::error(&error, &id);
                }
                Err(_) => return LambdaHttpResponse::error(&deadline_error(), &id),
            };
            let req = matched.with_body(body);
            // Keep tracking invocations and writes if the connection drops or the response times out.
            let task = tokio::spawn(with_request_id_span(req_id, async move {
                let mut body_permit = body_permit;
                if s3_event {
                    self.dispatch_s3_event(preauth, req, req_id, transport)
                        .await
                } else {
                    self.dispatch(preauth, req, req_id, transport, &mut body_permit)
                        .await
                }
            }));
            match timeout_at(deadline, task).await {
                Ok(Ok(response)) => response,
                Ok(Err(error)) => {
                    LambdaHttpResponse::error(&FunctionError::Service(error.to_string()), &id)
                }
                Err(_) => LambdaHttpResponse::error(&deadline_error(), &id),
            }
        })
        .await
    }

    async fn dispatch(
        &self,
        preauth: PreAuthPermit,
        matched: MatchedRequest,
        req_id: contracts::RequestId,
        transport: gateway_kit::security::FrontDoorTransport,
        body_permit: &mut OwnedSemaphorePermit,
    ) -> LambdaHttpResponse {
        let req = matched.request();
        if self.verifier.has_service_invocation_headers(&req.headers) {
            if req.headers.contains_key(contracts::headers::STACK_MUTATION) {
                return LambdaHttpResponse::empty(http::StatusCode::FORBIDDEN);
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
        let session = match self
            .verifier
            .verify_session_at_with_freshness(
                sig_request,
                QuarantineMode::WriteOrConfiguredReads { is_write },
                model::time::now_secs(),
                freshness,
            )
            .await
        {
            Ok(session) => session,
            Err(error) => {
                return LambdaHttpResponse::error(&auth_sigv4::map_error(error), &req.request_id);
            }
        };
        let signed = req
            .headers
            .contains_key(contracts::headers::STACK_MUTATION)
            .then(|| req.clone());
        let used = req.body.len().div_ceil(BODY_PERMIT_BYTES);
        let classified = match matched.classify(self.service.region(), session.namespace()) {
            Ok(classified) => classified,
            Err(error) => return LambdaHttpResponse::error(&error, &req_id.to_string()),
        };
        let stack = if let Some(raw) = signed {
            let route = classified.authorization();
            if route.target_function_arn.is_some() {
                return LambdaHttpResponse::empty(http::StatusCode::FORBIDDEN);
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
                if !matches!(classified.route(),LambdaRoute::GetFunction(t) if t.qualifier.is_none())
                {
                    return LambdaHttpResponse::empty(http::StatusCode::FORBIDDEN);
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
                return LambdaHttpResponse::empty(http::StatusCode::FORBIDDEN);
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
                return LambdaHttpResponse::empty(http::StatusCode::FORBIDDEN);
            }
            Some(allow)
        } else {
            None
        };
        let resource_policy = match classified.route() {
            LambdaRoute::Invoke { target, .. } => match self
                .service
                .get_effective_policy_json(session.namespace(), target)
                .await
            {
                Ok(policy) => policy,
                Err(error) => return LambdaHttpResponse::error(&error, &req_id.to_string()),
            },
            _ => None,
        };
        if let Err(error) = auth_sigv4::authorize(
            &self.verifier,
            &session,
            classified.authorization().clone(),
            resource_policy,
            transport,
            Some(req_id),
            freshness,
        )
        .await
        {
            return LambdaHttpResponse::error(&error, &req_id.to_string());
        }
        let _plane_permit = match preauth.handoff(plane_class) {
            Ok(permit) => permit,
            Err(rej) => return plane_rejection_response(rej, &req_id.to_string()),
        };
        let s3_fetcher = classified.s3_fetcher(|| {
            // Keep charging the parsed S3 request while the download uses the same budget.
            let reserved = body_permit.num_permits();
            if used < reserved {
                drop(body_permit.split(reserved - used));
            }
            self.s3_client.for_session(&session)
        });
        if let Some(allow) = stack {
            let result = match &allow {
                StackAccess::Publish(a)
                    if a.context().kind
                        == contracts::stack_rpc::mutation::Kind::EventSourceMapping =>
                {
                    self.stack_esm(allow, classified).await
                }
                _ => {
                    self.stack_function(allow, classified, s3_fetcher.as_deref())
                        .await
                }
            };
            return match result {
                Ok(body) => LambdaHttpResponse {
                    status: http::StatusCode::OK,
                    headers: Default::default(),
                    body,
                },
                Err(err) => LambdaHttpResponse::error(&err, &req_id.to_string()),
            };
        }
        execute(&self.service, classified, s3_fetcher).await
    }

    async fn stack_function(
        &self,
        allow: StackAccess,
        request: function::aws::router::ClassifiedLambdaRequest,
        fetcher: Option<&dyn function::ports::S3CodeFetcher>,
    ) -> function::FunctionResult<Bytes> {
        use contracts::stack_rpc::{
            self,
            function::CodeBinding,
            mutation::{Action, Effect, ServiceCall, ServiceReply},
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
        let call = ServiceCall {
            evaluation: allow.into_evaluation(),
            effect: if recover {
                Effect::Recover
            } else {
                Effect::InspectReceipt
            },
        };
        let mut reply = pool.publish_stack_resource(&call).await?;
        if !recover && matches!(reply, ServiceReply::Missing) {
            let c = call.evaluation.context.clone();
            let id = self
                .service
                .publish_stack(request, &c, fetcher, |image| async move {
                    let evaluation = call.evaluation;
                    let result = pool
                        .publish_stack_resource(&ServiceCall {
                            evaluation,
                            effect: Effect::Function(Box::new(image)),
                        })
                        .await?;
                    match result {
                        ServiceReply::Published(id) => Ok(id),
                        _ => Err(FunctionError::Service(
                            "unconfirmed stack publication".into(),
                        )),
                    }
                })
                .await?;
            reply = ServiceReply::Published(id);
        }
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
        allow: StackAccess,
        request: function::aws::router::ClassifiedLambdaRequest,
    ) -> function::FunctionResult<Bytes> {
        use contracts::stack_rpc::{
            self,
            mutation::{Action, Effect, Kind, ServiceCall, ServiceReply},
        };
        use function::aws::{esm_router::EsmRoute, router::LambdaRoute};
        let StackAccess::Publish(allow) = allow else {
            return Err(FunctionError::AccessDenied(
                "invalid EventSourceMapping stack access".into(),
            ));
        };
        if allow.context().kind != Kind::EventSourceMapping {
            return Err(FunctionError::AccessDenied(
                "invalid EventSourceMapping stack kind".into(),
            ));
        }
        let pool = self
            .verifier
            .stack_pool
            .as_ref()
            .ok_or_else(|| FunctionError::Service("stack publication unavailable".into()))?;
        if allow.context().action == Action::Recover {
            let LambdaRoute::EventSourceMapping(EsmRoute::Get(uuid)) = request.route() else {
                return Err(FunctionError::AccessDenied(
                    "invalid EventSourceMapping recovery route".into(),
                ));
            };
            let call = ServiceCall {
                evaluation: allow.into_evaluation(),
                effect: Effect::RecoverEsm(uuid.clone()),
            };
            let reply = pool.publish_stack_resource(&call).await?;
            return Ok(Bytes::from(stack_rpc::encode(&reply)?));
        }
        let call = ServiceCall {
            evaluation: allow.into_evaluation(),
            effect: Effect::InspectReceipt,
        };
        let mut reply = pool.publish_stack_resource(&call).await?;
        if matches!(reply, ServiceReply::Missing) {
            let c = call.evaluation.context.clone();
            let id = self
                .service
                .publish_stack_esm(request, &c, |image| async move {
                    let evaluation = call.evaluation;
                    let result = pool
                        .publish_stack_resource(&ServiceCall {
                            evaluation,
                            effect: Effect::EventSourceMapping(Box::new(image)),
                        })
                        .await?;
                    match result {
                        ServiceReply::Published(id) => Ok(id),
                        _ => Err(FunctionError::Service(
                            "unconfirmed stack publication".into(),
                        )),
                    }
                })
                .await?;
            reply = ServiceReply::Published(id);
        }
        Ok(Bytes::from(stack_rpc::encode(&reply)?))
    }

    async fn dispatch_service_invocation(
        &self,
        preauth: PreAuthPermit,
        matched: MatchedRequest,
        req_id: contracts::RequestId,
        transport: gateway_kit::security::FrontDoorTransport,
    ) -> LambdaHttpResponse {
        let req = matched.request();
        if !req.query.is_empty() {
            return LambdaHttpResponse::error(
                &FunctionError::AccessDenied(
                    "service invocations do not permit query parameters".into(),
                ),
                &req.request_id,
            );
        }
        let invocation_type = req
            .headers
            .get(X_AMZ_INVOCATION_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !matches!(invocation_type, "Event" | "DryRun") {
            return LambdaHttpResponse::error(
                &FunctionError::AccessDenied(
                    "service invocations require X-Amz-Invocation-Type Event or DryRun".into(),
                ),
                &req.request_id,
            );
        }
        let verified = match self.verifier.verify_service_invocation_at(
            req.method.as_str(),
            &req.path,
            invocation_type,
            &req.headers,
            &req.body,
            model::time::now_secs(),
        ) {
            Ok(v) => v,
            Err(error) => {
                return LambdaHttpResponse::error(&auth_sigv4::map_error(error), &req.request_id);
            }
        };
        self.dispatch_verified_service(preauth, matched, req_id, transport, verified)
            .await
    }

    async fn dispatch_s3_event(
        &self,
        preauth: PreAuthPermit,
        matched: MatchedRequest,
        req_id: contracts::RequestId,
        transport: gateway_kit::security::FrontDoorTransport,
    ) -> LambdaHttpResponse {
        let req = matched.request();
        let invocation: FunctionS3EventInvocation = match serde_json::from_slice(&req.body) {
            Ok(invocation) => invocation,
            Err(_) => {
                return LambdaHttpResponse::error(
                    &FunctionError::invalid("invalid S3 event invocation"),
                    &req.request_id,
                );
            }
        };
        if contracts::validation::validate_bucket_name(&invocation.bucket).is_err() {
            return LambdaHttpResponse::error(
                &FunctionError::invalid("invalid S3 source bucket"),
                &req.request_id,
            );
        }
        let Some(source_account) = invocation.source_account.clone() else {
            return LambdaHttpResponse::error(
                &FunctionError::AccessDenied("OwnerUnverified".into()),
                &req.request_id,
            );
        };
        let service_principal = "s3.amazonaws.com";
        let principal = match mint_service_principal(service_principal, &source_account) {
            Ok(principal) => principal,
            Err(_) => {
                return LambdaHttpResponse::error(
                    &FunctionError::AccessDenied("OwnerUnverified".into()),
                    &req.request_id,
                );
            }
        };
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
        if let Err(error) =
            req.body_limit(self.service.policy(), Some(req.request().body.len() as u64))
        {
            return LambdaHttpResponse::error(&error, &req_id.to_string());
        }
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
    ) -> LambdaHttpResponse {
        let source_ns = verified.claims.source_account.clone();
        let classified = match matched.classify(self.service.region(), &source_ns) {
            Ok(c) => c,
            Err(error) => return LambdaHttpResponse::error(&error, &req_id.to_string()),
        };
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
                return LambdaHttpResponse::error(
                    &FunctionError::AccessDenied(
                        "service principals may only invoke functions asynchronously or via DryRun"
                            .into(),
                    ),
                    &req_id.to_string(),
                );
            }
        };
        let resource_policy = match self
            .service
            .get_effective_policy_json(&source_ns, target)
            .await
        {
            Ok(policy) => policy,
            Err(error) => return LambdaHttpResponse::error(&error, &req_id.to_string()),
        };
        if let Err(error) = auth_sigv4::authorize_service(
            &self.verifier,
            &verified,
            classified.authorization().clone(),
            resource_policy,
            transport,
            Some(req_id),
        )
        .await
        {
            return LambdaHttpResponse::error(&error, &req_id.to_string());
        }
        let _plane_permit = match preauth.handoff(PlaneClass::Data) {
            Ok(permit) => permit,
            Err(rej) => return plane_rejection_response(rej, &req_id.to_string()),
        };
        execute(&self.service, classified, None).await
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
