use super::{
    plane::{classify_function_plane, freshness_for_function_route, plane_rejection_response},
    service::GatewayService,
};
use crate::{FunctionGatewayConfig, auth_sigv4, s3_code::S3CodeClient};
use auth::sigv4::SigV4Request;
use bytes::Bytes;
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
            if !self.verifier.has_service_invocation_headers(&parts.headers) {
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
                self.dispatch(preauth, req, req_id, transport, &mut body_permit)
                    .await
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
        let used = req.body.len().div_ceil(BODY_PERMIT_BYTES);
        let classified = match matched.classify(self.service.region(), session.namespace()) {
            Ok(classified) => classified,
            Err(error) => return LambdaHttpResponse::error(&error, &req_id.to_string()),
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
        execute(&self.service, classified, s3_fetcher).await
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

/// Serve `:8087` HTTP/2 + HTTP/1.1 (mTLS allowlist: `Edge`, `GatewayS3` event push).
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
