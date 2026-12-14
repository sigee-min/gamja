//! HTTP/2 (`h2`) + HTTP/1.1 cluster mTLS listener (gateway-kit [`serve_api_http`] with the
//! bounded `Http2Tuning::streaming` preset), per-request/stream admission, and middleware wiring.

use std::{future::Future, net::IpAddr, sync::Arc, time::Duration};

use contracts::{RequestId, headers};
use gateway_kit::http::{
    ClusterTlsSlot, HttpServerConfig, PeerRole, request_id, serve_api_http, with_request_id_span,
};
use model::{
    Error, Result,
    io::{
        Class,
        trace::{Operation, Stage, Trace},
    },
};
use s3s::{
    Body, S3Result,
    service::{S3Service, S3ServiceBuilder},
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinHandle,
};

use super::{
    Gateway, State, deadline,
    middleware::{self, HttpMiddleware, MiddlewareDecision, RequestMeta},
    request,
};

pub(crate) use auth::http::front_door::FrontDoorTransport as ClientTransportMeta;

struct HttpRuntime {
    service: S3Service,
    state: Arc<State>,
    embedded_requests: Option<Arc<Semaphore>>,
    ingress: Option<Arc<Semaphore>>,
    credits: Option<Arc<contracts::admission::Credits>>,
    middleware: Option<Arc<dyn HttpMiddleware>>,
    timeout: Duration,
    window: usize,
}

impl Gateway {
    /// Serve S3 until `shutdown` resolves; see [`Self::serve_with_middleware`].
    pub async fn serve(
        &self,
        listener: TcpListener,
        tls: Option<ClusterTlsSlot>,
        shutdown: impl Future<Output = ()> + Send,
    ) -> Result<()> {
        self.serve_with_middleware(listener, tls, shutdown, None)
            .await
    }

    /// Serve S3 as HTTP/2 (`h2`) + HTTP/1.1 over the hot-reloadable cluster mTLS slot
    /// (`PeerRole::{Edge, GatewayFunction}` allowlist, bounded `Http2Tuning::streaming`
    /// windows) until `shutdown` resolves. HTTP/2 `:authority` is normalized into `Host`
    /// before SigV4. Without cluster PKI (`tls = None`) only loopback binds are served.
    pub async fn serve_with_middleware(
        &self,
        listener: TcpListener,
        tls: Option<ClusterTlsSlot>,
        shutdown: impl Future<Output = ()> + Send,
        middleware: Option<Arc<dyn HttpMiddleware>>,
    ) -> Result<()> {
        if self.state.internal {
            return Err(Error::InvalidArgument(
                "internal upload engine has no HTTP listener".into(),
            ));
        }
        if self.state.is_closing() {
            return Err(Error::Conflict("S3 gateway is quiescing".into()));
        }
        let limits = &self.state.config.limits;
        // HTTP/1.1 idle reuse keeps the active-request capacity free for fresh clients: past
        // the reserve a connection serves one request and closes, so its socket slot rotates
        // under connection pressure. HTTP/2 multiplexes on its connection instead.
        let http1_reuse_reserve = limits
            .max_connections
            .saturating_sub(limits.max_active_requests.min(limits.max_connections));
        let server_cfg = HttpServerConfig::streaming(
            limits.max_connections,
            limits.request_timeout,
            limits.request_timeout,
        )
        .with_allowed_roles([PeerRole::Edge, PeerRole::GatewayFunction])
        .with_http1_reuse_reserve(http1_reuse_reserve);
        let runtime = Arc::new(build_http_runtime(self, middleware));
        let (stop, stopping) = watch::channel(false);
        let mut server = tokio::spawn(serve_api_http(
            listener,
            tls,
            server_cfg,
            stopping,
            move |request, peer| {
                handle_http_request(request, peer.map(|p| p.ip()), Arc::clone(&runtime))
            },
        ));
        tokio::pin!(shutdown);
        let mut cleanup = tokio::time::interval(Duration::from_secs(60));
        let mut maintenance: Option<JoinHandle<S3Result<usize>>> = None;
        let served = loop {
            tokio::select! {
                _ = &mut shutdown => break None,
                res = &mut server => break Some(res),
                _ = cleanup.tick() => {
                    tick_cleanup(&self.state, &mut maintenance).await;
                }
            }
        };
        // Idle connections close immediately; accepted streams finish within the drain window.
        let _ = stop.send(true);
        let served = match served {
            Some(res) => res,
            None => server.await,
        };
        drain_maintenance(limits.request_timeout, maintenance).await;
        served.map_err(|_| Error::ResourceExhausted("S3 listener failed".into()))?
    }
}

fn build_s3_service(gateway: &Gateway) -> S3Service {
    let mut builder = S3ServiceBuilder::new(gateway.clone());
    if let Some(provider) = &gateway.state.config.security.credential_provider {
        builder.set_auth(crate::authentication::provider::Signer(provider.clone()));
    }
    builder.set_access(crate::authentication::Access(gateway.state.clone()));
    let mut config = s3s::config::S3Config::default();
    config.xml_max_body_size = 2 * 1024 * 1024;
    config.put_object_max_size = Some(gateway.state.config.limits.max_object_bytes);
    config.aws_chunked_stream_max_chunk_size = 1024 * 1024;
    config.enable_sig_v2 = false;
    config.sig_v4_allowed_services = vec!["s3".to_owned()];
    config.allow_post_signature = false;
    builder.set_config(Arc::new(s3s::config::StaticConfigProvider::new(Arc::new(
        config,
    ))));
    builder.build()
}

fn build_http_runtime(
    gateway: &Gateway,
    middleware: Option<Arc<dyn HttpMiddleware>>,
) -> HttpRuntime {
    let cfg = &gateway.state.config;
    let service = build_s3_service(gateway);
    let embedded_requests = cfg
        .security
        .plane
        .is_none()
        .then(|| Arc::new(Semaphore::new(cfg.limits.max_active_requests)));
    let ingress = cfg
        .admission
        .node_credits
        .as_ref()
        .filter(|_| cfg.admission.staged_credits)
        .map(|credits| {
            Arc::new(Semaphore::new(
                credits
                    .class_launch_capacity(Class::S3)
                    .min(cfg.limits.max_active_requests),
            ))
        });
    HttpRuntime {
        service,
        state: Arc::clone(&gateway.state),
        embedded_requests,
        ingress,
        credits: cfg.admission.node_credits.clone(),
        middleware,
        timeout: cfg.limits.request_timeout,
        window: cfg.limits.stream_buffer_bytes * cfg.limits.stream_buffer_count,
    }
}

async fn handle_http_request(
    request: http::Request<hyper::body::Incoming>,
    peer_ip: Option<IpAddr>,
    runtime: Arc<HttpRuntime>,
) -> http::Response<deadline::ResponseBody> {
    let (parts, body) = request.into_parts();
    let Ok(req_id) = request_id(&parts) else {
        return deadline::Token::begin(runtime.timeout, None)
            .respond_generated(gateway_kit::http::request_id_unavailable_response());
    };
    let mut request = http::Request::from_parts(parts, body);
    request.extensions_mut().insert(req_id);
    with_request_id_span(
        req_id,
        handle_http_request_inner(request, peer_ip, runtime, req_id),
    )
    .await
}

async fn handle_http_request_inner(
    mut request: http::Request<hyper::body::Incoming>,
    peer_ip: Option<IpAddr>,
    runtime: Arc<HttpRuntime>,
    req_id: RequestId,
) -> http::Response<deadline::ResponseBody> {
    let operation = match *request.method() {
        http::Method::PUT => Operation::Put,
        http::Method::GET | http::Method::HEAD => Operation::Get,
        _ => Operation::Other,
    };
    let trace = Trace::begin(Class::S3, operation);
    let token = deadline::Token::begin(runtime.timeout, trace.clone());
    let decision = if let Some(mw) = &runtime.middleware {
        match mw.on_request(&RequestMeta::new(&request)) {
            Ok(decision) => decision,
            Err(err) => {
                return token.respond_generated(err.into_http_response(req_id));
            }
        }
    } else {
        MiddlewareDecision::passthrough()
    };
    let single_put = request.method() == http::Method::PUT && request.uri().query().is_none();
    use contracts::stream_admission::Admission;
    let permit = if let Some(hook) = &runtime.state.config.security.plane {
        match Admission::begin(hook.as_ref()) {
            Ok(admission) => Arc::new(admission),
            Err(err) => return token.respond_generated(throttled(req_id, err)),
        }
    } else if let Some(slots) = &runtime.embedded_requests {
        match tokio::time::timeout_at(token.at, slots.clone().acquire_owned()).await {
            Ok(Ok(permit)) if tokio::time::Instant::now() < token.at => {
                Arc::new(Admission::embedded(Box::new(permit)))
            }
            Ok(Err(_)) => return token.respond_generated(overload(req_id)),
            _ => return token.respond_generated(timeout_response(req_id)),
        }
    } else {
        return token.respond_generated(overload(req_id));
    };
    request.extensions_mut().insert(permit.clone());
    if let Some(trace) = &trace {
        trace.mark(Stage::HttpAdmitted);
    }
    let body = runtime
        .credits
        .as_ref()
        .filter(|_| single_put)
        .and_then(|_| request.headers().get(http::header::CONTENT_LENGTH))
        .and_then(|value| value.to_str().ok())
        .and_then(|size| size.parse::<usize>().ok())
        .filter(|&size| size <= contracts::MAX_BUFFERED_PUT_BYTES);
    let request_io = match request::admit(
        runtime.credits.clone(),
        runtime.ingress.clone(),
        body,
        runtime.window,
        token.at,
        trace,
    )
    .await
    {
        Ok(io) => io,
        Err(_) => return token.respond_generated(overload(req_id)),
    };
    if let Some(io) = &request_io {
        token.hold_io(io.clone());
    }
    // Forwarded-trust SSOT: `X-Forwarded-*` only from a verified `PeerRole::Edge` peer; any
    // other admitted peer (e.g. `GatewayFunction`) resolves to its TLS socket address.
    let transport_meta = gateway_kit::http::forwarded::request_edge_transport(&request, peer_ip);
    request.extensions_mut().insert(transport_meta);
    let is_auto_index = crate::auto_index::is_auto_index_subresource(request.uri());
    let scope = decision.scope;
    let response_headers = decision.response_headers;
    let timeout = runtime.timeout;
    let state_for_ai = Arc::clone(&runtime.state);
    let work = middleware::with_request_scope_async(scope, async move {
        if request
            .headers()
            .contains_key(contracts::headers::STACK_MUTATION)
        {
            return Ok(crate::bucket::stack::dispatch(
                request,
                &state_for_ai,
                transport_meta,
                req_id,
            )
            .await);
        }
        if is_auto_index {
            Ok(crate::auto_index::handle_http_request(
                request,
                &state_for_ai,
                transport_meta,
                req_id,
            )
            .await)
        } else {
            let call = runtime.service.call(request.map(Body::from));
            crate::authentication::provider::SIGNING
                .scope(std::cell::RefCell::new(None), call)
                .await
        }
    });
    let upload = contracts::upload::UploadControl::new(timeout, Some(token.at));
    let _cancel_upload = upload.cancel_on_drop();
    let response = match Box::pin(tokio::time::timeout_at(
        token.at,
        request::UPLOAD.scope(upload, async {
            if let Some(io) = request_io {
                request::IO.scope(io, work).await
            } else {
                work.await
            }
        }),
    ))
    .await
    {
        Ok(response) => response,
        // The request deadline has passed: the generated timeout gets its own write budget.
        Err(_) => return token.respond_generated(timeout_response(req_id)),
    };
    // An s3s transport-level failure fails only this request/stream, never the shared
    // multiplexed connection.
    let Ok(mut response) = response else {
        return token.respond_generated(internal_error(req_id));
    };
    if let Some(err) = permit.rejection() {
        return token.respond_generated(throttled(req_id, err));
    }
    attach_s3_request_id(&mut response, req_id);
    apply_response_headers(&mut response, response_headers);
    if !response.status().is_success() {
        permit.release();
    }
    token.respond(response, permit)
}

fn attach_s3_request_id(response: &mut http::Response<Body>, req_id: RequestId) {
    let id_str = req_id.to_string();
    if let Ok(val) = http::HeaderValue::from_str(&id_str) {
        response.headers_mut().insert(headers::amz::REQUEST_ID, val);
    }
    if !(response.status().is_client_error() || response.status().is_server_error()) {
        return;
    }
    let is_xml = response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("xml"));
    if !is_xml {
        return;
    }
    if let Some(bytes) = response.body().bytes()
        && let Ok(xml) = std::str::from_utf8(&bytes)
        && !xml.contains("<RequestId>")
        && let Some(pos) = xml.rfind("</Error>")
    {
        let mut updated = String::with_capacity(xml.len() + 24 + id_str.len());
        updated.push_str(&xml[..pos]);
        updated.push_str("<RequestId>");
        updated.push_str(&id_str);
        updated.push_str("</RequestId>");
        updated.push_str(&xml[pos..]);
        let new_len = updated.len();
        *response.body_mut() = Body::from(bytes::Bytes::from(updated));
        if let Ok(len_val) = http::HeaderValue::from_str(&new_len.to_string()) {
            response
                .headers_mut()
                .insert(http::header::CONTENT_LENGTH, len_val);
        }
    }
}

fn apply_response_headers(
    response: &mut http::Response<Body>,
    response_headers: Vec<(&'static str, String)>,
) {
    if !response_headers.is_empty()
        && (response.status().is_success() || response.status().is_redirection())
    {
        for (name, value) in response_headers {
            if let (Ok(hn), Ok(hv)) = (
                http::header::HeaderName::from_bytes(name.as_bytes()),
                http::HeaderValue::from_str(&value),
            ) {
                response.headers_mut().insert(hn, hv);
            }
        }
    }
}

async fn tick_cleanup(state: &Arc<State>, maintenance: &mut Option<JoinHandle<S3Result<usize>>>) {
    if maintenance.as_ref().is_some_and(|task| task.is_finished())
        && let Some(task) = maintenance.take()
    {
        report_cleanup(task.await);
    }
    // Background expiry must not stall accept or queue ahead of foreground work.
    if maintenance.is_none()
        && !state.is_closing()
        && state.workers.available_permits() == state.config.limits.storage_workers
        && let Ok(permit) = state.workers.clone().try_acquire_owned()
    {
        let state = state.clone();
        *maintenance = Some(tokio::task::spawn_blocking(move || {
            let _permit = permit;
            model::io::with_class(Class::Background, || {
                crate::multipart::cleanup_state(&state)
            })
        }));
    }
}

async fn drain_maintenance(timeout: Duration, maintenance: Option<JoinHandle<S3Result<usize>>>) {
    if let Some(mut task) = maintenance {
        match tokio::time::timeout(timeout, &mut task).await {
            Ok(result) => report_cleanup(result),
            Err(_) => {
                // A started scan keeps its permit; quiesce waits for actual completion.
                task.abort();
                model::log::warn(
                    "s3",
                    "multipart cleanup exceeded shutdown wait; awaiting worker quiescence",
                    &[],
                );
            }
        }
    }
}

fn report_cleanup(result: std::result::Result<S3Result<usize>, tokio::task::JoinError>) {
    match result {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => model::log::warn(
            "s3",
            "multipart cleanup failed",
            &[model::log::Field::display("error", &error)],
        ),
        Err(_) => model::log::warn("s3", "multipart cleanup worker failed", &[]),
    }
}

pub(crate) fn static_xml_error(
    status: http::StatusCode,
    code: &'static str,
    message: Option<&'static str>,
    req_id: RequestId,
) -> http::Response<Body> {
    let id_str = req_id.to_string();
    let body = match message {
        Some(msg) => format!(
            "<Error><Code>{code}</Code><Message>{msg}</Message><RequestId>{id_str}</RequestId></Error>"
        ),
        None => format!("<Error><Code>{code}</Code><RequestId>{id_str}</RequestId></Error>"),
    };
    let mut response = http::Response::new(Body::from(bytes::Bytes::from(body)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/xml"),
    );
    if let Ok(val) = http::HeaderValue::from_str(&id_str) {
        response.headers_mut().insert(headers::amz::REQUEST_ID, val);
    }
    response
}

fn throttled(req_id: RequestId, err: crate::PlaneThrottleError) -> http::Response<Body> {
    let mut response = overload(req_id);
    response
        .headers_mut()
        .insert(http::header::RETRY_AFTER, err.retry_after_secs.into());
    response
}

fn overload(req_id: RequestId) -> http::Response<Body> {
    static_xml_error(
        http::StatusCode::SERVICE_UNAVAILABLE,
        "SlowDown",
        Some("Request capacity exceeded"),
        req_id,
    )
}

fn internal_error(req_id: RequestId) -> http::Response<Body> {
    static_xml_error(
        http::StatusCode::INTERNAL_SERVER_ERROR,
        "InternalError",
        None,
        req_id,
    )
}

fn timeout_response(req_id: RequestId) -> http::Response<Body> {
    static_xml_error(
        http::StatusCode::REQUEST_TIMEOUT,
        "RequestTimeout",
        None,
        req_id,
    )
}

#[cfg(test)]
mod request_id_tests {
    use super::*;

    #[test]
    fn attach_s3_request_id_echoes_header_and_injects_xml_error_request_id() {
        let req_id = RequestId::try_new().unwrap();
        let expected = req_id.to_string();
        let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>";
        let mut resp = http::Response::new(Body::from(bytes::Bytes::from_static(xml.as_bytes())));
        *resp.status_mut() = http::StatusCode::FORBIDDEN;
        resp.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/xml"),
        );

        attach_s3_request_id(&mut resp, req_id);

        assert_eq!(
            resp.headers()
                .get(headers::amz::REQUEST_ID)
                .and_then(|v| v.to_str().ok()),
            Some(expected.as_str())
        );
        let bytes = resp.body().bytes().expect("in-memory XML body");
        let rendered = std::str::from_utf8(&bytes).unwrap();
        assert!(rendered.contains(&format!("<RequestId>{expected}</RequestId></Error>")));
    }
}
