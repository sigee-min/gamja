//! HTTP routing, SigV4/IAM authorization, and blocking task dispatch for `gamja-gw-table`.

use super::{
    plane::{classify_table_plane, freshness_for_table_op, plane_rejection_response},
    schema_pin::PinnedSchemaExecutor,
    validate::{RouteKind, collect_budgeted_body, extract_amz_target, parse_route},
};
use crate::{
    admission::TableAdmissionController,
    auth_sigv4::{SigV4Request, SigV4Verifier, TableAuthContext},
    coordinator_2pc::{PartitionExecutor, TransactCoordinator},
    error::{DYNAMO_JSON_CONTENT_TYPE, DynamoError, DynamoErrorCode, DynamoErrorMapper},
    mapper::{
        DispatchContext, TableControlPlane, TargetOp, dispatch_target_with_context,
        inspect_target_auth,
    },
    streams::{
        StreamDispatchContext,
        authz::{StreamAuthzParams, authorize_stream_op, is_stream_op},
    },
    vector::VectorGatewayBackend,
};
use bytes::{Buf, Bytes};
use contracts::{RequestId, controller::PeerRole};
use gateway_kit::{
    http::{ClusterTlsSlot, HttpServerConfig, request_id, serve_api_http, with_request_id_span},
    plane::{PlaneIsolation, PreAuthPermit},
    security::FrontDoorTransport,
};
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::{Body, Incoming};
use model::{Error, Result, time::Clock};
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch};
use zeroize::Zeroizing;

/// Per-request body size and timeout limits for [`GatewayApp`].
#[derive(Clone, Copy, Debug)]
pub struct GatewayLimits {
    pub max_body_bytes: usize,
    pub body_read_timeout: Duration,
    pub request_timeout: Duration,
}

impl GatewayLimits {
    /// Construct limits using `request_timeout` for both body collection and dispatch.
    #[cfg(test)]
    pub const fn new(max_body_bytes: usize, request_timeout: Duration) -> Self {
        Self {
            max_body_bytes,
            body_read_timeout: request_timeout,
            request_timeout,
        }
    }
}

/// Shared gateway request context used by the HTTP/1.1 listener and tests.
pub struct GatewayApp {
    control: Arc<dyn TableControlPlane>,
    executor: Arc<dyn PartitionExecutor>,
    vector_backend: Arc<dyn VectorGatewayBackend>,
    coordinator: Arc<TransactCoordinator>,
    admission: Arc<TableAdmissionController>,
    plane: Arc<PlaneIsolation>,
    verifier: Arc<SigV4Verifier>,
    stream_token_key: Option<Zeroizing<[u8; 32]>>,
    clock: Arc<dyn Clock>,
    max_body_bytes: usize,
    body_read_timeout: Duration,
    request_timeout: Duration,
}

/// Runtime configuration for [`GatewayApp`], combining HTTP limits and stream runtime state.
pub struct GatewayRuntimeConfig {
    pub limits: GatewayLimits,
    pub stream_token_key: Option<Zeroizing<[u8; 32]>>,
    pub clock: Arc<dyn Clock>,
}

impl GatewayApp {
    #[cfg(test)]
    pub fn new(
        control: Arc<dyn TableControlPlane>,
        executor: Arc<dyn PartitionExecutor>,
        vector_backend: Arc<dyn VectorGatewayBackend>,
        admission: Arc<TableAdmissionController>,
        plane: Arc<PlaneIsolation>,
        verifier: Arc<SigV4Verifier>,
        limits: GatewayLimits,
    ) -> Arc<Self> {
        Self::new_with_stream_runtime(
            control,
            executor,
            vector_backend,
            admission,
            plane,
            verifier,
            GatewayRuntimeConfig {
                limits,
                stream_token_key: None,
                clock: Arc::new(model::time::SystemClock),
            },
        )
    }

    pub fn new_with_stream_runtime(
        control: Arc<dyn TableControlPlane>,
        executor: Arc<dyn PartitionExecutor>,
        vector_backend: Arc<dyn VectorGatewayBackend>,
        admission: Arc<TableAdmissionController>,
        plane: Arc<PlaneIsolation>,
        verifier: Arc<SigV4Verifier>,
        runtime: GatewayRuntimeConfig,
    ) -> Arc<Self> {
        let coordinator = Arc::new(TransactCoordinator::new(Arc::clone(&executor)));
        Arc::new(Self {
            control,
            executor,
            vector_backend,
            coordinator,
            admission,
            plane,
            verifier,
            stream_token_key: runtime.stream_token_key,
            clock: runtime.clock,
            max_body_bytes: runtime.limits.max_body_bytes,
            body_read_timeout: runtime.limits.body_read_timeout,
            request_timeout: runtime.limits.request_timeout,
        })
    }

    #[cfg(test)]
    pub fn plane(&self) -> &Arc<PlaneIsolation> {
        &self.plane
    }

    pub async fn handle_http(self: Arc<Self>, req: Request<Incoming>) -> Response<Full<Bytes>> {
        self.handle_http_body(req).await
    }

    pub(crate) async fn handle_http_body<B>(
        self: Arc<Self>,
        req: Request<B>,
    ) -> Response<Full<Bytes>>
    where
        B: Body + Unpin,
        B::Data: Buf,
    {
        let (parts, body) = req.into_parts();
        let Ok(req_id) = request_id(&parts) else {
            return gateway_kit::http::request_id_unavailable_response();
        };
        let req_id_str = req_id.to_string();
        with_request_id_span(req_id, async move {
            let preauth = match self.plane.try_acquire_preauth() {
                Ok(permit) => permit,
                Err(rej) => return plane_rejection_response(rej, &req_id_str),
            };

            let body_bytes = match collect_budgeted_body(
                body,
                &parts.headers,
                self.max_body_bytes,
                self.admission.body_budget(),
                self.body_read_timeout,
            )
            .await
            {
                Ok(bytes) => bytes,
                Err(err) => {
                    return DynamoErrorMapper::body_collect_error_response(err, &req_id_str);
                }
            };

            let path = parts.uri.path();
            let query = parts.uri.query().unwrap_or("");
            let method = parts.method.as_str();
            let peer_ip = parts
                .extensions
                .get::<std::net::SocketAddr>()
                .map(std::net::SocketAddr::ip);
            let transport = self.verifier.resolve_edge_transport(
                peer_ip,
                gateway_kit::http::verified_peer(&parts.extensions),
                &parts.headers,
            );

            let route = match parse_route(&parts.method, path) {
                Ok(r) => r,
                Err(err) => return DynamoErrorMapper::to_http_response(&err, &req_id_str),
            };

            let response = match route {
                RouteKind::DynamoPost => {
                    let request = SigV4Request {
                        method,
                        path,
                        query,
                        headers: &parts.headers,
                        body: body_bytes.as_bytes(),
                    };
                    self.handle_dynamo_post(preauth, request, transport, req_id, &req_id_str)
                        .await
                }
            };
            drop(body_bytes);
            response
        })
        .await
    }

    async fn handle_dynamo_post(
        self: &Arc<Self>,
        preauth: PreAuthPermit,
        request: SigV4Request<'_>,
        transport: FrontDoorTransport,
        request_id: RequestId,
        req_id: &str,
    ) -> Response<Full<Bytes>> {
        let target = match extract_amz_target(request.headers) {
            Ok(t) => t,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
        };
        let json_body: Arc<Value> = Arc::new(match transport::parse_json_body(request.body) {
            Ok(v) => v,
            Err(err) => {
                return DynamoErrorMapper::to_http_response(
                    &DynamoErrorMapper::from_model_error(err),
                    req_id,
                );
            }
        });
        let auth_meta = match inspect_target_auth(&target, json_body.as_ref()) {
            Ok(m) => m,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
        };
        let plane_class = classify_table_plane(auth_meta.op);
        let freshness = freshness_for_table_op(auth_meta.op);
        let request_executor: Arc<dyn PartitionExecutor> = Arc::new(PinnedSchemaExecutor::new(
            Arc::clone(&self.executor),
            auth_meta.table_names.len(),
        ));
        let auth_ctx = TableAuthContext {
            op: Some(auth_meta.op),
            body: Some(&json_body),
            branch_ctx: auth_meta.branch_ctx.as_ref(),
            executor: Some(&request_executor),
            source_ip: transport.source_ip,
            secure_transport: transport.secure_transport,
            request_id: Some(request_id),
            freshness,
        };
        if request
            .headers
            .contains_key(contracts::headers::STACK_MUTATION)
        {
            let _permit = match preauth.handoff(plane_class) {
                Ok(permit) => permit,
                Err(rej) => return plane_rejection_response(rej, req_id),
            };
            let result = async {
                use contracts::stack_rpc::mutation::Effect;
                let name = crate::mapper::require_table_name(&json_body)?;
                if contracts::table::is_platform_table_name(name) {
                    return Err(DynamoError::access_denied("platform-managed table"));
                }
                let effect = match auth_meta.op {
                    TargetOp::CreateTable => {
                        let (spec, partitions) =
                            crate::dynamo::decode_create_table(&json_body, self.clock.now_ms())?;
                        Effect::CreateTable {
                            spec: Box::new(spec),
                            partitions,
                        }
                    }
                    TargetOp::UpdateTable => {
                        Effect::Stream(crate::mapper::decode_update_table(&json_body)?.1)
                    }
                    TargetOp::DeleteTable => Effect::Delete,
                    TargetOp::DescribeTable => Effect::Recover,
                    _ => return Err(DynamoError::access_denied("unsupported stack operation")),
                };
                let arn = self.verifier.resource_arn(Some(name));
                let mut check = auth::authz::AuthzRequest::new(auth_meta.iam_action, &arn);
                check.request_id = Some(request_id);
                check.source_ip = transport.source_ip;
                check.secure_transport = transport.secure_transport;
                self.verifier
                    .inner
                    .publish_stack(request, check, effect)
                    .await
                    .map_err(DynamoErrorMapper::from_model_error)
            }
            .await;
            return match result {
                Ok(reply) => Response::new(Full::new(Bytes::from(reply))),
                Err(err) => DynamoErrorMapper::to_http_response(&err, req_id),
            };
        }
        let stream_caller_ns = if is_stream_op(auth_meta.op) {
            match authorize_stream_op(
                &self.verifier,
                StreamAuthzParams {
                    region: self.control.region(),
                    stream_token_key: self.stream_token_key.as_deref(),
                    op: auth_meta.op,
                    action: auth_meta.iam_action,
                    body: json_body.as_ref(),
                },
                request,
                &auth_ctx,
            )
            .await
            {
                Ok(ns) => Some(ns),
                Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
            }
        } else {
            if let Err(err) = self
                .authorize_tables(
                    request,
                    auth_meta.iam_action,
                    &auth_meta.table_names,
                    auth_meta.table_scoped,
                    auth_meta.access_mode.is_write(),
                    &auth_ctx,
                )
                .await
            {
                return DynamoErrorMapper::to_http_response(&err, req_id);
            }
            None
        };

        let plane_permit = match preauth.handoff(plane_class) {
            Ok(permit) => permit,
            Err(rej) => return plane_rejection_response(rej, req_id),
        };

        let is_write = auth_meta.access_mode.is_write();
        let dispatch_branch_ctx = auth_meta.branch_ctx;
        let app = Arc::clone(self);
        run_blocking_request(
            self.request_timeout,
            is_write,
            DYNAMO_JSON_CONTENT_TYPE,
            req_id,
            move || {
                let _plane_permit = plane_permit;
                let streams_ctx = match stream_caller_ns.as_deref() {
                    Some(ns) => {
                        let key = app.stream_token_key.as_deref().ok_or_else(|| {
                            DynamoError::new(
                                DynamoErrorCode::InternalServerError,
                                "stream iterator token key not configured",
                            )
                        })?;
                        Some(StreamDispatchContext {
                            caller_namespace: ns,
                            token_key: key,
                            now_ms: app.clock.now_ms(),
                        })
                    }
                    None => None,
                };
                let dispatch_ctx = DispatchContext {
                    control: app.control.as_ref(),
                    executor: request_executor.as_ref(),
                    vector_backend: app.vector_backend.as_ref(),
                    coordinator: app.coordinator.as_ref(),
                    admission: app.admission.as_ref(),
                    streams: streams_ctx.as_ref(),
                    branch_ctx: dispatch_branch_ctx.as_ref(),
                };
                dispatch_target_with_context(&target, json_body.as_ref(), &dispatch_ctx)
            },
        )
        .await
    }

    async fn authorize_tables(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        tables: &[&str],
        table_scoped: bool,
        is_write: bool,
        auth_ctx: &TableAuthContext<'_>,
    ) -> std::result::Result<(), DynamoError> {
        let _ = <TargetOp>::PutItem;
        if tables.is_empty() {
            if table_scoped {
                return Err(DynamoError::validation(
                    "table-scoped request requires at least one TableName",
                ));
            }
            let _ = self
                .verifier
                .verify_and_authorize_ctx(request, action, None, is_write, auth_ctx)
                .await?;
            return Ok(());
        }
        if tables.len() > 1 {
            let unscoped_branch_ctx = TableAuthContext {
                branch_ctx: None,
                ..*auth_ctx
            };
            for &table in tables {
                let _ = self
                    .verifier
                    .verify_and_authorize_ctx(
                        request,
                        action,
                        Some(table),
                        is_write,
                        &unscoped_branch_ctx,
                    )
                    .await?;
                if contracts::table::is_platform_table_name(table) {
                    return Err(DynamoError::access_denied(format!(
                        "access to platform-managed table '{table}' is forbidden"
                    )));
                }
            }
            return Ok(());
        }
        for &table in tables {
            let _ = self
                .verifier
                .verify_and_authorize_ctx(request, action, Some(table), is_write, auth_ctx)
                .await?;
            if contracts::table::is_platform_table_name(table) {
                return Err(DynamoError::access_denied(format!(
                    "access to platform-managed table '{table}' is forbidden"
                )));
            }
        }
        Ok(())
    }
}

async fn run_blocking_request<F>(
    timeout: Duration,
    is_write: bool,
    content_type: &'static str,
    req_id: &str,
    op: F,
) -> Response<Full<Bytes>>
where
    F: FnOnce() -> std::result::Result<Value, DynamoError> + Send + 'static,
{
    let fut = async move {
        if is_write {
            gateway_kit::runtime::spawn_blocking_mutation(
                "write worker failed after dispatch; outcome unknown",
                move || Ok(op()),
            )
            .await
        } else {
            gateway_kit::runtime::spawn_blocking_read("gateway worker failed", move || Ok(op()))
                .await
        }
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(Ok(val))) => json_ok_response(&val, content_type, req_id),
        Ok(Ok(Err(err))) => DynamoErrorMapper::to_http_response(&err, req_id),
        Ok(Err(err)) => {
            DynamoErrorMapper::to_http_response(&DynamoErrorMapper::from_model_error(err), req_id)
        }
        Err(_) => {
            let err = if is_write {
                DynamoErrorMapper::from_model_error(Error::outcome_unknown(
                    "write request timed out after dispatch; outcome unknown",
                ))
            } else {
                DynamoError::throughput_exceeded("request timed out")
            };
            DynamoErrorMapper::to_http_response(&err, req_id)
        }
    }
}

fn json_ok_response(
    val: &Value,
    content_type: &'static str,
    req_id: &str,
) -> Response<Full<Bytes>> {
    let payload = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(Full::new(Bytes::from(payload)));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(content_type),
    );
    if let Ok(v) = header::HeaderValue::from_str(req_id) {
        resp.headers_mut().insert("x-amzn-requestid", v);
    }
    resp
}

const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Serve HTTP/2 + HTTP/1.1 (cluster mTLS when `tls` is set) until `stopping` fires.
pub async fn serve_http(
    listener: TcpListener,
    tls: Option<ClusterTlsSlot>,
    app: Arc<GatewayApp>,
    max_connections: usize,
    header_timeout: Duration,
    stopping: watch::Receiver<bool>,
) -> Result<()> {
    serve_http_with_drain_timeout(
        listener,
        tls,
        app,
        max_connections,
        header_timeout,
        DEFAULT_DRAIN_TIMEOUT,
        stopping,
    )
    .await
}

/// Serve HTTP/2 + HTTP/1.1 (mTLS allowlist: `Edge`, `GatewayFunction`) until `stopping` fires.
pub async fn serve_http_with_drain_timeout(
    listener: TcpListener,
    tls: Option<ClusterTlsSlot>,
    app: Arc<GatewayApp>,
    max_connections: usize,
    header_timeout: Duration,
    drain_timeout: Duration,
    stopping: watch::Receiver<bool>,
) -> Result<()> {
    serve_api_http(
        listener,
        tls,
        HttpServerConfig::api(max_connections, header_timeout, drain_timeout)
            .with_allowed_roles([PeerRole::Edge, PeerRole::GatewayFunction]),
        stopping,
        move |req, _peer| {
            let app = Arc::clone(&app);
            async move { app.handle_http(req).await }
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        admission::TableAdmissionController,
        test_support::{MapCluster, StubPort, make_verifier},
    };
    use std::time::Instant;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    #[tokio::test]
    async fn serve_http_shutdown_bounds_stalled_keepalive_client() {
        let backend = MapCluster::<StubPort>::empty();
        let adm = Arc::new(TableAdmissionController::new(4 * 1024 * 1024, 0, 0, 5).unwrap());
        let plane = PlaneIsolation::new(gateway_kit::PlaneIsolationLimits::default_for_max_active(
            16,
        ))
        .unwrap();
        let app = GatewayApp::new(
            backend.clone(),
            backend.clone(),
            backend,
            adm,
            plane,
            make_verifier(false, None),
            GatewayLimits::new(4096, Duration::from_secs(30)),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let drain_timeout = Duration::from_millis(150);
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(serve_http_with_drain_timeout(
            listener,
            None,
            app,
            4,
            Duration::from_secs(30),
            drain_timeout,
            stop_rx,
        ));

        let mut stalled = TcpStream::connect(addr).await.unwrap();
        stalled
            .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        let mut resp_buf = [0u8; 512];
        assert!(stalled.read(&mut resp_buf).await.unwrap() > 0);
        stalled.write_all(b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1024\r\nConnection: keep-alive\r\n\r\n").await.unwrap();

        let started = Instant::now();
        let _ = stop_tx.send(true);
        let res = tokio::time::timeout(drain_timeout + Duration::from_secs(2), server)
            .await
            .expect("server shutdown hung on stalled keep-alive client")
            .unwrap();
        assert!(res.is_ok(), "serve_http_with_drain_timeout failed: {res:?}");
        assert!(started.elapsed() < drain_timeout + Duration::from_secs(2));
        drop(stalled);
    }

    #[tokio::test]
    async fn serve_http_rejects_oversized_headers_with_431() {
        let backend = MapCluster::<StubPort>::empty();
        let adm = Arc::new(TableAdmissionController::new(4 * 1024 * 1024, 0, 0, 5).unwrap());
        let plane = PlaneIsolation::new(gateway_kit::PlaneIsolationLimits::default_for_max_active(
            16,
        ))
        .unwrap();
        let app = GatewayApp::new(
            backend.clone(),
            backend.clone(),
            backend,
            adm,
            plane,
            make_verifier(false, None),
            GatewayLimits::new(4096, Duration::from_secs(30)),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(serve_http_with_drain_timeout(
            listener,
            None,
            app,
            4,
            Duration::from_secs(5),
            Duration::from_millis(200),
            stop_rx,
        ));

        let mut client = TcpStream::connect(addr).await.unwrap();
        let oversized = "x".repeat(transport::DEFAULT_HTTP1_MAX_BUF_SIZE + 4096);
        let raw = format!("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Huge: {oversized}\r\n\r\n");
        let _ = client.write_all(raw.as_bytes()).await;
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut resp)).await;
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 431"),
            "expected 431 for oversized headers, got: {text}"
        );

        let _ = stop_tx.send(true);
        let res = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server did not shut down cleanly")
            .unwrap();
        assert!(res.is_ok());
    }
}
