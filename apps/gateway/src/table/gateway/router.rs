//! HTTP routing, SigV4/IAM authorization, and blocking task dispatch for `gamja-gw-table`.

use super::{
    plane::{classify_table_plane, freshness_for_table_op, plane_rejection_response},
    schema_pin::PinnedSchemaExecutor,
    validate::{RouteKind, collect_budgeted_body, extract_amz_target, parse_route},
};
use crate::table::{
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

impl GatewayLimits {}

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
                use contracts::stack_rpc::mutation::{Action, Effect, Kind, MutationContext};
                let name = crate::table::mapper::require_table_name(&json_body)?;
                if contracts::table::is_platform_table_name(name) {
                    return Err(DynamoError::access_denied("platform-managed table"));
                }
                let raw_ctx = request
                    .headers
                    .get(contracts::headers::STACK_MUTATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| DynamoError::access_denied("invalid signed table request"))?;
                let mutation_ctx = MutationContext::decode(raw_ctx, request.body)
                    .map_err(|_| DynamoError::access_denied("invalid signed table request"))?;
                if mutation_ctx.kind != Kind::Table || mutation_ctx.name != name {
                    return Err(DynamoError::access_denied("invalid signed table request"));
                }
                contracts::authz::validate_namespace(&mutation_ctx.target.account)
                    .map_err(|_| DynamoError::access_denied("invalid signed table namespace"))?;
                let mut invalidate_id = None;
                let (effect, arn) = match auth_meta.op {
                    TargetOp::CreateTable => {
                        if mutation_ctx.action != Action::Create {
                            return Err(DynamoError::access_denied("invalid signed table request"));
                        }
                        let (spec, partitions) = crate::table::dynamo::decode_create_table(
                            &json_body,
                            self.clock.now_ms(),
                            contracts::table::TableOwnership::user(&mutation_ctx.target.account),
                        )?;
                        let arn = self.verifier.table_arn(&mutation_ctx.target.account, name);
                        (
                            Effect::CreateTable {
                                spec: Box::new(spec),
                                partitions,
                            },
                            arn,
                        )
                    }
                    TargetOp::UpdateTable | TargetOp::DeleteTable | TargetOp::DescribeTable => {
                        let effect = match auth_meta.op {
                            TargetOp::UpdateTable => Effect::Stream(
                                crate::table::mapper::decode_update_table(&json_body)?.1,
                            ),
                            TargetOp::DeleteTable => Effect::Delete,
                            TargetOp::DescribeTable => Effect::Recover,
                            _ => unreachable!(),
                        };
                        let exec = Arc::clone(&request_executor);
                        let lookup_name = name.to_owned();
                        let resolved =
                            tokio::task::spawn_blocking(move || exec.resolve_schema(&lookup_name))
                                .await
                                .map_err(|_| {
                                    DynamoError::new(
                                        DynamoErrorCode::InternalServerError,
                                        "table authorization temporarily unavailable",
                                    )
                                })?;
                        let arn = match resolved {
                            Ok(schema) => {
                                let Some(owner_ns) = schema.user_namespace() else {
                                    return Err(DynamoError::access_denied(
                                        "platform-managed table",
                                    ));
                                };
                                contracts::authz::validate_namespace(owner_ns).map_err(|_| {
                                    DynamoError::access_denied("invalid table owner namespace")
                                })?;
                                let arn = self.verifier.table_arn(owner_ns, name);
                                if matches!(
                                    auth_meta.op,
                                    TargetOp::DeleteTable | TargetOp::UpdateTable
                                ) {
                                    invalidate_id = Some(schema.id);
                                }
                                request_executor.lock_authz_schema(name, schema);
                                arn
                            }
                            Err(err) if err.code == DynamoErrorCode::ResourceNotFoundException => {
                                self.verifier.table_arn(&mutation_ctx.target.account, name)
                            }
                            Err(err) => return Err(err),
                        };
                        (effect, arn)
                    }
                    _ => return Err(DynamoError::access_denied("unsupported stack operation")),
                };
                let mut check = auth::authz::AuthzRequest::new(auth_meta.iam_action, &arn);
                check.request_id = Some(request_id);
                check.source_ip = transport.source_ip;
                check.secure_transport = transport.secure_transport;
                let reply = self
                    .verifier
                    .inner
                    .publish_stack(request, check, effect)
                    .await
                    .map_err(DynamoErrorMapper::from_model_error)?;
                if let Some(table_id) = invalidate_id {
                    self.executor.invalidate_table(table_id);
                    self.admission.invalidate(table_id);
                }
                Ok(reply)
            }
            .await;
            return match result {
                Ok(reply) => Response::new(Full::new(Bytes::from(reply))),
                Err(err) => {
                    if err.code == DynamoErrorCode::InternalServerError {
                        model::log::warn(
                            "gamja-gw-table",
                            "stack table mutation failed",
                            &[
                                model::log::Field::str("request_id", req_id),
                                model::log::Field::str("error", &err.message),
                            ],
                        );
                    }
                    DynamoErrorMapper::to_http_response(&err, req_id)
                }
            };
        }
        let (caller_namespace, stream_caller_ns) = if is_stream_op(auth_meta.op) {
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
                Ok(ns) => (ns.clone(), Some(ns)),
                Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
            }
        } else {
            match self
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
                Ok(ns) => (ns, None),
                Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
            }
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
                    caller_namespace: &caller_namespace,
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
    ) -> std::result::Result<String, DynamoError> {
        let _ = <TargetOp>::PutItem;
        if tables.is_empty() {
            if table_scoped {
                return Err(DynamoError::validation(
                    "table-scoped request requires at least one TableName",
                ));
            }
            let id = self
                .verifier
                .verify_and_authorize_ctx(request, action, None, is_write, auth_ctx)
                .await?;
            return Ok(id.namespace);
        }
        let mut caller_ns = None;
        if tables.len() > 1 {
            let unscoped_branch_ctx = TableAuthContext {
                branch_ctx: None,
                ..*auth_ctx
            };
            for &table in tables {
                let id = self
                    .verifier
                    .verify_and_authorize_ctx(
                        request,
                        action,
                        Some(table),
                        is_write,
                        &unscoped_branch_ctx,
                    )
                    .await?;
                caller_ns = Some(id.namespace);
            }
            return caller_ns.ok_or_else(|| {
                DynamoError::validation("table-scoped request requires at least one TableName")
            });
        }
        for &table in tables {
            let id = self
                .verifier
                .verify_and_authorize_ctx(request, action, Some(table), is_write, auth_ctx)
                .await?;
            caller_ns = Some(id.namespace);
        }
        caller_ns.ok_or_else(|| {
            DynamoError::validation("table-scoped request requires at least one TableName")
        })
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
