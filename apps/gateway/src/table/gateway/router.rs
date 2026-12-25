//! HTTP routing, SigV4/IAM authorization, and blocking task dispatch for `gamja-gw-table`.

use super::{plane::plane_rejection_response, schema_pin::PinnedSchemaExecutor};
use crate::table::{
    admission::TableAdmissionController,
    auth_sigv4::{SigV4Request, SigV4Verifier, TableAuthContext},
    coordinator_2pc::{PartitionExecutor, TransactCoordinator},
    error::{DYNAMO_JSON_CONTENT_TYPE, DynamoError, DynamoErrorCode, DynamoErrorMapper},
    mapper::{DispatchContext, TableControlPlane, TargetOp, inspect_target_auth},
    streams::{
        StreamDispatchContext,
        authz::{StreamAuthzParams, authorize_stream_op},
    },
    vector::{
        VectorGatewayBackend,
        embedding::{EmbeddingCache, Job},
    },
};
use bytes::{Buf, Bytes};
use contracts::{RequestId, controller::PeerRole};
use gateway_kit::{
    http::{
        ClusterTlsSlot, HttpServerConfig, collect_budgeted_body, parse_content_length, request_id,
        serve_api_http, with_request_id_span,
    },
    plane::{PlaneIsolation, PreAuthPermit},
    security::FrontDoorTransport,
};
use http::{Method, Request, Response, StatusCode, header};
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

/// Shared gateway request context used by the HTTP/1.1 listener and tests.
pub struct GatewayApp {
    embeddings: EmbeddingCache,
    pool: transport::AgentPool,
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
    pub pool: transport::AgentPool,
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
            embeddings: EmbeddingCache::new(
                admission.body_budget().clone(),
                runtime.limits.max_body_bytes,
            ),
            pool: runtime.pool,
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
                parse_content_length(&parts.headers),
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

            if parts.method != Method::POST {
                return DynamoErrorMapper::to_http_response(
                    &DynamoError::validation("only HTTP POST is supported"),
                    &req_id_str,
                );
            }
            if path != "/" {
                return DynamoErrorMapper::to_http_response(
                    &DynamoError::not_found(format!("unknown endpoint path '{path}'")),
                    &req_id_str,
                );
            }

            let request = SigV4Request {
                method,
                path,
                query,
                headers: &parts.headers,
                body: body_bytes.as_bytes(),
            };
            let response = self
                .handle_dynamo_post(preauth, request, transport, req_id, &req_id_str)
                .await;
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
        let Some(target) = request
            .headers
            .get(contracts::headers::amz::TARGET)
            .and_then(|v| v.to_str().ok())
        else {
            return DynamoErrorMapper::to_http_response(
                &DynamoError::validation("missing X-Amz-Target header"),
                req_id,
            );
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
        let auth_meta = match inspect_target_auth(target, json_body.as_ref()) {
            Ok(m) => m,
            Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
        };
        let spec = auth_meta.spec;
        let request_executor: Arc<dyn PartitionExecutor> = Arc::new(PinnedSchemaExecutor::new(
            Arc::clone(&self.executor),
            auth_meta.table_names.len(),
        ));
        let auth_ctx = TableAuthContext {
            spec: Some(spec),
            body: Some(&json_body),
            branch_ctx: auth_meta.branch_ctx.as_ref(),
            executor: Some(&request_executor),
            source_ip: transport.source_ip,
            secure_transport: transport.secure_transport,
            request_id: Some(request_id),
            freshness: spec.freshness,
        };
        if request
            .headers
            .contains_key(contracts::headers::STACK_MUTATION)
        {
            let _permit = match preauth.handoff(spec.plane_class) {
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
                let (effect, arn) = match spec.op {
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
                        let effect = match spec.op {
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
                                if matches!(spec.op, TargetOp::DeleteTable | TargetOp::UpdateTable)
                                {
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
                let mut check = auth::authz::AuthzRequest::new(spec.iam_action, &arn);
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
                Err(err) => DynamoErrorMapper::to_http_response(&err, req_id),
            };
        }
        let is_write = spec.access_mode.is_write();
        let (caller_namespace, stream_caller_ns) = if let Some(mode) = spec.stream_authz() {
            match authorize_stream_op(
                &self.verifier,
                StreamAuthzParams {
                    region: self.control.region(),
                    stream_token_key: self.stream_token_key.as_deref(),
                    spec,
                    mode,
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
                    spec.iam_action,
                    &auth_meta.table_names,
                    spec.is_table_scoped(),
                    is_write,
                    &auth_ctx,
                )
                .await
            {
                Ok(ns) => (ns, None),
                Err(err) => return DynamoErrorMapper::to_http_response(&err, req_id),
            }
        };

        let plane_permit = match preauth.handoff(spec.plane_class) {
            Ok(permit) => permit,
            Err(rej) => return plane_rejection_response(rej, req_id),
        };

        let (embedding, mut jobs) = if json_body
            .get("TextQuery")
            .or_else(|| json_body.get("text_query"))
            .is_some()
        {
            let (tx, rx) = tokio::sync::mpsc::channel::<Job>(1);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let dispatch_branch_ctx = auth_meta.branch_ctx.clone();
        let request_executor = request_executor.clone();
        let json_body = json_body.clone();
        let app = Arc::clone(self);
        let dispatch = run_blocking_request(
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
                    embedding: embedding.as_ref(),
                    cache: &app.embeddings,
                    control: app.control.as_ref(),
                    executor: request_executor.as_ref(),
                    vector_backend: app.vector_backend.as_ref(),
                    coordinator: app.coordinator.as_ref(),
                    admission: app.admission.as_ref(),
                    streams: streams_ctx.as_ref(),
                    branch_ctx: dispatch_branch_ctx.as_ref(),
                    caller_namespace: &caller_namespace,
                };
                spec.execute(&dispatch_ctx, json_body.as_ref())
            },
        );
        let Some(ref mut jobs) = jobs else {
            return dispatch.await;
        };
        tokio::pin!(dispatch);
        tokio::select! {
            response = &mut dispatch => response,
            _ = async {
                while let Some(job) = jobs.recv().await {
                    let result = self.verifier.embed_query(request, &auth_ctx, &self.pool, &self.embeddings, &job).await;
                    let _ = job.reply.send(result);
                }
            } => dispatch.await,
        }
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
        if tables.is_empty() {
            if table_scoped {
                return Err(DynamoError::validation(
                    "table-scoped request requires at least one TableName",
                ));
            }
            return self
                .verifier
                .verify_and_authorize_ctx(request, action, None, is_write, auth_ctx)
                .await
                .map(|id| id.namespace);
        }
        let unscoped = TableAuthContext {
            branch_ctx: None,
            ..*auth_ctx
        };
        let ctx = if tables.len() > 1 {
            &unscoped
        } else {
            auth_ctx
        };
        let mut caller_ns = None;
        for &table in tables {
            caller_ns = Some(
                self.verifier
                    .verify_and_authorize_ctx(request, action, Some(table), is_write, ctx)
                    .await?
                    .namespace,
            );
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

/// Serve HTTP/2 + HTTP/1.1 (cluster mTLS when `tls` is set; allowlist: `Edge`, `GatewayFunction`)
/// until `stopping` fires.
pub async fn serve_http(
    listener: TcpListener,
    tls: Option<ClusterTlsSlot>,
    app: Arc<GatewayApp>,
    max_connections: usize,
    header_timeout: Duration,
    stopping: watch::Receiver<bool>,
) -> Result<()> {
    serve_api_http(
        listener,
        tls,
        HttpServerConfig::api(max_connections, header_timeout, Duration::from_secs(5))
            .with_allowed_roles([PeerRole::Edge, PeerRole::GatewayFunction]),
        stopping,
        move |req, _peer| {
            let app = Arc::clone(&app);
            async move { app.handle_http(req).await }
        },
    )
    .await
}
