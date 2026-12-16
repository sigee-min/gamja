//! Dual wire HTTP/1.1 router auto-negotiating `X-Amz-Target: AmazonSQS.<Op>` (`awsJson1_0`)
//! and `2012-11-05` `AWS Query` XML (`application/x-www-form-urlencoded`).

use super::{
    authz::{authz_context, bind_caller_namespace, classify_op},
    plane::{classify_sqs_plane, freshness_for_sqs_op, plane_rejection_response},
    response::{encode_response, response_budget_exhausted},
};
use crate::{
    auth_sigv4::{SigV4Request, SigV4Verifier},
    config::receive_admission_bytes,
    error::{SqsWireFormat, body_collect_error_response, to_http_error},
    wire_json::decode_json_request,
    wire_xml::decode_query_request,
};
use bytes::Bytes;
use contracts::{
    controller::PeerRole,
    sqs::{SqsError, SqsErrorCode, SqsPort, SqsResult, SqsRpcRequest, SqsRpcResponse},
};
use gateway_kit::{
    http::{
        BodyByteBudget, ClusterTlsSlot, HttpServerConfig, collect_budgeted_body,
        parse_content_length, request_id, serve_api_http, with_request_id_span,
    },
    plane::PlaneIsolation,
};
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use model::Result;
use parking_lot::Mutex;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch};

/// Bounded buffered-body memory and timeout limits for [`SqsGatewayApp`].
#[derive(Clone, Copy, Debug)]
pub struct SqsGatewayLimits {
    pub max_body_bytes: usize,
    pub max_inflight_body_bytes: usize,
    pub max_inflight_response_bytes: usize,
    pub body_read_timeout: Duration,
    pub request_timeout: Duration,
}

/// Shared stateless SQS HTTP gateway application.
pub struct SqsGatewayApp {
    backend: Arc<dyn SqsPort>,
    verifier: Arc<SigV4Verifier>,
    plane: Arc<PlaneIsolation>,
    body_budget: Arc<BodyByteBudget>,
    response_budget: Arc<BodyByteBudget>,
    max_body_bytes: usize,
    body_read_timeout: Duration,
    request_timeout: Duration,
}

impl SqsGatewayApp {
    pub fn new(
        backend: Arc<dyn SqsPort>,
        verifier: Arc<SigV4Verifier>,
        plane: Arc<PlaneIsolation>,
        limits: SqsGatewayLimits,
    ) -> Arc<Self> {
        let inflight_limit = limits.max_inflight_body_bytes.max(limits.max_body_bytes);
        Arc::new(Self {
            backend,
            verifier,
            plane,
            body_budget: Arc::new(BodyByteBudget::new(inflight_limit)),
            response_budget: Arc::new(BodyByteBudget::new(limits.max_inflight_response_bytes)),
            max_body_bytes: limits.max_body_bytes,
            body_read_timeout: limits.body_read_timeout,
            request_timeout: limits.request_timeout,
        })
    }

    #[cfg(test)]
    pub fn plane(&self) -> &Arc<PlaneIsolation> {
        &self.plane
    }

    /// Current aggregate buffered request body bytes reserved across in-flight requests.
    #[cfg(test)]
    pub(crate) fn inflight_body_bytes(&self) -> usize {
        self.body_budget.in_use()
    }

    /// Current aggregate buffered response bytes reserved across in-flight receives.
    #[cfg(test)]
    pub(crate) fn inflight_response_bytes(&self) -> usize {
        self.response_budget.in_use()
    }

    pub async fn handle_http(self: Arc<Self>, req: Request<Incoming>) -> Response<Full<Bytes>> {
        self.handle_http_body(req).await
    }

    pub async fn handle_http_body<B>(self: Arc<Self>, req: Request<B>) -> Response<Full<Bytes>>
    where
        B: hyper::body::Body + Unpin + Send,
        B::Data: bytes::Buf + Send,
        B::Error: Send,
    {
        let (parts, body) = req.into_parts();
        let Ok(req_id_val) = request_id(&parts) else {
            return gateway_kit::http::request_id_unavailable_response();
        };
        let req_id = req_id_val.to_string();
        with_request_id_span(req_id_val, async move {
            let peer_ip = parts.extensions.get::<SocketAddr>().map(SocketAddr::ip);
            let fmt = negotiate_wire_format(&parts.headers);

            let preauth = match self.plane.try_acquire_preauth() {
                Ok(permit) => permit,
                Err(rej) => return plane_rejection_response(rej, fmt, &req_id),
            };

            let declared_len = parse_content_length(&parts.headers);
            let body_bytes = match collect_budgeted_body(
                body,
                declared_len,
                self.max_body_bytes,
                &self.body_budget,
                self.body_read_timeout,
            )
            .await
            {
                Ok(b) => b,
                Err(err) => return body_collect_error_response(err, fmt, &req_id),
            };

            let path = parts.uri.path();
            let query = parts.uri.query().unwrap_or("");
            let method = parts.method.as_str();

            // Decode an unbound request, authenticate, bind the caller namespace, then authorize the
            // canonical queue ARN before returning any existence errors (`NonExistentQueue`).
            let (op_name, parsed) = match fmt {
                SqsWireFormat::Json10 => {
                    let target = parts
                        .headers
                        .get("x-amz-target")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.strip_prefix("AmazonSQS."))
                        .unwrap_or("");
                    if target.is_empty() {
                        return to_http_error(
                            &SqsError::missing_param("Missing X-Amz-Target AmazonSQS.<Operation>"),
                            fmt,
                            &req_id,
                        );
                    }
                    match decode_json_request(target, &body_bytes) {
                        Ok(r) => (target.to_owned(), r),
                        Err(e) => return to_http_error(&e, fmt, &req_id),
                    }
                }
                SqsWireFormat::QueryXml => match decode_query_request(path, query, &body_bytes) {
                    Ok(pair) => pair,
                    Err(e) => return to_http_error(&e, fmt, &req_id),
                },
            };

            let (action, is_write) = classify_op(&op_name);
            let plane_class = classify_sqs_plane(&op_name);
            let freshness = freshness_for_sqs_op(&op_name);
            let sig_req = SigV4Request {
                method,
                path,
                query,
                headers: &parts.headers,
                body: &body_bytes,
            };
            let caller = match self
                .verifier
                .authenticate_with_freshness(sig_req, is_write, freshness)
                .await
            {
                Ok(caller) => caller,
                Err(e) => return to_http_error(&e, fmt, &req_id),
            };
            // Bind the caller namespace first; the authorized ARN is derived from the bound request
            // that execution receives, never from a decoder placeholder.
            let final_req = match bind_caller_namespace(parsed, caller.namespace()) {
                Ok(r) => r,
                Err(e) => return to_http_error(&e, fmt, &req_id),
            };
            let transport = self.verifier.resolve_edge_transport(
                peer_ip,
                gateway_kit::http::verified_peer(&parts.extensions),
                &parts.headers,
            );
            if parts
                .headers
                .contains_key(contracts::headers::STACK_MUTATION)
            {
                let _permit = match preauth.handoff(plane_class) {
                    Ok(permit) => permit,
                    Err(rej) => return plane_rejection_response(rej, fmt, &req_id),
                };
                let result = async {
                    use contracts::{
                        sqs::{parse_queue_url_parts, queue_gamja_arn},
                        stack_rpc::mutation::Effect,
                    };
                    let ((namespace, name), effect) = match final_req {
                        SqsRpcRequest::CreateQueue(r) => (
                            (r.namespace, r.queue_name),
                            Effect::CreateQueue {
                                attributes: r.attributes,
                                tags: r.tags,
                            },
                        ),
                        SqsRpcRequest::SetQueueAttributes(r) => (
                            parse_queue_url_parts(&r.queue_url, "root")?,
                            Effect::SetQueueAttributes(r.attributes),
                        ),
                        SqsRpcRequest::DeleteQueue(r) => {
                            (parse_queue_url_parts(&r.queue_url, "root")?, Effect::Delete)
                        }
                        SqsRpcRequest::GetQueueAttributes(r) => (
                            parse_queue_url_parts(&r.queue_url, "root")?,
                            Effect::Recover,
                        ),
                        _ => return Err(SqsError::access_denied("unsupported stack operation")),
                    };
                    if Some(namespace.as_str()) != caller.namespace() {
                        return Err(SqsError::access_denied("queue namespace mismatch"));
                    }
                    let arn = queue_gamja_arn(self.verifier.region(), &namespace, &name);
                    let mut check = auth::authz::AuthzRequest::new(action, &arn);
                    check.request_id = Some(req_id_val);
                    check.source_ip = transport.source_ip;
                    check.secure_transport = transport.secure_transport;
                    self.verifier
                        .inner
                        .publish_stack(sig_req, check, effect)
                        .await
                        .map_err(SqsError::from_model_error)
                }
                .await;
                return match result {
                    Ok(reply) => Response::new(Full::new(Bytes::from(reply))),
                    Err(err) => to_http_error(&err, fmt, &req_id),
                };
            }
            let authorized = match authz_context(
                self.backend.as_ref(),
                self.verifier.region(),
                &final_req,
                caller.namespace(),
                transport,
            )
            .await
            {
                Ok(mut ctx) => {
                    ctx.request_id = Some(req_id_val);
                    self.verifier
                        .authorize_with_freshness(&caller, action, ctx, freshness)
                        .await
                }
                Err(e) => Err(e),
            };
            if let Err(e) = authorized {
                return to_http_error(&e, fmt, &req_id);
            }

            let _plane_permit = match preauth.handoff(plane_class) {
                Ok(permit) => permit,
                Err(rej) => return plane_rejection_response(rej, fmt, &req_id),
            };

            // Release raw request body buffer and its aggregate byte-budget lease before executing
            // potentially long-polling SQS operations (e.g. ReceiveMessage WaitTimeSeconds).
            drop(body_bytes);

            self.execute_request(final_req, &op_name, fmt, &req_id)
                .await
        })
        .await
    }

    pub(crate) async fn execute_request(
        &self,
        request: SqsRpcRequest,
        op_name: &str,
        fmt: SqsWireFormat,
        req_id: &str,
    ) -> Response<Full<Bytes>> {
        let shared_lease = if matches!(request, SqsRpcRequest::ReceiveMessage(_)) {
            let Some(lease) = self
                .response_budget
                .try_reserve(receive_admission_bytes(fmt))
            else {
                return to_http_error(&response_budget_exhausted(), fmt, req_id);
            };
            Some(Arc::new(Mutex::new(Some(lease))))
        } else {
            None
        };
        let wait_timeout = self.request_timeout.max(Duration::from_secs(25));
        let rpc_fut =
            tokio::time::timeout(wait_timeout, execute_sqs(self.backend.as_ref(), request));
        let rpc_result = match shared_lease.as_ref() {
            Some(token) => transport::scope_rpc_lifetime(Arc::clone(token), rpc_fut).await,
            None => rpc_fut.await,
        }
        .unwrap_or_else(|_| Err(SqsError::internal("SQS request timed out")));

        let result = rpc_result.and_then(|response| {
            let lease = shared_lease.as_ref().and_then(|slot| slot.lock().take());
            encode_response(response, fmt, op_name, req_id, &self.response_budget, lease)
        });

        match result {
            Ok(bytes) => {
                let mut resp = Response::new(Full::new(bytes));
                *resp.status_mut() = StatusCode::OK;
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    header::HeaderValue::from_static(fmt.content_type()),
                );
                if let Ok(v) = header::HeaderValue::from_str(req_id) {
                    resp.headers_mut().insert("x-amzn-requestid", v);
                }
                resp
            }
            Err(err) => to_http_error(&err, fmt, req_id),
        }
    }
}

fn negotiate_wire_format(headers: &http::HeaderMap) -> SqsWireFormat {
    if headers
        .get("x-amz-target")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.starts_with("AmazonSQS."))
    {
        return SqsWireFormat::Json10;
    }
    if headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("x-amz-json"))
    {
        return SqsWireFormat::Json10;
    }
    SqsWireFormat::QueryXml
}

async fn execute_sqs(backend: &dyn SqsPort, req: SqsRpcRequest) -> SqsResult<SqsRpcResponse> {
    Ok(match req {
        SqsRpcRequest::CreateQueue(r) => {
            SqsRpcResponse::CreateQueue(backend.create_queue(&r).await?)
        }
        SqsRpcRequest::DeleteQueue(r) => {
            backend.delete_queue(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::GetQueueUrl(r) => {
            SqsRpcResponse::GetQueueUrl(backend.get_queue_url(&r).await?)
        }
        SqsRpcRequest::GetQueueAttributes(r) => {
            SqsRpcResponse::GetQueueAttributes(backend.get_queue_attributes(&r).await?)
        }
        SqsRpcRequest::SetQueueAttributes(r) => {
            backend.set_queue_attributes(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::ListQueues(r) => SqsRpcResponse::ListQueues(backend.list_queues(&r).await?),
        SqsRpcRequest::PurgeQueue(r) => {
            backend.purge_queue(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::SendMessage(r) => {
            SqsRpcResponse::SendMessage(backend.send_message(&r).await?)
        }
        SqsRpcRequest::SendMessageBatch(r) => {
            SqsRpcResponse::SendMessageBatch(backend.send_message_batch(&r).await?)
        }
        SqsRpcRequest::ReceiveMessage(r) => {
            SqsRpcResponse::ReceiveMessage(backend.receive_message(&r).await?)
        }
        SqsRpcRequest::DeleteMessage(r) => {
            backend.delete_message(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::DeleteMessageBatch(r) => {
            SqsRpcResponse::DeleteMessageBatch(backend.delete_message_batch(&r).await?)
        }
        SqsRpcRequest::ChangeMessageVisibility(r) => {
            backend.change_message_visibility(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::ChangeMessageVisibilityBatch(r) => {
            SqsRpcResponse::ChangeMessageVisibilityBatch(
                backend.change_message_visibility_batch(&r).await?,
            )
        }
        SqsRpcRequest::AddPermission(r) => {
            backend.add_permission(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::RemovePermission(r) => {
            backend.remove_permission(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::TagQueue(r) => {
            backend.tag_queue(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::UntagQueue(r) => {
            backend.untag_queue(&r).await?;
            SqsRpcResponse::Ack
        }
        SqsRpcRequest::ListQueueTags(r) => {
            SqsRpcResponse::ListQueueTags(backend.list_queue_tags(&r).await?)
        }
        SqsRpcRequest::ListDeadLetterSourceQueues(r) => SqsRpcResponse::ListDeadLetterSourceQueues(
            backend.list_dead_letter_source_queues(&r).await?,
        ),
        SqsRpcRequest::StartMessageMoveTask(r) => {
            SqsRpcResponse::StartMessageMoveTask(backend.start_message_move_task(&r).await?)
        }
        SqsRpcRequest::CancelMessageMoveTask(r) => {
            SqsRpcResponse::CancelMessageMoveTask(backend.cancel_message_move_task(&r).await?)
        }
        SqsRpcRequest::ListMessageMoveTasks(r) => {
            SqsRpcResponse::ListMessageMoveTasks(backend.list_message_move_tasks(&r).await?)
        }
        SqsRpcRequest::PeekMessages(_)
        | SqsRpcRequest::ClaimMessageByCursor(_)
        | SqsRpcRequest::SendMessageById(_)
        | SqsRpcRequest::SendRedrivenMessage(_) => {
            return Err(SqsError::new(
                SqsErrorCode::UnsupportedOperation,
                "Internal SQS operations are not exposed by the AWS HTTP gateway",
            ));
        }
        SqsRpcRequest::GetQueueAuthzInfo { queue_url } => {
            SqsRpcResponse::GetQueueAuthzInfo(backend.get_queue_authz_info(&queue_url).await?)
        }
    })
}

/// Serve HTTP/2 + HTTP/1.1 (mTLS allowlist: `Edge`, `GatewayFunction`) until `stopping` fires.
pub async fn serve_http(
    listener: TcpListener,
    tls: Option<ClusterTlsSlot>,
    app: Arc<SqsGatewayApp>,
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
    use contracts::{
        sqs::{
            ClaimMessageByCursorReq, ClaimMessageByCursorResp, PeekMessagesReq, PeekMessagesResp,
        },
        test_support::RecordingSqs,
    };

    #[tokio::test]
    async fn internal_sqs_requests_are_unsupported() {
        let backend = RecordingSqs::default();
        for request in [
            SqsRpcRequest::PeekMessages(PeekMessagesReq::default()),
            SqsRpcRequest::ClaimMessageByCursor(ClaimMessageByCursorReq::default()),
        ] {
            let error = execute_sqs(&backend, request).await.unwrap_err();
            assert_eq!(error.code, SqsErrorCode::UnsupportedOperation);
        }
    }

    #[test]
    fn internal_sqs_responses_are_not_encoded() {
        let budget = BodyByteBudget::new(4096);
        for response in [
            SqsRpcResponse::PeekMessages(PeekMessagesResp::default()),
            SqsRpcResponse::ClaimMessageByCursor(ClaimMessageByCursorResp::default()),
        ] {
            for format in [SqsWireFormat::Json10, SqsWireFormat::QueryXml] {
                let error = encode_response(
                    response.clone(),
                    format,
                    "Internal",
                    "request-id",
                    &budget,
                    None,
                )
                .unwrap_err();
                assert_eq!(error.code, SqsErrorCode::InternalError);
            }
        }
    }
}
