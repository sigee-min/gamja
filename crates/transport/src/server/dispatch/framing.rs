use super::super::{
    ControllerHandler, ControllerHttpRequest, PeerConnection, ResponseBody, ServerState,
    limits::{self, InboundBody},
};
use crate::{
    http_server::{hardened_http1_builder, wait_for_shutdown_signal},
    wire,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Method, Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use model::Error;
use parking_lot::Mutex;
use std::{convert::Infallible, net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::watch,
};

/// Maximum JSON request body accepted by `/v1/ctrl/*` controller API routes (256 KiB).
const MAX_CONTROLLER_JSON_BODY: usize = 256 * 1024;
/// Maximum unread request body bytes drained on pre-body HTTP rejections to prevent loopback RSTs.
const PRE_BODY_DRAIN_MAX_BYTES: usize = 4096;
const PRE_BODY_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(50);

/// Drain small unread HTTP/1.1 request bodies (<= 4 KiB) before returning an early rejection so
/// loopback clients read the `401`/`403` status cleanly instead of hitting TCP `ECONNRESET`; set
/// `Connection: close` when the body is larger or times out so DoS bounds stay strict.
pub(in crate::server) async fn reject_pre_body(
    mut body: InboundBody,
    mut resp: Response<ResponseBody>,
) -> Response<ResponseBody> {
    let is_hyper = matches!(body, InboundBody::Hyper(_));
    if !matches!(body, InboundBody::Hyper(_) | InboundBody::Mux { .. }) || body.is_end_stream() {
        return resp;
    }
    let insert_close = |r: &mut Response<ResponseBody>| {
        if is_hyper {
            r.headers_mut().insert(
                hyper::header::CONNECTION,
                hyper::header::HeaderValue::from_static("close"),
            );
        }
    };
    if body
        .size_hint_upper()
        .is_some_and(|n| n > PRE_BODY_DRAIN_MAX_BYTES as u64)
    {
        insert_close(&mut resp);
        return resp;
    }
    let deadline = tokio::time::Instant::now() + PRE_BODY_DRAIN_TIMEOUT;
    let mut drained = 0usize;
    loop {
        match tokio::time::timeout_at(deadline, body.next_chunk()).await {
            Ok(None) => return resp,
            Ok(Some(Ok(chunk))) => {
                drained = drained.saturating_add(chunk.len());
                if drained > PRE_BODY_DRAIN_MAX_BYTES {
                    break;
                }
            }
            Ok(Some(Err(_))) | Err(_) => break,
        }
    }
    insert_close(&mut resp);
    resp
}

pub(crate) struct RpcRequest {
    pub(crate) path: String,
    pub(crate) headers: HeaderMap,
    pub(crate) peer: Option<Arc<PeerConnection>>,
    pub(crate) remote_addr: Option<SocketAddr>,
    pub(crate) body: InboundBody,
}

impl RpcRequest {
    pub(crate) fn path(&self) -> &str {
        &self.path
    }

    pub(crate) fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub(crate) fn peer(&self) -> Option<&PeerConnection> {
        self.peer.as_deref()
    }

    pub(crate) fn body(&self) -> &InboundBody {
        &self.body
    }

    pub(crate) fn into_body(self) -> InboundBody {
        self.body
    }
}

pub(super) fn extract_peer_identity(
    peer: Option<Arc<PeerConnection>>,
) -> (Option<pki::PeerPrincipal>, Option<[u8; 16]>) {
    match peer {
        Some(p) => {
            let fp = p.fingerprint();
            let principal = Arc::try_unwrap(p).map_or_else(
                |arc| arc.identity.principal.clone(),
                |owned| owned.identity.principal,
            );
            (Some(principal), Some(fp))
        }
        None => (None, None),
    }
}

/// Serve `:7443` `gamja-controller` HTTP/1.1 JSON-over-mTLS connections with graceful drain.
pub(in crate::server) async fn serve_http_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    state: Arc<ServerState>,
    peer: Option<PeerConnection>,
    remote_addr: Option<SocketAddr>,
    mut stopping: watch::Receiver<bool>,
) {
    if *stopping.borrow() {
        return;
    }
    let timeout = state.config.request_timeout;
    let keep_alive = state.keep_alive;
    let peer = peer.map(Arc::new);
    let deadline = Mutex::new(tokio::time::Instant::now() + timeout);
    let service = service_fn(|request: Request<Incoming>| {
        *deadline.lock() = tokio::time::Instant::now() + timeout;
        let peer = peer.clone();
        let state = state.clone();
        async move {
            if request.method() != Method::POST {
                return Ok::<_, Infallible>(
                    reject_pre_body(
                        InboundBody::Hyper(request.into_body()),
                        response(
                            405,
                            wire::error_response(&Error::InvalidArgument(
                                "RPC requires POST".into(),
                            )),
                        ),
                    )
                    .await,
                );
            }
            let (parts, body) = request.into_parts();
            let rpc_req = RpcRequest {
                path: parts.uri.path().to_owned(),
                headers: parts.headers,
                peer,
                remote_addr,
                body: InboundBody::Hyper(body),
            };
            Ok::<_, Infallible>(super::handle_rpc(rpc_req, state).await)
        }
    });
    let mut builder = hardened_http1_builder();
    builder
        .keep_alive(keep_alive)
        .max_headers(limits::HEADER_COUNT)
        .max_buf_size(limits::HEADER_BYTES)
        .max_header_size(limits::HEADER_BYTES)
        .header_read_timeout(timeout);
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    tokio::pin!(connection);
    let mut shutting_down = false;
    loop {
        let expires = *deadline.lock();
        if shutting_down {
            let _ = tokio::time::timeout_at(expires, connection.as_mut()).await;
            return;
        }
        tokio::select! {
            res = tokio::time::timeout_at(expires, connection.as_mut()) => {
                if res.is_ok() || *deadline.lock() <= expires {
                    return;
                }
            }
            _ = wait_for_shutdown_signal(&mut stopping) => {
                connection.as_mut().graceful_shutdown();
                shutting_down = true;
            }
        }
    }
}

pub(super) fn validate_rpc_envelope(
    request: &RpcRequest,
    state: &ServerState,
) -> Result<(), Error> {
    if let Some(auth) = &state.authorization {
        auth.authorize(request.headers())?;
    }
    if request.path().len() > 64 || request.path().contains('?') {
        return Err(Error::InvalidArgument("invalid RPC path".into()));
    }
    if request
        .headers()
        .contains_key(hyper::header::CONTENT_ENCODING)
    {
        return Err(Error::InvalidArgument(
            "RPC content encoding is unsupported".into(),
        ));
    }
    Ok(())
}

pub(crate) fn is_controller_json_path(path: &str) -> bool {
    path.starts_with(contracts::controller::CTRL_PATH_PREFIX)
}

/// A dispatch-level refusal that the endpoint states as a bare status and text:
/// the typed envelope's kind follows the status ([`crate::http_json::status_error_kind`]).
fn status_error_response(status: u16, message: &str) -> Response<ResponseBody> {
    json_error_response(
        status,
        crate::http_json::encode_status_error_body(status, message),
    )
}

/// A request body that could not be collected: the status comes from the body
/// error authority, the typed envelope carries the exact domain kind.
fn body_error_response(error: limits::BodyError) -> Response<ResponseBody> {
    let status = error.request_status();
    let error = Error::from(error);
    json_error_response(status, crate::http_json::encode_domain_error_body(&error))
}

fn json_error_response(status: u16, body: Vec<u8>) -> Response<ResponseBody> {
    let mut response = Response::new(Full::new(Bytes::from(body)).boxed_unsync());
    *response.status_mut() = crate::http_json::status_from_u16(status);
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    response
}

pub(super) async fn dispatch_controller_json(
    request: RpcRequest,
    state: &ServerState,
    handler: &ControllerHandler,
) -> Response<ResponseBody> {
    let RpcRequest {
        path,
        headers,
        peer,
        remote_addr,
        body,
    } = request;

    use contracts::controller::{
        CTRL_CONSENSUS_PREFIX, ControllerFramingClass, ControllerRoute, ControllerWireMode,
    };
    let route = ControllerRoute::from_path(&path);
    let wire = route.map_or(ControllerWireMode::Json, ControllerRoute::wire_mode);
    let framing = route.map_or_else(
        || {
            if path.starts_with(CTRL_CONSENSUS_PREFIX) {
                ControllerFramingClass::Consensus
            } else {
                ControllerFramingClass::Standard
            }
        },
        ControllerRoute::framing_class,
    );
    let raw_content_type = headers
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let media = raw_content_type.split(';').next().unwrap_or("").trim();
    if wire.is_binary() {
        if !media.eq_ignore_ascii_case(contracts::controller::CTRL_BINARY_CONTENT_TYPE) {
            return reject_pre_body(
                body,
                status_error_response(
                    415,
                    "controller hot-path API requires application/vnd.gamja.ctrl+bin content type",
                ),
            )
            .await;
        }
    } else if !media.eq_ignore_ascii_case("application/json") {
        return reject_pre_body(
            body,
            status_error_response(400, "controller API requires application/json content type"),
        )
        .await;
    }
    let content_type = if wire.preserves_content_type_params() {
        raw_content_type
    } else {
        media
    }
    .to_owned();

    let peer = peer.map(|p| {
        Arc::try_unwrap(p).map_or_else(|arc| arc.identity.clone(), |owned| owned.identity)
    });
    if state.config.enforces_role_rbac() && framing != ControllerFramingClass::Enrollment {
        let Some(ref peer_id) = peer else {
            return reject_pre_body(
                body,
                status_error_response(401, "mTLS SPIFFE peer certificate required"),
            )
            .await;
        };
        if framing == ControllerFramingClass::Consensus
            && peer_id.principal.role != pki::PeerRole::Controller
        {
            return reject_pre_body(
                body,
                status_error_response(403, "controller consensus requires PeerRole::Controller"),
            )
            .await;
        }
    }

    let max_body = if wire.is_binary() {
        contracts::controller::MAX_CTRL_FRAME_BYTES
    } else {
        MAX_CONTROLLER_JSON_BODY
    };
    let body = match limits::read(body, max_body, state.config.request_timeout).await {
        Ok(bytes) => Vec::from(bytes),
        Err(error) => return body_error_response(error),
    };

    let reply = handler(ControllerHttpRequest {
        path,
        content_type,
        body,
        peer,
        remote_addr,
    })
    .await;

    let mut resp = Response::new(Full::new(Bytes::from(reply.body)).boxed_unsync());
    *resp.status_mut() = crate::http_json::status_from_u16(reply.status);
    resp.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static(reply.content_type),
    );
    if reply.close_connection {
        resp.headers_mut().insert(
            hyper::header::CONNECTION,
            hyper::header::HeaderValue::from_static("close"),
        );
    }
    if let Some(leader) = reply.leader_hint
        && let Ok(val) = hyper::header::HeaderValue::from_str(&leader)
    {
        resp.headers_mut().insert(contracts::headers::LEADER, val);
    }
    resp
}

pub(crate) fn response(status: u16, bytes: impl Into<Bytes>) -> Response<ResponseBody> {
    let mut response = Response::new(Full::new(bytes.into()).boxed_unsync());
    *response.status_mut() = crate::http_json::status_from_u16(status);
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/x-gamja-rpc"),
    );
    response
}

pub(crate) fn reply_error(error: Error) -> Response<ResponseBody> {
    response(error.kind().rpc_status(), wire::error_response(&error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::ErrorKind;
    use streaming::http::BodyReadError;

    async fn decode(response: Response<ResponseBody>) -> (u16, Error) {
        let status = response.status().as_u16();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, crate::http_json::decode_domain_error(status, &body))
    }

    #[tokio::test]
    async fn body_failures_reply_with_the_body_status_and_a_typed_kind() {
        for (error, status, kind) in [
            (BodyReadError::TooLarge, 413, ErrorKind::InvalidArgument),
            (BodyReadError::StreamFailed, 400, ErrorKind::InvalidArgument),
            (BodyReadError::TimedOut, 408, ErrorKind::ResourceExhausted),
        ] {
            let (got, err) = decode(body_error_response(limits::BodyError::Read(error))).await;
            assert_eq!(got, status);
            assert_eq!(err.kind(), kind);
            assert_eq!(err.message(), Some(error.message()));
        }
    }

    #[tokio::test]
    async fn dispatch_refusals_carry_typed_kinds_and_keep_their_text() {
        for (status, text, kind) in [
            (
                400,
                "controller API requires application/json content type",
                ErrorKind::InvalidArgument,
            ),
            (
                401,
                "mTLS SPIFFE peer certificate required",
                ErrorKind::Unauthorized,
            ),
            (
                403,
                "controller consensus requires PeerRole::Controller",
                ErrorKind::Unauthorized,
            ),
        ] {
            let response = status_error_response(status, text);
            let (got, err) = decode(response).await;
            assert_eq!(got, status);
            assert_eq!(err.kind(), kind);
        }
        let body = crate::http_json::encode_status_error_body(400, "typed text");
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["error"], "typed text");
        assert_eq!(parsed["code"], ErrorKind::InvalidArgument.code());
    }
}
