use crate::consensus::{ConsensusEngine, ConsensusExecError, ProposeError};
use contracts::controller::PeerRole;
use model::Error;
use pki::PeerPrincipal;
use serde::{Serialize, de::DeserializeOwned};
use std::{borrow::Cow, sync::Arc};
use transport::{ControllerHttpRequest, ControllerHttpResponse, http_json};

pub(crate) fn require_roles<'a>(
    peer: Option<&'a PeerPrincipal>,
    allowed: &[PeerRole],
) -> std::result::Result<&'a PeerPrincipal, ControllerHttpResponse> {
    let Some(principal) = peer else {
        return Err(error_json(401, "mTLS SPIFFE peer certificate required"));
    };
    if !allowed.contains(&principal.role) {
        return Err(error_json(403, "SPIFFE peer role not permitted for route"));
    }
    Ok(principal)
}

pub(crate) async fn run_blocking(
    worker_label: &'static str,
    task: impl FnOnce() -> ControllerHttpResponse + Send + 'static,
) -> ControllerHttpResponse {
    // The worker may have proposed before it failed: the outcome is open.
    tokio::task::spawn_blocking(task)
        .await
        .unwrap_or_else(|_| outcome_unknown_response(worker_label))
}

pub(crate) fn require_binary_content_type(
    req: &ControllerHttpRequest,
) -> std::result::Result<(), ControllerHttpResponse> {
    if !req
        .content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case(contracts::controller::CTRL_BINARY_CONTENT_TYPE)
    {
        return Err(error_json(
            415,
            "controller hot-path API requires application/vnd.gamja.ctrl+bin content type",
        ));
    }
    Ok(())
}

pub(crate) fn parse_binary_body<Req>(
    req: &ControllerHttpRequest,
    decode: fn(&[u8]) -> model::Result<Req>,
) -> std::result::Result<Req, ControllerHttpResponse> {
    require_binary_content_type(req)?;
    decode(&req.body).map_err(error_response)
}

pub(crate) async fn dispatch_binary_with_roles<Req, F>(
    req: ControllerHttpRequest,
    allowed_roles: &[PeerRole],
    worker_label: &'static str,
    decode: fn(&[u8]) -> model::Result<Req>,
    handler: F,
) -> ControllerHttpResponse
where
    Req: Send + 'static,
    F: FnOnce(PeerPrincipal, Req) -> ControllerHttpResponse + Send + 'static,
{
    let peer = match require_roles(req.peer_principal(), allowed_roles) {
        Ok(p) => p.clone(),
        Err(resp) => return resp,
    };
    let body = match parse_binary_body(&req, decode) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    run_blocking(worker_label, move || handler(peer, body)).await
}

pub(crate) async fn dispatch_consensus_with_roles<Req, F>(
    consensus: &ConsensusEngine,
    req: ControllerHttpRequest,
    allowed_roles: &[PeerRole],
    worker_label: &'static str,
    handler: F,
) -> ControllerHttpResponse
where
    Req: DeserializeOwned + Send + 'static,
    F: FnOnce(PeerPrincipal, Req) -> ControllerHttpResponse + Send + 'static,
{
    let peer = match require_roles(req.peer_principal(), allowed_roles) {
        Ok(p) => p.clone(),
        Err(resp) => return resp,
    };
    let body: Req = match http_json::parse_json_body(&req.body) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    match consensus
        .run_consensus_progress(worker_label, move || handler(peer, body))
        .await
    {
        Ok(resp) => resp,
        Err(ConsensusExecError::Unavailable(msg)) => error_json(503, msg),
        Err(ConsensusExecError::WorkerFailed(label)) => outcome_unknown_response(label),
    }
}

pub(crate) async fn dispatch_with_roles<Req, F>(
    req: ControllerHttpRequest,
    allowed_roles: &[PeerRole],
    worker_label: &'static str,
    handler: F,
) -> ControllerHttpResponse
where
    Req: DeserializeOwned + Send + 'static,
    F: FnOnce(PeerPrincipal, Req) -> ControllerHttpResponse + Send + 'static,
{
    let peer = match require_roles(req.peer_principal(), allowed_roles) {
        Ok(p) => p.clone(),
        Err(resp) => return resp,
    };
    let body: Req = match http_json::parse_json_body(&req.body) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    run_blocking(worker_label, move || handler(peer, body)).await
}

pub(crate) fn extract_request_id(
    body: &[u8],
) -> std::result::Result<(Option<String>, Cow<'_, [u8]>), Error> {
    let field = contracts::controller::REQUEST_ID_JSON_FIELD;
    if !body.windows(field.len()).any(|w| w == field.as_bytes()) {
        return Ok((None, Cow::Borrowed(body)));
    }
    let mut val: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| Error::InvalidArgument("invalid JSON request body".into()))?;
    let Some(obj) = val.as_object_mut() else {
        return Ok((None, Cow::Borrowed(body)));
    };
    let Some(raw_id) = obj.remove(field) else {
        return Ok((None, Cow::Borrowed(body)));
    };
    let Some(id_str) = raw_id.as_str() else {
        return Err(Error::InvalidArgument("request_id must be a string".into()));
    };
    contracts::controller::validate_request_id(id_str)?;
    let stripped = serde_json::to_vec(&val).map_err(Error::backend)?;
    Ok((Some(id_str.to_owned()), Cow::Owned(stripped)))
}

pub(crate) async fn dispatch_with_roles_request_id<Req, F>(
    req: ControllerHttpRequest,
    allowed_roles: &[PeerRole],
    worker_label: &'static str,
    handler: F,
) -> ControllerHttpResponse
where
    Req: DeserializeOwned + Send + 'static,
    F: FnOnce(PeerPrincipal, Req, Option<String>) -> ControllerHttpResponse + Send + 'static,
{
    let peer = match require_roles(req.peer_principal(), allowed_roles) {
        Ok(p) => p.clone(),
        Err(resp) => return resp,
    };
    let (request_id, stripped) = match extract_request_id(&req.body) {
        Ok(parts) => parts,
        Err(err) => return error_response(err),
    };
    let body: Req = match http_json::parse_json_body(&stripped) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    run_blocking(worker_label, move || handler(peer, body, request_id)).await
}

pub(crate) async fn dispatch_optional_with_roles<Req, F>(
    req: ControllerHttpRequest,
    allowed_roles: &[PeerRole],
    worker_label: &'static str,
    handler: F,
) -> ControllerHttpResponse
where
    Req: DeserializeOwned + Default + Send + 'static,
    F: FnOnce(PeerPrincipal, Req) -> ControllerHttpResponse + Send + 'static,
{
    let peer = match require_roles(req.peer_principal(), allowed_roles) {
        Ok(p) => p.clone(),
        Err(resp) => return resp,
    };
    let body: Req = match http_json::parse_optional_json_body(&req.body) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    run_blocking(worker_label, move || handler(peer, body)).await
}

fn json_status_response<T: Serialize>(status: u16, value: &T) -> ControllerHttpResponse {
    let bytes = http_json::encode_json_bytes(value).unwrap_or_default();
    ControllerHttpResponse::json(status, bytes)
}

pub(crate) fn ok_binary<T>(
    value: &T,
    encode: fn(&T) -> model::Result<Vec<u8>>,
) -> ControllerHttpResponse {
    match encode(value) {
        Ok(bytes) => ControllerHttpResponse::binary(200, bytes),
        // The handler already ran; only its reply was lost.
        Err(err) => outcome_unknown_response(&format!("failed to encode binary reply: {err}")),
    }
}

pub(crate) fn ok_binary_bytes(bytes: Vec<u8>) -> ControllerHttpResponse {
    ControllerHttpResponse::binary(200, bytes)
}

pub(crate) fn ok_json<T: Serialize>(value: &T) -> ControllerHttpResponse {
    match http_json::encode_json_bytes(value) {
        Ok(bytes) => ControllerHttpResponse::json(200, bytes),
        // The handler already ran; only its reply was lost.
        Err(err) => outcome_unknown_response(&format!("failed to serialize reply: {err}")),
    }
}

pub(crate) fn ok_json_arcs<T: Serialize>(items: &[Arc<T>]) -> ControllerHttpResponse {
    struct ArcSlice<'a, T>(&'a [Arc<T>]);
    impl<T: Serialize> Serialize for ArcSlice<'_, T> {
        fn serialize<S: serde::Serializer>(
            &self,
            serializer: S,
        ) -> std::result::Result<S::Ok, S::Error> {
            serializer.collect_seq(self.0.iter().map(Arc::as_ref))
        }
    }
    ok_json(&ArcSlice(items))
}

/// Error reply for a route that chooses its status directly.
///
/// The body is the typed envelope: `error` carries `msg` verbatim and `code`
/// carries the kind implied by `status`.
pub(crate) fn error_json(status: u16, msg: &str) -> ControllerHttpResponse {
    ControllerHttpResponse::json(status, http_json::encode_status_error_body(status, msg))
}

/// `500` whose typed code tells clients the request may have been applied and
/// must not be replayed.
fn outcome_unknown_response(msg: &str) -> ControllerHttpResponse {
    ControllerHttpResponse::json(
        500,
        http_json::encode_domain_error_body(&Error::outcome_unknown(msg.to_owned())),
    )
}

pub(crate) fn error_response(error: Error) -> ControllerHttpResponse {
    let (status, body) = http_json::encode_domain_error(&error);
    ControllerHttpResponse::json(status, body)
}

/// HTTP reply for a proposal failure.
///
/// `NotLeader` and `NoQuorum` are refusals issued before anything reached the
/// log (post-append failures arrive as `Other(OutcomeUnknown)`, see
/// `ProposeError::after_local_append`):
/// - with a known leader: `421` + `LeaderRedirect` body + leader hint;
/// - otherwise: `503` with a typed `ResourceExhausted` envelope, so clients
///   may safely try another seed. The text stays verbatim in `error`.
///
/// `Other` follows the domain status table; `OutcomeUnknown` is a typed `503`
/// that clients never replay.
pub(crate) fn propose_error_response(err: ProposeError) -> ControllerHttpResponse {
    match err {
        ProposeError::NotLeader(redirect) if redirect.leader_addr.is_some() => {
            let hint = redirect.leader_addr.clone();
            json_status_response(421, &redirect).with_leader_hint(hint)
        }
        ProposeError::NotLeader(redirect) => error_json(503, &redirect.message),
        ProposeError::NoQuorum(message) => error_json(503, &message),
        ProposeError::Other(e) => error_response(e),
    }
}

