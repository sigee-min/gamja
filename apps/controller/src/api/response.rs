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

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    struct Sample {
        value: u32,
    }

    #[test]
    fn json_helpers_delegate_to_http_json_and_map_errors() {
        let parsed: Sample = http_json::parse_json_body(br#"{"value":7}"#).unwrap();
        assert_eq!(parsed, Sample { value: 7 });
        assert_eq!(
            error_response(http_json::parse_json_body::<Sample>(b"{bad").unwrap_err()).status,
            400
        );

        let opt_empty: Sample = http_json::parse_optional_json_body(b"").unwrap();
        assert_eq!(opt_empty, Sample::default());
        let opt_val: Sample = http_json::parse_optional_json_body(br#"{"value":9}"#).unwrap();
        assert_eq!(opt_val, Sample { value: 9 });

        let ok = ok_json(&Sample { value: 11 });
        assert_eq!(ok.status, 200);
        assert_eq!(
            http_json::parse_json_body::<Sample>(&ok.body).unwrap(),
            Sample { value: 11 }
        );

        let err = error_response(Error::Conflict("dup".into()));
        assert_eq!(err.status, 409);
        let err_val: serde_json::Value = http_json::parse_json_body(&err.body).unwrap();
        assert!(err_val["error"].as_str().unwrap().contains("dup"));

        let bad = error_response(Error::invalid_input("invalid request", "line 2: bad field"));
        assert_eq!(bad.status, 400);
        let bad_val: serde_json::Value = http_json::parse_json_body(&bad.body).unwrap();
        assert!(
            bad_val["error"]
                .as_str()
                .unwrap()
                .contains("line 2: bad field")
        );
    }

    fn decoded(resp: &ControllerHttpResponse) -> Error {
        http_json::decode_domain_error(resp.status, &resp.body)
    }

    fn redirect(addr: Option<&str>, message: &str) -> contracts::controller::LeaderRedirect {
        contracts::controller::LeaderRedirect {
            leader_id: None,
            leader_addr: addr.map(str::to_owned),
            term: contracts::replication::AuthorityTerm(4),
            message: message.to_owned(),
        }
    }

    #[test]
    fn pre_append_refusals_are_typed_and_preserve_error_text() {
        let resp = propose_error_response(ProposeError::NoQuorum(
            "controller quorum unavailable".into(),
        ));
        assert_eq!(resp.status, 503);
        let payload: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(payload["error"], "controller quorum unavailable");
        let err = decoded(&resp);
        assert!(matches!(err, Error::ResourceExhausted(m) if m == "controller quorum unavailable"));

        let resp = propose_error_response(ProposeError::NotLeader(redirect(
            None,
            "controller quorum unavailable: no active leader",
        )));
        assert_eq!(resp.status, 503);
        let err = decoded(&resp);
        assert!(matches!(err, Error::ResourceExhausted(_)));

        let resp = propose_error_response(ProposeError::NotLeader(redirect(
            Some("https://10.0.0.2:7443"),
            "redirecting to active controller leader",
        )));
        assert_eq!(resp.status, 421);
        assert_eq!(resp.leader_hint.as_deref(), Some("https://10.0.0.2:7443"));
        let body: contracts::controller::LeaderRedirect =
            serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body.leader_addr.as_deref(), Some("https://10.0.0.2:7443"));
    }

    #[test]
    fn post_append_failures_are_typed_outcome_unknown_with_503() {
        for err in [
            ProposeError::NoQuorum(
                "controller quorum unavailable (1/2 replicas acknowledged)".into(),
            ),
            ProposeError::NotLeader(redirect(
                Some("https://10.0.0.2:7443"),
                "stepped down on higher controller term",
            )),
        ] {
            let resp = propose_error_response(err.after_local_append());
            assert_eq!(resp.status, 503);
            let err = decoded(&resp);
            assert!(matches!(err, Error::OutcomeUnknown(_)), "{err:?}");
        }
    }

    #[test]
    fn worker_and_reply_failures_never_look_like_clean_refusals() {
        let resp = outcome_unknown_response("doctor worker failed");
        assert_eq!(resp.status, 500);
        let err = decoded(&resp);
        assert!(matches!(err, Error::OutcomeUnknown(m) if m == "doctor worker failed"));

        let resp = error_json(403, "SPIFFE peer role not permitted for route");
        let payload: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(payload["error"], "SPIFFE peer role not permitted for route");
        assert!(matches!(decoded(&resp), Error::Unauthorized));
    }
}
