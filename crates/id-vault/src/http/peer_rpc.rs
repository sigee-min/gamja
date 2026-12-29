//! Router for the internal cluster-mTLS id-vault peer RPCs (`transport::id_vault_rpc`) and the
//! listener admission policy that keeps peer-RPC-only roles off the public front door.

use crate::IdVaultService;
use bytes::{Buf, Bytes};
use gateway_kit::http::{BodyCollectError, collect_budgeted_body, parse_content_length};
use http::{Method, Response, StatusCode, header, request::Parts};
use http_body_util::Full;
use hyper::body::Body;
use model::Error;
use pki::{PeerPrincipal, PeerRole};
use transport::{
    JSON_CONTENT_TYPE,
    http_json::encode_domain_error,
    id_vault_rpc::{self, MAX_REQUEST_BYTES},
};

/// Cluster peers that may use the public `:8084` front door: `gamja-edge-data` (public
/// ingress), `gw-rdb` (Data API `secretArn` lookups), and `gw-s3` (SSE-KMS).
const FRONT_DOOR_PEER_ROLES: [PeerRole; 3] =
    [PeerRole::Edge, PeerRole::GatewayRdb, PeerRole::GatewayS3];

/// Listener admission set: front-door roles plus every role an id-vault peer RPC admits.
pub fn listener_peer_roles() -> Vec<PeerRole> {
    let mut roles = FRONT_DOOR_PEER_ROLES.to_vec();
    for role in id_vault_rpc::admitted_peer_roles() {
        if !roles.contains(&role) {
            roles.push(role);
        }
    }
    roles
}

/// Whether a request outside the peer RPC prefix may reach the front door. Requests without a
/// verified peer (plaintext listeners) keep the front-door contract; peer-RPC-only roles do not.
pub(super) fn front_door_admits(principal: Option<&PeerPrincipal>) -> bool {
    principal.is_none_or(|peer| FRONT_DOOR_PEER_ROLES.contains(&peer.role))
}

/// Authorize BEFORE reading the body, then run the shared [`id_vault_rpc::dispatch`].
pub(super) async fn serve<B>(
    svc: &IdVaultService,
    parts: &Parts,
    body: B,
    principal: Option<&PeerPrincipal>,
) -> Response<Full<Bytes>>
where
    B: Body + Unpin,
    B::Data: Buf,
{
    let authorized = match admit(&parts.method, parts.uri.path(), principal) {
        Ok(authorized) => authorized,
        Err(err) => return error(&err),
    };
    if svc.keys.is_sealed() {
        return error(&unavailable());
    }
    let collected = match collect_budgeted_body(
        body,
        parse_content_length(&parts.headers),
        MAX_REQUEST_BYTES.min(svc.max_http_body_bytes),
        &svc.http_body_budget,
        svc.body_read_timeout,
    )
    .await
    {
        Ok(collected) => collected,
        Err(BodyCollectError::BudgetExhausted) => {
            return error(&Error::ResourceExhausted(
                "in-flight HTTP request body memory budget exhausted".into(),
            ));
        }
        Err(BodyCollectError::Read(_)) => {
            return error(&Error::InvalidArgument(
                "invalid or oversized id-vault peer RPC body".into(),
            ));
        }
    };
    let (status, body) = id_vault_rpc::dispatch(svc, &authorized, &collected.clone_bytes()).await;
    drop(collected);
    reply(status, body)
}

/// Peer RPC response while the node has no installed [`IdVaultService`] yet (bootstrap): the
/// same pre-body admission as [`serve`], then the typed retriable `ResourceExhausted` envelope.
/// `None` when `path` is outside the peer RPC router.
pub fn serve_unavailable(
    method: &Method,
    path: &str,
    principal: Option<&PeerPrincipal>,
) -> Option<Response<Full<Bytes>>> {
    if !id_vault_rpc::is_rpc_path(path) {
        return None;
    }
    Some(match admit(method, path, principal) {
        Ok(_) => error(&unavailable()),
        Err(err) => error(&err),
    })
}

fn admit(
    method: &Method,
    path: &str,
    principal: Option<&PeerPrincipal>,
) -> model::Result<id_vault_rpc::AuthorizedIdVaultRpc> {
    if method != Method::POST {
        return Err(Error::InvalidArgument(
            "id-vault peer RPC requires POST".into(),
        ));
    }
    id_vault_rpc::authorize(path, principal)
}

fn unavailable() -> Error {
    Error::ResourceExhausted("id-vault is bootstrapping or sealed".into())
}

fn error(err: &Error) -> Response<Full<Bytes>> {
    let (status, body) = encode_domain_error(err);
    reply(status, body)
}

fn reply(status: u16, body: Vec<u8>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() =
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(JSON_CONTENT_TYPE),
    );
    response
}
