//! Forwarded-header trust SSOT for every edge-fronted cluster mTLS gateway (#646, #989).
//!
//! `X-Forwarded-For` / `X-Forwarded-Proto` are honored ONLY when the connection's verified mTLS
//! peer is `PeerRole::Edge`: `gamja-edge` sanitizes `X-Forwarded-For` to exactly one end-client
//! IP and sets `X-Forwarded-Proto`. Any other admitted peer (for example `GatewayFunction` ->
//! `gw-s3`) or a loopback plaintext test listener resolves from its socket address, and
//! `secure_transport` reflects the direct hop (mTLS or plaintext). There is no proxy IP/CIDR
//! trust; configured proxy IPs/CIDRs fail boot via `EnvReader::apply_edge_origin_env`.

use super::cluster_tls::verified_peer;
use auth::http::front_door::{FrontDoorTransport, single_header};
use http::{HeaderMap, Request};
use pki::{PeerPrincipal, PeerRole};
use std::net::IpAddr;

/// Return `true` iff `principal` is a cryptographically verified mTLS `PeerRole::Edge` proxy.
pub fn is_edge_peer(principal: Option<&PeerPrincipal>) -> bool {
    principal.is_some_and(|p| p.role == PeerRole::Edge)
}

/// Resolve `aws:SourceIp` / `aws:SecureTransport` from the direct socket `peer`, its verified
/// mTLS `principal` and the request `headers` (see the module docs for the trust rule).
pub fn resolve_edge_transport(
    peer: Option<IpAddr>,
    principal: Option<&PeerPrincipal>,
    headers: &HeaderMap,
) -> FrontDoorTransport {
    if !is_edge_peer(principal) {
        return match (peer, principal) {
            (Some(peer), None) => FrontDoorTransport::direct_plaintext(peer),
            _ => FrontDoorTransport::resolved(peer, Some(principal.is_some())),
        };
    }
    let forwarded = single_header(headers, "x-forwarded-for")
        .filter(|v| !v.contains(','))
        .and_then(|v| v.trim().parse::<IpAddr>().ok());
    let https = single_header(headers, "x-forwarded-proto")
        .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"));
    FrontDoorTransport::resolved(forwarded.or(peer), Some(https))
}

/// [`resolve_edge_transport`] for a request served by [`super::serve_api_http`], reading the
/// verified principal the listener attached to the request extensions.
pub fn request_edge_transport<B>(request: &Request<B>, peer: Option<IpAddr>) -> FrontDoorTransport {
    resolve_edge_transport(peer, verified_peer(request.extensions()), request.headers())
}

