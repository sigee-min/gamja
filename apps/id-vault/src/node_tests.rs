//! Node routing while the id-vault service is not installed yet: mTLS is already accepted, so
//! peer RPC callers must receive the typed retriable envelope (never an untyped `503` JSON).

use super::{NodePhase, RuntimeSlot, route_node_request};
use bytes::Bytes;
use gateway_kit::http::VerifiedPeer;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use model::Error;
use pki::{PeerPrincipal, PeerRole};
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, atomic::AtomicBool},
};
use transport::{http_json::decode_domain_error, id_vault_rpc::IdVaultRpc};

async fn route(method: Method, path: &str, role: PeerRole) -> (StatusCode, Bytes) {
    let slot = Arc::new(RuntimeSlot::new());
    assert_eq!(
        slot.probe_state(&AtomicBool::new(true)),
        (NodePhase::Bootstrapping, false)
    );
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap();
    req.extensions_mut().insert(VerifiedPeer(PeerPrincipal {
        fingerprint: [7; 16],
        role,
        node_id: format!("{role}-0"),
    }));
    let resp = Box::pin(route_node_request(
        slot,
        Arc::new(AtomicBool::new(false)),
        req,
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    ))
    .await;
    let status = resp.status();
    (status, resp.into_body().collect().await.unwrap().to_bytes())
}

#[test]
fn bootstrap_stays_not_ready_even_when_listener_accepts_connections() {
    let slot = RuntimeSlot::new();
    for accepting in [false, true] {
        assert_eq!(
            slot.probe_state(&AtomicBool::new(accepting)),
            (NodePhase::Bootstrapping, false)
        );
    }
}

#[tokio::test]
async fn bootstrapping_node_answers_peer_rpcs_with_typed_retriable_envelope() {
    for rpc in IdVaultRpc::ALL {
        let (status, body) = route(Method::POST, rpc.path(), rpc.peer_roles()[0]).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{rpc:?}");
        let err = decode_domain_error(status.as_u16(), &body);
        assert!(
            matches!(err, Error::ResourceExhausted(_)),
            "{rpc:?}: {err:?}"
        );
    }
}

#[tokio::test]
async fn bootstrapping_node_keeps_peer_rpc_admission_and_front_door_status() {
    let (status, body) = route(
        Method::POST,
        IdVaultRpc::AssumeRoleAsService.path(),
        PeerRole::GatewayS3,
    )
    .await;
    let err = decode_domain_error(status.as_u16(), &body);
    assert!(matches!(err, Error::Unauthorized), "{err:?}");

    let (status, body) = route(
        Method::GET,
        IdVaultRpc::AssumeRoleAsService.path(),
        PeerRole::GatewayFunction,
    )
    .await;
    let err = decode_domain_error(status.as_u16(), &body);
    assert!(matches!(err, Error::InvalidArgument(_)), "{err:?}");

    let (status, body) = route(Method::POST, "/", PeerRole::Edge).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"], "id-vault is bootstrapping");
}

#[tokio::test]
async fn missing_peer_stops_request_before_routing() {
    let req = Request::get("/livez")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = Box::pin(route_node_request(
        Arc::new(RuntimeSlot::new()),
        Arc::new(AtomicBool::new(true)),
        req,
        None,
    ))
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}
