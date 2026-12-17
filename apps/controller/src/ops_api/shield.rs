use super::{OPS_ADMIN_ROLES, OPS_READ_ROLES, authenticate_peer};
use crate::{
    api::{error_json, error_response, ok_json, propose_error_response, run_blocking},
    consensus::ConsensusEngine,
    svc::shield::ShieldService,
};
use model::Error;
use pki::PeerPrincipal;
use serde::{Serialize, de::DeserializeOwned};
use std::sync::Arc;
use transport::{ControllerHttpRequest, ControllerHttpResponse};

pub(crate) async fn handle_shield_status(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    let peer = match authenticate_peer(&req, OPS_READ_ROLES) {
        Ok(peer) => peer,
        Err(resp) => return resp,
    };
    run_shield_service(consensus, peer, "shield status worker failed", |svc| {
        map_shield_result(svc.status())
    })
    .await
}

pub(crate) fn no_pre_validation<T>(_body: &T) -> model::Result<()> {
    Ok(())
}

pub(crate) async fn dispatch_admin_command<Req, F>(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
    worker_label: &'static str,
    validate: fn(&Req) -> model::Result<()>,
    op: F,
) -> ControllerHttpResponse
where
    Req: DeserializeOwned + Send + 'static,
    F: FnOnce(&ShieldService<'_>, Req) -> ControllerHttpResponse + Send + 'static,
{
    let peer = match authenticate_peer(&req, OPS_ADMIN_ROLES) {
        Ok(peer) => peer,
        Err(resp) => return resp,
    };
    let body: Req = match transport::http_json::parse_json_body(&req.body) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    if let Err(err) = validate(&body) {
        return error_response(err);
    }
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    run_shield_service(consensus, peer, worker_label, move |svc| op(svc, body)).await
}

async fn run_shield_service<F>(
    consensus: &Arc<ConsensusEngine>,
    peer: PeerPrincipal,
    worker_label: &'static str,
    op: F,
) -> ControllerHttpResponse
where
    F: FnOnce(&ShieldService<'_>) -> ControllerHttpResponse + Send + 'static,
{
    let consensus = Arc::clone(consensus);
    run_blocking(worker_label, move || {
        let svc = ShieldService::new(&consensus, peer.node_id, peer.role);
        op(&svc)
    })
    .await
}

pub(crate) fn map_shield_result<T: Serialize>(result: model::Result<T>) -> ControllerHttpResponse {
    match result {
        Ok(value) => ok_json(&value),
        Err(err) => error_response(err),
    }
}

pub(crate) fn map_delete_worm_error(err: Error) -> ControllerHttpResponse {
    match err {
        Error::Unauthorized => error_json(403, "WORM lock is immutable before retain_until_ms"),
        other => error_response(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::controller::PeerRole;

    fn req_with_peer(peer: Option<pki::LeafCertIdentity>) -> ControllerHttpRequest {
        ControllerHttpRequest {
            path: contracts::controller::ControllerRoute::OpsShieldStatus
                .path()
                .into(),
            content_type: "application/json".into(),
            body: Vec::new(),
            peer,
            remote_addr: None,
        }
    }

    fn peer(role: PeerRole) -> pki::LeafCertIdentity {
        pki::test_support::peer_identity(None, role, "node-1").unwrap()
    }

    #[test]
    fn authenticate_peer_enforces_presence_and_roles() {
        let unauth = authenticate_peer(&req_with_peer(None), OPS_READ_ROLES).unwrap_err();
        assert_eq!(unauth.status, 401);

        let forbidden =
            authenticate_peer(&req_with_peer(Some(peer(PeerRole::Agent))), OPS_ADMIN_ROLES)
                .unwrap_err();
        assert_eq!(forbidden.status, 403);

        let allowed = authenticate_peer(
            &req_with_peer(Some(peer(PeerRole::CliAdmin))),
            OPS_ADMIN_ROLES,
        )
        .unwrap();
        assert_eq!(allowed.role, PeerRole::CliAdmin);
    }

    #[test]
    fn delete_worm_error_maps_immutable_unauthorized_to_403() {
        let immutable = map_delete_worm_error(Error::Unauthorized);
        assert_eq!(immutable.status, 403);
        let body: serde_json::Value = serde_json::from_slice(&immutable.body).unwrap();
        assert_eq!(
            body["error"].as_str(),
            Some("WORM lock is immutable before retain_until_ms")
        );

        let missing = map_delete_worm_error(Error::NotFound);
        assert_eq!(missing.status, 404);
    }
}
