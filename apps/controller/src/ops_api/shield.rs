use super::{OPS_ADMIN_ROLES, OPS_READ_ROLES, authenticate_peer};
use crate::{
    api::{error_json, error_response, ok_json, propose_error_response, run_blocking},
    consensus::ConsensusEngine,
    svc::shield::ShieldService,
};
use contracts::security_shield::ShieldPolicyUpdate;
use model::Error;
use pki::PeerPrincipal;
use serde::{Serialize, de::DeserializeOwned};
use std::sync::Arc;
use transport::{
    ControllerHttpRequest, ControllerHttpResponse, DeleteWormRequest, QuarantineRequest,
    RestoreWormRequest, SealWormRequest, UnquarantineRequest,
};

pub(super) async fn handle_shield_request(
    consensus: &Arc<ConsensusEngine>,
    route_path: &str,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match route_path {
        "/v1/ctrl/ops/shield/status" => handle_shield_status(consensus, req).await,
        "/v1/ctrl/ops/shield/policy" => handle_update_policy(consensus, req).await,
        "/v1/ctrl/ops/shield/worm/seal" => handle_seal_worm(consensus, req).await,
        "/v1/ctrl/ops/shield/worm/restore" => handle_restore_worm(consensus, req).await,
        "/v1/ctrl/ops/shield/worm/delete" => handle_delete_worm(consensus, req).await,
        "/v1/ctrl/ops/shield/quarantine" => handle_quarantine(consensus, req).await,
        "/v1/ctrl/ops/shield/unquarantine" => handle_unquarantine(consensus, req).await,
        _ => error_json(404, "unknown controller shield ops API path"),
    }
}

async fn handle_shield_status(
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

async fn handle_update_policy(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_admin_command(
        consensus,
        req,
        "shield policy worker failed",
        no_pre_validation,
        |svc, body: ShieldPolicyUpdate| map_shield_result(svc.update_policy(body)),
    )
    .await
}

async fn handle_seal_worm(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_admin_command(
        consensus,
        req,
        "shield worm seal worker failed",
        no_pre_validation,
        |svc, body: SealWormRequest| map_shield_result(svc.seal_worm_snapshot(&body)),
    )
    .await
}

async fn handle_restore_worm(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_admin_command(
        consensus,
        req,
        "shield worm restore worker failed",
        no_pre_validation,
        |svc, body: RestoreWormRequest| map_shield_result(svc.restore_worm_snapshot(&body)),
    )
    .await
}

async fn handle_delete_worm(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_admin_command(
        consensus,
        req,
        "shield worm delete worker failed",
        DeleteWormRequest::validate,
        |svc, body: DeleteWormRequest| match svc.delete_worm_lock(&body.lock_id) {
            Ok(lock) => ok_json(&lock),
            Err(err) => map_delete_worm_error(err),
        },
    )
    .await
}

async fn handle_quarantine(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_admin_command(
        consensus,
        req,
        "shield quarantine worker failed",
        no_pre_validation,
        |svc, body: QuarantineRequest| map_shield_result(svc.quarantine_principal(&body)),
    )
    .await
}

async fn handle_unquarantine(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_admin_command(
        consensus,
        req,
        "shield unquarantine worker failed",
        UnquarantineRequest::validate,
        |svc, body: UnquarantineRequest| {
            map_shield_result(svc.unquarantine_principal(&body.principal_id))
        },
    )
    .await
}

fn no_pre_validation<T>(_body: &T) -> model::Result<()> {
    Ok(())
}

async fn dispatch_admin_command<Req, F>(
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

fn map_shield_result<T: Serialize>(result: model::Result<T>) -> ControllerHttpResponse {
    match result {
        Ok(value) => ok_json(&value),
        Err(err) => error_response(err),
    }
}

fn map_delete_worm_error(err: Error) -> ControllerHttpResponse {
    match err {
        Error::Unauthorized => error_json(403, "WORM lock is immutable before retain_until_ms"),
        other => error_response(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::controller::PeerRole;

    fn req_with_peer(peer: Option<PeerPrincipal>) -> ControllerHttpRequest {
        ControllerHttpRequest {
            path: "/v1/ctrl/ops/shield/status".into(),
            content_type: "application/json".into(),
            body: Vec::new(),
            fingerprint: peer.as_ref().map(|p| p.fingerprint),
            peer,
            peer_cert: None,
            remote_addr: None,
        }
    }

    fn peer(role: PeerRole) -> PeerPrincipal {
        PeerPrincipal {
            role,
            node_id: "node-1".into(),
            fingerprint: [1; 16],
        }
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
