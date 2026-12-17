//! HTTP/1.1 JSON-over-mTLS handlers for outbox events, hooks, DLQ, telemetry,
//! doctor/preflight, quotas, ILM, backup schedules, topology planning, and upgrade gates.

pub(crate) mod lifecycle;
pub(crate) mod limits;
pub(crate) mod mutations;
pub(crate) mod shield;

use crate::{
    api::{error_response, propose_error_response, require_roles},
    consensus::{ConsensusEngine, ReadConsistency},
};
use contracts::controller::PeerRole;
use pki::PeerPrincipal;
use std::sync::Arc;
use transport::{ControllerHttpRequest, ControllerHttpResponse};

pub(crate) const OPS_READ_ROLES: &[PeerRole] = &[
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::Agent,
    PeerRole::GatewayS3,
    PeerRole::CsiController,
];

pub(crate) const OPS_ADMIN_ROLES: &[PeerRole] =
    &[PeerRole::Controller, PeerRole::Console, PeerRole::CliAdmin];
pub(crate) const OPS_CONSOLE_ONLY_ROLES: &[PeerRole] = &[PeerRole::Console];
pub(crate) const OPS_EVENT_INGEST_ROLES: &[PeerRole] = &[
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::Agent,
    PeerRole::GatewayS3,
    PeerRole::GatewayNfs,
    PeerRole::GatewayTable,
    PeerRole::GatewayRegistry,
    PeerRole::GatewayWebdav,
    PeerRole::GatewaySqs,
    PeerRole::GatewayRdb,
    PeerRole::GatewayKvstore,
    PeerRole::CsiController,
];

pub(crate) async fn require_readable(
    consensus: &Arc<ConsensusEngine>,
    req: &ControllerHttpRequest,
    roles: &[PeerRole],
) -> Result<(), ControllerHttpResponse> {
    require_roles(req.peer_principal(), roles)?;
    require_read(consensus, ReadConsistency::Linearizable).await
}

/// Gate ops reads through the canonical [`ConsensusEngine`] admission and read-index path.
pub(super) async fn require_read(
    consensus: &Arc<ConsensusEngine>,
    consistency: ReadConsistency,
) -> Result<(), ControllerHttpResponse> {
    consensus
        .require_read_async(consistency)
        .await
        .map(|_| ())
        .map_err(propose_error_response)
}

pub(super) fn authenticate_peer(
    req: &ControllerHttpRequest,
    allowed_roles: &[PeerRole],
) -> Result<PeerPrincipal, ControllerHttpResponse> {
    let Some(peer) = req.peer_principal() else {
        return Err(error_response(model::Error::Unauthorized));
    };
    require_roles(Some(peer), allowed_roles)?;
    Ok(peer.clone())
}
