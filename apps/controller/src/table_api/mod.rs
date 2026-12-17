//! HTTP/1.1 JSON-over-mTLS `:7443` handlers for `/v1/ctrl/tables/*`.

pub(crate) mod crud;
pub(crate) mod generations;
#[cfg(test)]
mod peer_scope_tests;
mod platform;
pub(crate) mod platform_ids;
pub(crate) mod publication;
mod rpc;

pub(crate) use platform::authorize_table_schema_peer;
pub(crate) use platform_ids::table_id_conflicts_total;
pub(crate) use rpc::reconcile_all_table_schema_publications;

use crate::{
    api::{error_response, require_roles, run_blocking},
    consensus::ConsensusEngine,
};
use contracts::controller::PeerRole;
use std::sync::Arc;
use transport::{
    ControllerHttpRequest, ControllerHttpResponse, ListTablesRequest,
    http_json::parse_optional_json_body,
};

pub(crate) const TABLE_READ_ROLES: &[PeerRole] = &[
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::Agent,
    PeerRole::IdVault,
    PeerRole::Autopilot,
    PeerRole::GatewayS3,
    PeerRole::GatewayNfs,
    PeerRole::GatewayTable,
    PeerRole::GatewayRegistry,
    PeerRole::GatewayWebdav,
    PeerRole::GatewaySqs,
    PeerRole::GatewayRdb,
    PeerRole::GatewayFunction,
    PeerRole::GatewayKvstore,
    PeerRole::CsiController,
    PeerRole::CsiNode,
];

pub(crate) const TABLE_MUTATE_ROLES: &[PeerRole] = &[
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::GatewayS3,
    PeerRole::GatewayTable,
];

pub(crate) const TABLE_ADMIN_ROLES: &[PeerRole] = TABLE_MUTATE_ROLES;

pub(crate) async fn handle_list_tables(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    let peer_role = match require_roles(req.peer_principal(), TABLE_READ_ROLES) {
        Ok(peer) => peer.role,
        Err(resp) => return resp,
    };
    let body: ListTablesRequest = match parse_optional_json_body(&req.body) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let consensus = Arc::clone(consensus);
    run_blocking("table list worker failed", move || {
        crud::handle_list_tables(&consensus, peer_role, body)
    })
    .await
}
