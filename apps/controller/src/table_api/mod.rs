//! HTTP/1.1 JSON-over-mTLS `:7443` handlers for `/v1/ctrl/tables/{create,describe,list,delete,directory,split,compact}`
//! and the platform-table `TableId` catalog routes `/v1/ctrl/tables/platform/{ensure,adopt}`.

pub(crate) mod crud;
mod generations;
#[cfg(test)]
mod peer_scope_tests;
mod platform;
mod platform_ids;
pub(crate) mod publication;
mod rpc;

pub(crate) use platform::authorize_table_schema_peer;
pub(crate) use platform_ids::table_id_conflicts_total;
pub(crate) use rpc::reconcile_all_table_schema_publications;

use crate::{
    api::{
        error_json, error_response, ok_json, propose_error_response, require_roles, run_blocking,
    },
    consensus::ConsensusEngine,
    table_split::execute_split_partition,
};
use contracts::controller::PeerRole;
use pki::PeerPrincipal;
use serde::de::DeserializeOwned;
use std::sync::Arc;
use transport::{
    ControllerHttpRequest, ControllerHttpResponse, ListTablesRequest, SplitPartitionRequest,
    http_json::{parse_json_body, parse_optional_json_body},
};

const TABLE_READ_ROLES: &[PeerRole] = &[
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

const TABLE_MUTATE_ROLES: &[PeerRole] = &[
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::GatewayS3,
    PeerRole::GatewayTable,
];

const TABLE_ADMIN_ROLES: &[PeerRole] = &[
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::GatewayS3,
    PeerRole::GatewayTable,
];

pub(crate) async fn handle_request(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match req.path.as_str() {
        transport::control::TABLE_PUBLICATION_PATH => {
            dispatch_write(
                consensus,
                req,
                &[PeerRole::Agent],
                "publication worker failed",
                publication::dispatch,
            )
            .await
        }
        "/v1/ctrl/tables/create" => {
            dispatch_write(
                consensus,
                req,
                TABLE_MUTATE_ROLES,
                "table create worker failed",
                crud::handle_create_table,
            )
            .await
        }
        "/v1/ctrl/tables/update" => {
            dispatch_write(
                consensus,
                req,
                TABLE_MUTATE_ROLES,
                "table update worker failed",
                crud::handle_update_table_schema,
            )
            .await
        }
        "/v1/ctrl/tables/describe" => {
            dispatch_read_with_peer(
                consensus,
                req,
                TABLE_READ_ROLES,
                "table describe worker failed",
                crud::handle_describe_table,
            )
            .await
        }
        "/v1/ctrl/tables/list" => {
            let peer_role = match require_roles(req.peer.as_ref(), TABLE_READ_ROLES) {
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
        "/v1/ctrl/tables/delete" => {
            dispatch_write(
                consensus,
                req,
                TABLE_MUTATE_ROLES,
                "table delete worker failed",
                crud::handle_delete_table,
            )
            .await
        }
        "/v1/ctrl/tables/directory" => {
            dispatch_read_with_peer(
                consensus,
                req,
                TABLE_READ_ROLES,
                "table directory worker failed",
                crud::handle_table_directory,
            )
            .await
        }
        "/v1/ctrl/tables/split" => {
            dispatch_write(
                consensus,
                req,
                TABLE_ADMIN_ROLES,
                "table split worker failed",
                |c, peer, body: SplitPartitionRequest| match execute_split_partition(c, &peer, body)
                {
                    Ok(reply) => ok_json(&reply),
                    Err(err) => propose_error_response(err),
                },
            )
            .await
        }
        "/v1/ctrl/tables/compact" => {
            dispatch_read_with_peer(
                consensus,
                req,
                TABLE_ADMIN_ROLES,
                "table compact worker failed",
                crud::handle_compact_vectors,
            )
            .await
        }
        transport::ENSURE_PLATFORM_TABLE_PATH => {
            dispatch_write(
                consensus,
                req,
                platform_ids::PLATFORM_TABLE_ID_ROLES,
                "platform table ensure worker failed",
                platform_ids::handle_ensure_platform_table,
            )
            .await
        }
        transport::ADOPT_PLATFORM_TABLES_PATH => {
            dispatch_write(
                consensus,
                req,
                platform_ids::PLATFORM_TABLE_ID_ROLES,
                "platform table adopt worker failed",
                platform_ids::handle_adopt_platform_tables,
            )
            .await
        }
        transport::CREATE_BOUND_RAG_PATH => {
            dispatch_write(
                consensus,
                req,
                generations::GENERATION_OWNER_ROLES,
                "bound generation create failed",
                generations::create_bound,
            )
            .await
        }
        transport::DROP_BOUND_RAG_PATH => {
            dispatch_write(
                consensus,
                req,
                generations::GENERATION_OWNER_ROLES,
                "bound generation drop failed",
                generations::drop_bound,
            )
            .await
        }
        transport::CREATE_GENERATION_TABLE_PATH => {
            dispatch_write(
                consensus,
                req,
                generations::GENERATION_OWNER_ROLES,
                "table generation create worker failed",
                generations::handle_create_generation_table,
            )
            .await
        }
        transport::SWAP_TABLE_GENERATION_PATH => {
            dispatch_write(
                consensus,
                req,
                generations::GENERATION_OWNER_ROLES,
                "table generation swap worker failed",
                generations::handle_swap_table_generation,
            )
            .await
        }
        transport::DROP_GENERATION_TABLE_PATH => {
            dispatch_write(
                consensus,
                req,
                generations::GENERATION_OWNER_ROLES,
                "table generation drop worker failed",
                generations::handle_drop_generation_table,
            )
            .await
        }
        _ => error_json(404, "unknown controller table API path"),
    }
}

async fn dispatch_read_with_peer<Req, F>(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
    roles: &[PeerRole],
    worker_label: &'static str,
    handler: F,
) -> ControllerHttpResponse
where
    Req: DeserializeOwned + Send + 'static,
    F: FnOnce(&ConsensusEngine, PeerRole, Req) -> ControllerHttpResponse + Send + 'static,
{
    let peer_role = match require_roles(req.peer.as_ref(), roles) {
        Ok(peer) => peer.role,
        Err(resp) => return resp,
    };
    let body: Req = match parse_json_body(&req.body) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let consensus = Arc::clone(consensus);
    run_blocking(worker_label, move || handler(&consensus, peer_role, body)).await
}

async fn dispatch_write<Req, F>(
    consensus: &Arc<ConsensusEngine>,
    mut req: ControllerHttpRequest,
    roles: &[PeerRole],
    worker_label: &'static str,
    handler: F,
) -> ControllerHttpResponse
where
    Req: DeserializeOwned + Send + 'static,
    F: FnOnce(&ConsensusEngine, PeerPrincipal, Req) -> ControllerHttpResponse + Send + 'static,
{
    if let Err(resp) = require_roles(req.peer.as_ref(), roles) {
        return resp;
    }
    let Some(peer) = req.peer.take() else {
        return error_json(401, "mTLS SPIFFE peer certificate required");
    };
    let body: Req = match parse_json_body(&req.body) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let consensus = Arc::clone(consensus);
    run_blocking(worker_label, move || handler(&consensus, peer, body)).await
}
