use super::{TableServices, op::exec_rpc_request, require_directory, require_platform_ensure};
use crate::{
    metrics::RpcMetrics,
    server::{ResponseBody, ServerState, dispatch::RpcRequest, rbac, reply_error, work},
};
use contracts::table::{
    MAX_PLATFORM_WIRE_FRAME_BYTES, PlatformService, ReturnValues, TableRpcRequest,
    decode_ensure_platform_tables_request, decode_platform_rpc_request,
    denial::validate_gateway_insert,
    encode_ensure_platform_tables_reply, encode_platform_rpc_response,
    platform_specs::{AUTH_DENIALS_TABLE, auth_denials_insert_condition, auth_denials_spec},
};
use hyper::Response;
use model::{Error, Result, io::Class};
use pki::PeerRole;
use std::sync::Arc;

pub(in crate::server) async fn platform_op(
    request: RpcRequest,
    role: Option<PeerRole>,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    let (prepared, bytes) = match work::prepare_message_bounded(
        request.into_body(),
        state,
        Class::Control,
        MAX_PLATFORM_WIRE_FRAME_BYTES,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(error) => return reply_error(error),
    };
    let state_c = Arc::clone(state);
    work::run_message(prepared, move || {
        let Some(services) = &state_c.services.data.table else {
            return Err(Error::InvalidArgument("unknown RPC service path".into()));
        };
        if bytes.starts_with(model::binary::Magic::StackRegistryRpcWire.as_bytes()) {
            return state_c.services.publication(
                role,
                crate::wire::table::PATH_PLATFORM_RPC,
                &bytes,
            );
        }
        dispatch_platform_op(services, role, &bytes, &state_c.rpc_metrics)
    })
    .await
}

pub(in crate::server) async fn platform_ensure(
    request: RpcRequest,
    role: Option<PeerRole>,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    let (prepared, bytes) = match work::prepare_message_bounded(
        request.into_body(),
        state,
        Class::Control,
        MAX_PLATFORM_WIRE_FRAME_BYTES,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(error) => return reply_error(error),
    };
    let state_c = Arc::clone(state);
    work::run_message(prepared, move || {
        let Some(services) = &state_c.services.data.table else {
            return Err(Error::InvalidArgument("unknown RPC service path".into()));
        };
        dispatch_platform_ensure(services, role, &bytes)
    })
    .await
}

fn dispatch_platform_op(
    services: &TableServices,
    role: Option<PeerRole>,
    bytes: &[u8],
    metrics: &RpcMetrics,
) -> Result<Vec<u8>> {
    if bytes.starts_with(contracts::table::kv_branch::PREFIX) {
        return dispatch_kv_branch(services, role, bytes);
    }
    let req = decode_platform_rpc_request(bytes)?;
    authorize_platform_request(services, role, &req)?;
    model::io::with_class(Class::Control, || {
        exec_rpc_request(
            services,
            role,
            req,
            metrics,
            true,
            encode_platform_rpc_response,
        )
    })
}

fn dispatch_kv_branch(
    services: &TableServices,
    role: Option<PeerRole>,
    bytes: &[u8],
) -> Result<Vec<u8>> {
    use contracts::table::{
        TableRpcResponse,
        kv_branch::{Operation, Read},
        platform_specs::KVSTORE_DATA_TABLE,
    };
    let Some(peer @ PeerRole::GatewayKvstore) = role else {
        return Err(Error::Unauthorized);
    };
    let (op, body) = Operation::decode(bytes)?;
    rbac::authorize_platform_table_peer(
        peer,
        PlatformService::Kvstore,
        KVSTORE_DATA_TABLE,
        matches!(op, Operation::Transact(_)),
    )?;
    let port = services.table.kv_branches().ok_or(Error::Unauthorized)?;
    match (op, body) {
        (Operation::Bind(selector), None) => Ok(port.bind(&selector)?.into_bytes()),
        (Operation::Read(binding), body) => {
            encode_platform_rpc_response(&port.read(&binding, Read::from_body(body)?)?)
        }
        (Operation::Transact(binding), Some(TableRpcRequest::TransactWrite(req))) => {
            port.transact(&binding, &req)?;
            encode_platform_rpc_response(&TableRpcResponse::Ack)
        }
        _ => Err(Error::Unauthorized),
    }
}

fn dispatch_platform_ensure(
    services: &TableServices,
    role: Option<PeerRole>,
    bytes: &[u8],
) -> Result<Vec<u8>> {
    let req = decode_ensure_platform_tables_request(bytes)?;
    req.validate()?;
    for spec in &req.tables {
        if role == Some(PeerRole::GatewayS3) && *spec == auth_denials_spec() {
            continue;
        }
        if let Some(peer_role) = role {
            rbac::authorize_platform_table_peer(peer_role, spec.service, &spec.name, true)?;
        }
    }
    let ensure = require_platform_ensure(services)?;
    let reply = model::io::with_class(Class::Control, || ensure.ensure_platform_tables(&req))?;
    encode_ensure_platform_tables_reply(&reply)
}

// The pooled client needs schema and directory metadata to route the insert to its shard.
fn authorize_denial_ingestion(req: &TableRpcRequest) -> Result<()> {
    match req {
        TableRpcRequest::GetTableSchema(_) | TableRpcRequest::GetDirectory(_) => Ok(()),
        TableRpcRequest::PutItem(put)
            if put.return_values == ReturnValues::None
                && put.condition.as_ref() == Some(&auth_denials_insert_condition()) =>
        {
            validate_gateway_insert(&put.item, model::time::now_secs())
        }
        _ => Err(Error::Unauthorized),
    }
}

fn authorize_platform_request(
    services: &TableServices,
    role: Option<PeerRole>,
    req: &TableRpcRequest,
) -> Result<()> {
    let req = req.unwrap_fenced();
    let dir = require_directory(services)?;
    if let TableRpcRequest::GetTableSchemaByName(name) = req {
        let schema = dir.get_table_schema_by_name(name)?;
        let Some(service) = schema.platform_service() else {
            return Err(Error::Unauthorized);
        };
        if let Some(peer_role) = role {
            rbac::authorize_platform_table_peer(peer_role, service, &schema.name, false)?;
        }
        return Ok(());
    }
    if matches!(
        req,
        TableRpcRequest::Scan(_)
            | TableRpcRequest::CreateTable(_)
            | TableRpcRequest::UpdateTableSchema { .. }
            | TableRpcRequest::ListTables
            | TableRpcRequest::DeleteTable(_)
    ) {
        return Err(Error::Unauthorized);
    }
    let mut targets = req.targets();
    if matches!(req, TableRpcRequest::TransactWriteBefore(..)) {
        // An authorized schema may live on another group. Resolve each
        // distinct permission once, keeping read and write checks separate.
        targets.sort_unstable();
        targets.dedup();
    }
    for (table_id, is_write) in targets {
        let schema = dir.get_table_schema(table_id)?;
        let Some(service) = schema.platform_service() else {
            return Err(Error::Unauthorized);
        };
        if let Some(peer_role) = role {
            if service == PlatformService::Auth && schema.name == AUTH_DENIALS_TABLE {
                match peer_role {
                    PeerRole::GatewayS3 => return authorize_denial_ingestion(req),
                    PeerRole::Agent
                    | PeerRole::Controller
                    | PeerRole::Console
                    | PeerRole::IdVault => {}
                    _ => return Err(Error::Unauthorized),
                }
            }
            rbac::authorize_platform_table_peer(peer_role, service, &schema.name, is_write)?;
        }
    }
    Ok(())
}

