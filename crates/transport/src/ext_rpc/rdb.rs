//! `:7000` `/v1/rdb/*` `RpcServiceExtension` mounting any `Arc<dyn contracts::rdb::RdbPort>`
//! on `MultiplexRouter` with zero storage-engine dependencies in `crates/transport`.

use super::handlers::{ExtService, ServiceExtension};
use crate::{
    rpc::frame::QosTier,
    server::{
        CustomRouteFuture, CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy,
        ExtensionRoute, MultiplexRouter,
    },
    wire::MAX_MESSAGE,
};
use bytes::Bytes;
use contracts::rdb::{
    PATH_RDB_BATCH, PATH_RDB_BEGIN, PATH_RDB_COMMIT, PATH_RDB_COPY_IN, PATH_RDB_COPY_OUT,
    PATH_RDB_EXECUTE, PATH_RDB_ROLE_INFO, PATH_RDB_ROLLBACK, RdbPort, RdbRequest, RdbResponse,
    RdbResult, decode_rdb_request, encode_rdb_response,
};
use model::{Result, io::Class};
use pki::PeerRole;
use std::sync::Arc;

/// Allowed SPIFFE peer roles for internal `:7000` `/v1/rdb/*` RPC endpoints.
const RDB_RPC_ALLOWED_ROLES: [PeerRole; 4] = [
    PeerRole::GatewayRdb,
    PeerRole::Agent,
    PeerRole::Controller,
    PeerRole::Console,
];

const RDB_ROUTE_TABLE: &[(&str, QosTier, Class)] = &[
    (PATH_RDB_EXECUTE, QosTier::P1, Class::Other),
    (PATH_RDB_BATCH, QosTier::P1, Class::Other),
    (PATH_RDB_BEGIN, QosTier::P0, Class::Control),
    (PATH_RDB_COMMIT, QosTier::P0, Class::Other),
    (PATH_RDB_ROLLBACK, QosTier::P0, Class::Control),
    (PATH_RDB_COPY_IN, QosTier::P1, Class::Other),
    (PATH_RDB_COPY_OUT, QosTier::P1, Class::Other),
    (PATH_RDB_ROLE_INFO, QosTier::P0, Class::Control),
];

/// `:7000` `RpcServiceExtension` exposing `/v1/rdb/*` backed by [`RdbPort`].
pub type RdbRpcExtension = ServiceExtension<dyn RdbPort>;

impl ExtService for dyn RdbPort {
    const NAME: &'static str = "gamja-rdb-v1";

    fn register_routes(engine: &Arc<Self>, router: &mut MultiplexRouter) -> Result<()> {
        let engine = Arc::clone(engine);
        let handler: Arc<dyn CustomRouteHandler> =
            Arc::new(move |ctx: ExtensionContext| -> CustomRouteFuture {
                let engine = Arc::clone(&engine);
                Box::pin(async move {
                    let req = decode_rdb_request(&ctx.body)?;
                    let resp = dispatch_rdb_request(engine.as_ref(), req).await;
                    Ok(Bytes::from(encode_rdb_response(&resp)?))
                })
            });
        let rbac = ExtensionRbacPolicy::roles(RDB_RPC_ALLOWED_ROLES);
        for &(path, qos, io_class) in RDB_ROUTE_TABLE {
            router.register(
                ExtensionRoute::new(path, rbac.clone(), Arc::clone(&handler))
                    .with_qos(qos)
                    .with_io_class(io_class)
                    .with_max_body_bytes(MAX_MESSAGE),
            )?;
        }
        Ok(())
    }
}

fn map_res<T>(res: RdbResult<T>, ok: impl FnOnce(T) -> RdbResponse) -> RdbResponse {
    match res {
        Ok(v) => ok(v),
        Err(e) => RdbResponse::RdbErr(e),
    }
}

async fn dispatch_rdb_request(engine: &dyn RdbPort, req: RdbRequest) -> RdbResponse {
    match req {
        RdbRequest::ExecuteStatement {
            session,
            sql,
            params,
            result_cap,
        } => map_res(
            engine
                .execute_statement_capped(&session, &sql, &params, result_cap)
                .await,
            RdbResponse::Query,
        ),
        RdbRequest::BatchExecute {
            session,
            sql,
            param_sets,
        } => map_res(
            engine.batch_execute(&session, &sql, &param_sets).await,
            RdbResponse::Batch,
        ),
        RdbRequest::BeginTx {
            session,
            isolation,
            read_only,
        } => map_res(
            engine.begin_tx(&session, isolation, read_only).await,
            RdbResponse::BeginTx,
        ),
        RdbRequest::CommitTx { session, tx_id } => {
            map_res(engine.commit_tx(&session, tx_id).await, |()| {
                RdbResponse::Ack
            })
        }
        RdbRequest::RollbackTx { session, tx_id } => {
            map_res(engine.rollback_tx(&session, tx_id).await, |()| {
                RdbResponse::Ack
            })
        }
        RdbRequest::CopyIn {
            session,
            sql,
            payload,
        } => map_res(
            engine.copy_in(&session, &sql, &payload).await,
            RdbResponse::Query,
        ),
        RdbRequest::CopyOut { session, sql } => {
            map_res(engine.copy_out(&session, &sql).await, RdbResponse::CopyOut)
        }
        RdbRequest::GetRoleAuthInfo { cluster, role_name } => map_res(
            engine.get_role_auth_info(&cluster, &role_name).await,
            RdbResponse::RoleAuthInfo,
        ),
    }
}
