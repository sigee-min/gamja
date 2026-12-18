//! `:7000` `/v1/rdb/*` `RpcServiceExtension` mounting any `Arc<dyn contracts::rdb::RdbPort>`
//! on `MultiplexRouter` with zero storage-engine dependencies in `crates/transport`.

use super::handlers::{ExtService, ServiceExtension, extension_route};
use crate::{
    rpc::frame::QosTier,
    server::{
        CustomRouteFuture, CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy,
        MultiplexRouter,
    },
};
use bytes::Bytes;
use contracts::rdb::{
    PATH_RDB_BATCH, PATH_RDB_BEGIN, PATH_RDB_COMMIT, PATH_RDB_COPY_IN, PATH_RDB_COPY_OUT,
    PATH_RDB_EXECUTE, PATH_RDB_ROLE_INFO, PATH_RDB_ROLLBACK, RdbPort, RdbRequest, RdbResponse,
    RdbResult, decode_rdb_request, encode_rdb_response,
};
use model::{Error, Result, io::Class};
use pki::PeerRole;
use std::sync::Arc;

pub(crate) fn rdb_request_path(req: &RdbRequest) -> &'static str {
    match req {
        RdbRequest::ExecuteStatement { .. } => PATH_RDB_EXECUTE,
        RdbRequest::BatchExecute { .. } => PATH_RDB_BATCH,
        RdbRequest::BeginTx { .. } => PATH_RDB_BEGIN,
        RdbRequest::CommitTx { .. } => PATH_RDB_COMMIT,
        RdbRequest::RollbackTx { .. } => PATH_RDB_ROLLBACK,
        RdbRequest::CopyIn { .. } => PATH_RDB_COPY_IN,
        RdbRequest::CopyOut { .. } => PATH_RDB_COPY_OUT,
        RdbRequest::GetRoleAuthInfo { .. } => PATH_RDB_ROLE_INFO,
    }
}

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
        let rbac = ExtensionRbacPolicy::roles(RDB_RPC_ALLOWED_ROLES);
        for &(path, qos, io_class) in RDB_ROUTE_TABLE {
            let engine = Arc::clone(engine);
            let handler: Arc<dyn CustomRouteHandler> =
                Arc::new(move |ctx: ExtensionContext| -> CustomRouteFuture {
                    let engine = Arc::clone(&engine);
                    Box::pin(async move {
                        let req = decode_rdb_request(&ctx.body)?;
                        if rdb_request_path(&req) != path {
                            return Err(Error::Unauthorized);
                        }
                        let resp = dispatch_rdb_request(engine.as_ref(), req).await;
                        Ok(Bytes::from(encode_rdb_response(&resp)?))
                    })
                });
            router.register(extension_route(path, qos, io_class, rbac.clone(), handler))?;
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
