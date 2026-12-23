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
use contracts::rdb::{RdbPort, RdbRequest, RdbResponse, decode_rdb_request, encode_rdb_response};
use model::{Error, Result, io::Class};
use pki::PeerRole;
use std::sync::Arc;

/// Allowed SPIFFE peer roles for internal `:7000` `/v1/rdb/*` RPC endpoints.
const RDB_RPC_ALLOWED_ROLES: [PeerRole; 4] = [
    PeerRole::GatewayRdb,
    PeerRole::Agent,
    PeerRole::Controller,
    PeerRole::Console,
];

macro_rules! rdb_server_glue {
    ($(
        $var:ident, $method:ident, $path:path, $qos:ident, $class:ident, $shard:ident, $tx:ident,
        $resp_var:ident($resp_ty:ty)
        { $( $(#[$fmeta:meta])* $field:ident : $fty:ty = $mode:ident($aty:ty), )+ };
    )+) => {
        const RDB_ROUTE_TABLE: &[(&str, QosTier, Class)] = &[
            $( ($path, QosTier::$qos, Class::$class), )+
        ];

        async fn dispatch_rdb_request(engine: &dyn RdbPort, req: RdbRequest) -> RdbResponse {
            match req {
                $( RdbRequest::$var { $($field,)+ } => {
                    match engine.$method($(rdb_server_glue!(@arg $mode, $field)),+).await {
                        Ok(v) => rdb_server_glue!(@wrap $resp_var, v),
                        Err(e) => RdbResponse::RdbErr(e),
                    }
                } )+
            }
        }
    };
    (@arg ref, $f:ident) => { &$f };
    (@arg val, $f:ident) => { $f };
    (@wrap Ack, $v:ident) => {{ let () = $v; RdbResponse::Ack }};
    (@wrap $rv:ident, $v:ident) => { RdbResponse::$rv($v) };
}
contracts::for_each_rdb_op!(rdb_server_glue);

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
                        if req.rpc_path() != path {
                            return Err(Error::Unauthorized);
                        }
                        let resp = dispatch_rdb_request(engine.as_ref(), req).await;
                        Ok(Bytes::from(encode_rdb_response(&resp)?))
                    })
                });
            let route = extension_route(path, qos, io_class, rbac.clone(), handler)
                .with_blocking_polls(|| Error::OutcomeUnknown("RPC worker failed".into()));
            router.register(route)?;
        }
        Ok(())
    }
}
