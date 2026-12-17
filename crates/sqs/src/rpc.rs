//! `:7000` `/v1/sqs/*` `RpcServiceExtension` mounting [`SqsEngine`] on `MultiplexRouter`.

use crate::{SqsEngine, rpc_authz::authorize_sqs_rpc_request};
use bytes::Bytes;
use contracts::sqs::{
    SqsOperation, SqsRpcResponse, decode_rpc_request, dispatch_sqs_port, encode_rpc_response,
};
use model::{Result, io::Class};
use pki::PeerRole;
use std::sync::Arc;
use transport::{
    CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy, ExtensionRoute, MultiplexRouter,
    QosTier, RpcServiceExtension,
};

/// Allowed SPIFFE peer roles for internal `:7000` `/v1/sqs/*` RPC endpoints.
const SQS_RPC_ALLOWED_ROLES: [PeerRole; 5] = [
    PeerRole::GatewaySqs,
    PeerRole::GatewayS3,
    PeerRole::GatewayFunction,
    PeerRole::Agent,
    PeerRole::Controller,
];

/// `:7000` `RpcServiceExtension` exposing all 24 SQS operations backed by [`SqsEngine`].
#[derive(Clone)]
pub struct SqsRpcExtension {
    engine: Arc<SqsEngine>,
}

impl SqsRpcExtension {
    pub fn new(engine: Arc<SqsEngine>) -> Self {
        Self { engine }
    }

    pub fn engine(&self) -> &Arc<SqsEngine> {
        &self.engine
    }
}

impl RpcServiceExtension for SqsRpcExtension {
    fn name(&self) -> &str {
        "gamja-sqs-v1"
    }

    fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
        let handler: Arc<dyn CustomRouteHandler> = Arc::new(SqsRouteHandler {
            engine: Arc::clone(&self.engine),
        });
        let rbac = ExtensionRbacPolicy::roles(SQS_RPC_ALLOWED_ROLES);

        for &op in SqsOperation::ALL {
            if !op.owns_rpc_path() {
                continue;
            }
            let (qos, io_class) = route_policy(op);
            router.register(
                ExtensionRoute::new(op.rpc_path(), rbac.clone(), Arc::clone(&handler))
                    .with_qos(qos)
                    .with_io_class(io_class),
            )?;
        }
        Ok(())
    }
}

fn route_policy(op: SqsOperation) -> (QosTier, Class) {
    let qos = match op {
        SqsOperation::GetQueueAuthzInfo
        | SqsOperation::SendRedrivenMessage
        | SqsOperation::SendMessageById => QosTier::P0,
        _ if op.is_public() && !op.is_control_plane() => QosTier::P0,
        _ => QosTier::P1,
    };
    let io_class = match op {
        SqsOperation::PurgeQueue
        | SqsOperation::StartMessageMoveTask
        | SqsOperation::CancelMessageMoveTask => Class::Other,
        SqsOperation::GetQueueAuthzInfo => Class::Control,
        _ if op.is_control_plane() => Class::Control,
        _ => Class::Other,
    };
    (qos, io_class)
}

struct SqsRouteHandler {
    engine: Arc<SqsEngine>,
}

impl CustomRouteHandler for SqsRouteHandler {
    fn handle(&self, ctx: ExtensionContext) -> transport::CustomRouteFuture {
        let engine = Arc::clone(&self.engine);
        Box::pin(async move {
            let req = decode_rpc_request(&ctx.body)?;
            authorize_sqs_rpc_request(&engine, ctx.peer.as_ref(), &req).await?;
            let resp = match dispatch_sqs_port(engine.as_ref(), req).await {
                Ok(resp) => resp,
                Err(err) => SqsRpcResponse::SqsErr(err),
            };
            let encoded = encode_rpc_response(&resp)?;
            Ok(Bytes::from(encoded))
        })
    }
}

