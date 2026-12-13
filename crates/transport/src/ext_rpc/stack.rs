//! Stack registry RPC. Only the administrative peer can invoke this internal route.
use super::{RpcTarget, binary_call, handlers::wire_route};
use crate::{
    AgentPool,
    rpc::frame::QosTier,
    server::{ExtensionRbacPolicy, MultiplexRouter, RpcServiceExtension},
};
use contracts::stack_rpc::{Call, PATH_STACK, Protocol, Reply, decode, encode};
use model::{Result, io::Class};
use pki::PeerRole;
use std::sync::Arc;

/// The extension router caps the entire sealed request, including framing.
pub const REQUEST_LIMIT: usize = crate::wire::MAX_MESSAGE;
pub fn call<P: Protocol>(pool: &AgentPool, req: &Call<P>) -> Result<Reply<P>> {
    binary_call(
        &RpcTarget::Pooled(pool.clone()),
        PATH_STACK,
        req,
        encode,
        decode,
    )
}
pub trait Handler: Send + Sync + 'static {
    type Api: Protocol;
    fn handle(&self, req: Call<Self::Api>) -> Reply<Self::Api>;
}
pub struct Extension<H>(pub Arc<H>);
impl<H: Handler> RpcServiceExtension for Extension<H> {
    fn name(&self) -> &str {
        "stack-registry"
    }
    fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
        let service = self.0.clone();
        router.register(wire_route(
            PATH_STACK,
            QosTier::P0,
            Class::Control,
            ExtensionRbacPolicy::roles([PeerRole::CliAdmin]),
            decode,
            encode,
            move |_, req| Ok(service.handle(req)),
        ))?;
        Ok(())
    }
}
