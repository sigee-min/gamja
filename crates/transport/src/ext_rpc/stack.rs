//! Stack registry RPC. Separate mTLS routes for administrators and the IAM enforcement point.

pub use super::handlers::ServiceExtension as Extension;
use super::{
    RpcTarget, binary_call,
    handlers::{ExtService, wire_route},
};
use crate::{
    AgentPool,
    rpc::frame::QosTier,
    server::{ExtensionRbacPolicy, MultiplexRouter},
};
use contracts::stack_rpc::{
    Call, PATH_STACK, PATH_STACK_DELEGATED, Protocol, Reply, decode, encode,
};
use model::{Error, Result, io::Class};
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

/// Only ID Vault may forward a verified public call. The administrative route
/// remains restricted to CliAdmin, including on clusters with mixed versions.
pub fn delegated_call<P: Protocol>(pool: &AgentPool, req: &Call<P>) -> Result<Reply<P>> {
    binary_call(
        &RpcTarget::Pooled(pool.clone()),
        PATH_STACK_DELEGATED,
        req,
        encode,
        decode,
    )
}

pub trait Handler: Send + Sync + 'static {
    type Api: Protocol;
    fn handle(&self, req: Call<Self::Api>) -> Reply<Self::Api>;
}

impl<H: Handler> ExtService for H {
    const NAME: &'static str = "stack-registry";

    fn register_routes(service: &Arc<Self>, router: &mut MultiplexRouter) -> Result<()> {
        for (path, required_role) in [
            (PATH_STACK, PeerRole::CliAdmin),
            (PATH_STACK_DELEGATED, PeerRole::IdVault),
        ] {
            let svc = Arc::clone(service);
            router.register(wire_route(
                path,
                QosTier::P0,
                Class::Control,
                ExtensionRbacPolicy::roles([required_role]),
                decode,
                encode,
                move |peer, req| {
                    if peer != Some(required_role) {
                        return Err(Error::Unauthorized);
                    }
                    Ok(svc.handle(req))
                },
            ))?;
        }
        Ok(())
    }
}
