//! Stack registry RPC. Separate mTLS routes for administrators and the IAM enforcement point.

pub use super::handlers::ServiceExtension as Extension;
use super::{
    RpcTarget, binary_call,
    handlers::{ExtService, register_sync_routes},
};
use crate::{AgentPool, rpc::frame::QosTier, server::MultiplexRouter};
use contracts::stack_rpc::{
    Call, PATH_STACK, PATH_STACK_DELEGATED, Protocol, Reply, decode, encode,
};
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
        register_sync_routes(
            router,
            service,
            decode,
            encode,
            |svc, req| Ok(svc.handle(req)),
            &[
                (
                    PATH_STACK,
                    QosTier::P0,
                    Class::Control,
                    &[PeerRole::CliAdmin],
                    |peer, _| peer == Some(PeerRole::CliAdmin),
                ),
                (
                    PATH_STACK_DELEGATED,
                    QosTier::P0,
                    Class::Control,
                    &[PeerRole::IdVault],
                    |peer, _| peer == Some(PeerRole::IdVault),
                ),
            ],
        )
    }
}
