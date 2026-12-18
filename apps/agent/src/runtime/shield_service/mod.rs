#![forbid(unsafe_code)]
//! `ObjectService` wrapper and `/v1/shield/*` RPC handler for `gamja-agent`.

mod object_service;
mod rpc;
mod worm;

pub use object_service::ShieldObjectService;
pub use rpc::AgentShieldRpc;
