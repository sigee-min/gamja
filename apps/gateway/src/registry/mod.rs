//! Stateless OCI Distribution HTTP gateway (`:5000` HTTP + `:9090` probes).

pub mod config;
mod ecr_auth;
mod gateway;
mod identity;
mod plane;

pub use config::RegistryGatewayConfig;
pub use gateway::RegistryGatewayNode;

crate::impl_async_gateway!(
    RegistryGatewayNode,
    RegistryGatewayConfig,
    "gamja-gw-registry",
    "registry",
    registry_addr,
    |config| config.runtime.into_runtime(),
    |node| node
        .lifecycle
        .exit_future("registry listener stopped unexpectedly"),
);
