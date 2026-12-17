#![forbid(unsafe_code)]
//! Stateless `gamja-gw-registry` OCI Distribution HTTP gateway (`:5000` HTTP + `:9090` probes).
//!
//! Connects remotely to `gamja-agent:7000` via `transport::bootstrap` (`GAMJA_CONTROLLER`+
//! `GAMJA_JOIN_TOKEN` or direct `GAMJA_AGENT`), using `ObjectClient(protocol:registry)`,
//! `PlatformTableClient` (`_gamja.registry.*`, `_gamja.auth.*`), with ZERO
//! `pool`/`volume`/`kv`/`filesystem`/`s3`/`nfs`/`webdav`/`dashboard` dependencies.

pub mod config;
mod ecr_auth;
mod gateway;
mod identity;
mod plane;

pub use config::RegistryGatewayConfig;
pub use gateway::RegistryGatewayNode;

gateway_kit::gateway_entrypoint!(
    RegistryGatewayConfig,
    RegistryGatewayNode,
    "registry",
    registry_addr,
    |config| config.runtime.into_runtime(),
    |node| node
        .lifecycle
        .exit_future("registry listener stopped unexpectedly"),
);

#[cfg(test)]
mod readiness_tests;
