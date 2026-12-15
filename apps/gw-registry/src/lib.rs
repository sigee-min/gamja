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

#[cfg(test)]
use gateway_kit::{AsyncGateway, GatewayRuntime};

gateway_kit::gateway_entrypoint!(
    RegistryGatewayConfig,
    RegistryGatewayNode,
    "registry",
    registry_addr,
    |config| config.runtime.into_runtime(),
    |node| node.exit_future(),
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_for_config_selects_multithread() {
        for (override_n, check) in [(None, 1usize), (Some(5), 5)] {
            let mut cfg = RegistryGatewayConfig::default();
            cfg.runtime.io_worker_threads = override_n;
            assert!(matches!(
                RegistryGatewayNode::runtime(&cfg),
                GatewayRuntime::MultiThread { worker_threads, max_blocking_workers: Some(_), .. }
                    if override_n.map_or(worker_threads >= check, |_| worker_threads == check)
            ));
        }
    }
}

#[cfg(test)]
mod readiness_tests;
