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

use gateway_kit::{AsyncGateway, CliSpec, GatewayConfig, GatewayRuntime};
use model::Result;
use std::{ffi::OsString, net::SocketAddr, path::Path, pin::Pin};

impl GatewayConfig for RegistryGatewayConfig {
    fn read(path: &Path) -> Result<Self> {
        Self::read(path)
    }

    fn from_env() -> Result<Self> {
        Self::from_env()
    }

    fn validate(&self) -> Result<()> {
        self.validate()
    }
}

const CLI_SPEC: CliSpec = CliSpec::new(
    "gamja-gw-registry",
    "usage: gamja-gw-registry <serve [config.toml] | check-config [config.toml] | probe <url>>",
)
.with_subcommand_usages(
    "usage: gamja-gw-registry serve [config.toml]",
    "usage: gamja-gw-registry check-config [config.toml]",
    "usage: gamja-gw-registry probe <http://127.0.0.1:9090/readyz|livez>",
);

/// Execute the `gamja-gw-registry` CLI (`serve [config.toml]` | `check-config [config.toml]` | `probe <url>`).
pub fn run(args: &[OsString]) -> Result<()> {
    gateway_kit::run_cli(
        &CLI_SPEC,
        args,
        gateway_kit::serve_async_gateway::<RegistryGatewayNode>,
    )
}

impl AsyncGateway for RegistryGatewayNode {
    type Config = RegistryGatewayConfig;
    const SERVICE_NAME: &'static str = "gamja-gw-registry";
    const ENDPOINT_LABEL: &'static str = "registry";

    fn runtime(config: &RegistryGatewayConfig) -> GatewayRuntime {
        config.runtime.into_runtime()
    }

    fn start(
        config: RegistryGatewayConfig,
    ) -> impl std::future::Future<Output = Result<Self>> + Send {
        Self::start(config)
    }

    fn endpoint_addr(&self) -> SocketAddr {
        self.registry_addr()
    }

    fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr()
    }

    fn exit_future(&mut self) -> Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        self.exit_future()
    }

    fn shutdown(self) -> impl std::future::Future<Output = Result<()>> + Send {
        self.shutdown()
    }
}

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
