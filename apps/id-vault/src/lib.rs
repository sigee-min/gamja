//! Cluster-native `gamja-id` daemon (`:8084` HTTP + `:9090` probes).
#![forbid(unsafe_code)]

// This cross-service test host already links both daemons as dev dependencies.
#[cfg(test)]
mod cluster_feature_watch_tests;

pub mod config;
pub mod node;

pub use config::IdVaultAppConfig;
pub use node::{IdVaultNode, NodePhase};

use gateway_kit::{AsyncGateway, CliSpec, GatewayRuntime};
use model::Result;
use std::{ffi::OsString, net::SocketAddr, pin::Pin};

const CLI_SPEC: CliSpec = CliSpec::new(
    "gamja-id",
    "usage: gamja-id <serve [config.toml] | check-config [config.toml] | probe <url>>",
)
.with_subcommand_usages(
    "usage: gamja-id serve [config.toml]",
    "usage: gamja-id check-config [config.toml]",
    "usage: gamja-id probe <http://127.0.0.1:9090/readyz|livez>",
);

pub fn run(args: &[OsString]) -> Result<()> {
    gateway_kit::run_cli(
        &CLI_SPEC,
        args,
        gateway_kit::serve_async_gateway::<IdVaultNode>,
    )
}

impl AsyncGateway for IdVaultNode {
    type Config = IdVaultAppConfig;
    const SERVICE_NAME: &'static str = "gamja-id";
    const ENDPOINT_LABEL: &'static str = "http";

    fn runtime(config: &IdVaultAppConfig) -> GatewayRuntime {
        GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers)
    }

    fn start(config: IdVaultAppConfig) -> impl std::future::Future<Output = Result<Self>> + Send {
        Self::start(config)
    }

    fn endpoint_addr(&self) -> SocketAddr {
        self.http_addr()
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
