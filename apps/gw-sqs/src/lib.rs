//! Stateless `gamja-gw-sqs` dual AWS SQS (`awsJson1_0` + `2012-11-05` Query XML) HTTP gateway
//! (`:8085` + `:9090`).
#![forbid(unsafe_code)]

mod auth_sigv4;
mod config;
mod error;
mod gateway;
mod wire_json;
mod wire_xml;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_cluster;
#[cfg(test)]
mod tests_namespace_authz;
#[cfg(test)]
mod tests_plane_isolation;
#[cfg(test)]
mod tests_receive_budget;

pub use config::SqsGatewayConfig;
pub use gateway::SqsGatewayNode;

use gateway_kit::{AsyncGateway, CliSpec, GatewayConfig, GatewayRuntime};
use model::Result;
use std::{ffi::OsString, net::SocketAddr, path::Path, pin::Pin};

impl GatewayConfig for SqsGatewayConfig {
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
    "gamja-gw-sqs",
    "usage: gamja-gw-sqs <serve [config.toml] | check-config [config.toml] | probe <url>>",
)
.with_subcommand_usages(
    "usage: gamja-gw-sqs serve [config.toml]",
    "usage: gamja-gw-sqs check-config [config.toml]",
    "usage: gamja-gw-sqs probe <http://127.0.0.1:9090/readyz|livez>",
);

/// Execute the `gamja-gw-sqs` CLI (`serve [config.toml]` | `check-config [config.toml]` | `probe <url>`).
pub fn run(args: &[OsString]) -> Result<()> {
    gateway_kit::run_cli(
        &CLI_SPEC,
        args,
        gateway_kit::serve_async_gateway::<SqsGatewayNode>,
    )
}

impl AsyncGateway for SqsGatewayNode {
    type Config = SqsGatewayConfig;
    const SERVICE_NAME: &'static str = "gamja-gw-sqs";
    const ENDPOINT_LABEL: &'static str = "http";

    fn runtime(config: &SqsGatewayConfig) -> GatewayRuntime {
        GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers)
    }

    fn start(config: SqsGatewayConfig) -> impl std::future::Future<Output = Result<Self>> + Send {
        Self::start(config)
    }

    fn endpoint_addr(&self) -> SocketAddr {
        self.http_addr()
    }

    fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr()
    }

    fn exit_future(&mut self) -> Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        self.lifecycle
            .exit_future("SQS HTTP listener stopped unexpectedly")
    }

    fn shutdown(self) -> impl std::future::Future<Output = Result<()>> + Send {
        self.shutdown()
    }
}

#[cfg(test)]
mod readiness_tests;
