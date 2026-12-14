//! Stateless `gamja-gw-table` DynamoDB JSON 1.0 + Vector HTTP gateway (`:8000` + `:9090`).
#![forbid(unsafe_code)]

mod admission;
mod auth_sigv4;
mod branch;
mod config;
mod coordinator_2pc;
mod dynamo;
mod error;
mod gateway;
mod leading_keys;
mod mapper;
mod schema_refresh;
mod streams;
mod vector;

#[cfg(test)]
mod branch_tests;
#[cfg(test)]
mod hybrid_tests;
#[cfg(test)]
mod leading_keys_tests;
#[cfg(test)]
mod lru_tests;
#[cfg(test)]
mod sts_tests;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;

pub use config::TableGatewayConfig;
pub use gateway::TableGatewayNode;

use gateway_kit::{AsyncGateway, CliSpec, GatewayConfig, GatewayRuntime};
use model::Result;
use std::{ffi::OsString, net::SocketAddr, path::Path, pin::Pin};

impl GatewayConfig for TableGatewayConfig {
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
    "gamja-gw-table",
    "usage: gamja-gw-table <serve [config.toml] | check-config [config.toml] | probe <url>>",
)
.with_subcommand_usages(
    "usage: gamja-gw-table serve [config.toml]",
    "usage: gamja-gw-table check-config [config.toml]",
    "usage: gamja-gw-table probe <http://127.0.0.1:9090/readyz|livez>",
);

/// Execute the `gamja-gw-table` CLI (`serve [config.toml]` | `check-config [config.toml]` | `probe <url>`).
pub fn run(args: &[OsString]) -> Result<()> {
    gateway_kit::run_cli(
        &CLI_SPEC,
        args,
        gateway_kit::serve_async_gateway::<TableGatewayNode>,
    )
}

impl AsyncGateway for TableGatewayNode {
    type Config = TableGatewayConfig;
    const SERVICE_NAME: &'static str = "gamja-gw-table";
    const ENDPOINT_LABEL: &'static str = "http";

    fn runtime(config: &TableGatewayConfig) -> GatewayRuntime {
        GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers)
    }

    fn start(config: TableGatewayConfig) -> impl std::future::Future<Output = Result<Self>> + Send {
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
            .exit_future("Table HTTP listener stopped unexpectedly")
    }

    fn shutdown(self) -> impl std::future::Future<Output = Result<()>> + Send {
        self.shutdown()
    }
}

#[cfg(test)]
mod lib_runtime_tests {
    use super::*;

    #[test]
    fn runtime_for_config_selects_multithread() {
        let mut cfg = TableGatewayConfig::default();
        assert!(matches!(
            TableGatewayNode::runtime(&cfg),
            GatewayRuntime::MultiThread {
                worker_threads,
                max_blocking_workers: Some(_),
                ..
            } if worker_threads >= 1
        ));

        cfg.io_worker_threads = Some(5);
        assert!(matches!(
            TableGatewayNode::runtime(&cfg),
            GatewayRuntime::MultiThread {
                worker_threads: 5,
                max_blocking_workers: Some(_),
                ..
            }
        ));
    }
}

#[cfg(test)]
mod readiness_tests;
