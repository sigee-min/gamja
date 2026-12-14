//! Stateless `gamja-gw-rdb` gateway (`:5432` PostgreSQL v3 `pgwire` + `SCRAM-SHA-256` +
//! AWS `rds-db:connect` IAM SigV4 Auth + `:8086` AWS `RDSDataService` Data API + `:9090` probes).
#![forbid(unsafe_code)]

pub mod auth;
pub mod config;
pub mod data_api;
pub mod gateway;
pub mod pgwire;
mod sql_scan;
mod tls;

pub use config::{PgTlsMode, PgTlsSettings, RdbGatewayConfig};
pub use gateway::RdbGatewayNode;

use gateway_kit::{AsyncGateway, CliSpec, GatewayConfig, GatewayRuntime};
use model::Result;
use std::{ffi::OsString, net::SocketAddr, path::Path, pin::Pin};

impl GatewayConfig for RdbGatewayConfig {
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
    "gamja-gw-rdb",
    "usage: gamja-gw-rdb <serve [config.toml] | check-config [config.toml] | probe <url>>",
)
.with_subcommand_usages(
    "usage: gamja-gw-rdb serve [config.toml]",
    "usage: gamja-gw-rdb check-config [config.toml]",
    "usage: gamja-gw-rdb probe <http://127.0.0.1:9090/readyz|livez>",
);

/// Execute the `gamja-gw-rdb` CLI (`serve [config.toml]` | `check-config [config.toml]` | `probe <url>`).
pub fn run(args: &[OsString]) -> Result<()> {
    gateway_kit::run_cli(
        &CLI_SPEC,
        args,
        gateway_kit::serve_async_gateway::<RdbGatewayNode>,
    )
}

impl AsyncGateway for RdbGatewayNode {
    type Config = RdbGatewayConfig;
    const SERVICE_NAME: &'static str = "gamja-gw-rdb";
    const ENDPOINT_LABEL: &'static str = "pgwire";

    fn runtime(config: &RdbGatewayConfig) -> GatewayRuntime {
        GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers)
    }

    fn start(config: RdbGatewayConfig) -> impl std::future::Future<Output = Result<Self>> + Send {
        Self::start(config)
    }

    fn endpoint_addr(&self) -> SocketAddr {
        self.pg_addr()
    }

    fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr()
    }

    fn exit_future(&mut self) -> Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        self.lifecycle
            .exit_future("RDB gateway listeners stopped unexpectedly")
    }

    fn shutdown(self) -> impl std::future::Future<Output = Result<()>> + Send {
        self.shutdown()
    }
}

#[cfg(test)]
mod readiness_tests;
