//! Stateless `gamja-gw-rdb` gateway (`:5432` PostgreSQL v3 `pgwire` + `SCRAM-SHA-256` +
//! AWS `rds-db:connect` IAM SigV4 Auth + `:8086` AWS `RDSDataService` Data API + `:9090` probes).
#![forbid(unsafe_code)]

pub mod auth;
pub mod config;
pub mod data_api;
pub mod gateway;
pub mod pgwire;
mod sql_scan;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

pub use config::{PgTlsMode, PgTlsSettings, RdbGatewayConfig};
pub use gateway::RdbGatewayNode;

use gateway_kit::GatewayRuntime;

gateway_kit::gateway_entrypoint!(
    RdbGatewayConfig,
    RdbGatewayNode,
    "pgwire",
    pg_addr,
    |config| GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers),
    |node| node
        .lifecycle
        .exit_future("RDB gateway listeners stopped unexpectedly"),
);

#[cfg(test)]
mod readiness_tests;
