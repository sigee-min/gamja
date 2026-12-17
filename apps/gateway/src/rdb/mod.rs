//! Stateless PostgreSQL v3 `pgwire` (`:5432`) + AWS `RDSDataService` Data API (`:8086`) gateway.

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

crate::impl_async_gateway!(
    RdbGatewayNode,
    RdbGatewayConfig,
    "gamja-gw-rdb",
    "pgwire",
    pg_addr,
    |config| GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers),
    |node| node
        .lifecycle
        .exit_future("RDB gateway listeners stopped unexpectedly"),
);
