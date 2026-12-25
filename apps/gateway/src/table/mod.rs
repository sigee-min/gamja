//! Stateless DynamoDB JSON 1.0 + Vector HTTP gateway (`:8000` + `:9090`).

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

pub use config::TableGatewayConfig;
pub use gateway::TableGatewayNode;
#[cfg(feature = "test-support")]
pub use {
    auth_sigv4::{SigV4Verifier, TableAuthContext},
    coordinator_2pc::PartitionExecutor,
    gateway::LiveTableBackend,
    mapper::TableOpSpec,
};

use gateway_kit::GatewayRuntime;

crate::impl_async_gateway!(
    TableGatewayNode,
    TableGatewayConfig,
    "gamja-gw-table",
    "http",
    http_addr,
    |config| GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers),
    |node| node
        .lifecycle
        .exit_future("Table HTTP listener stopped unexpectedly"),
);
