//! Stateless RESP2/RESP3 TCP/TLS + ElastiCache/Native Control API gateway (`:6379` + `:8088` + `:9090`).

pub mod auth;
pub mod config;
mod control_api;
mod executor;
mod gateway;
mod plane;
mod resp_server;

pub use config::{KvGatewayConfig, KvTlsMode, KvTlsSettings};
pub use gateway::KvGatewayNode;
pub use resp_server::PREAUTH_MIN_CONN_CHARGE;

use gateway_kit::GatewayRuntime;

crate::impl_async_gateway!(
    KvGatewayNode,
    KvGatewayConfig,
    "gamja-gw-kvstore",
    "resp",
    resp_addr,
    |config| GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers),
    |node| node
        .lifecycle
        .exit_future("KVStore gateway listener stopped unexpectedly"),
);
