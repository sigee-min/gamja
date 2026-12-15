//! Stateless `gamja-gw-kvstore` gateway (`:6379` TCP/TLS RESP2/RESP3 + pipelining +
//! Hybrid Bounded Pub/Sub + `auth::Authority` IAM/OIDC `AUTH` tenant isolation + `:9090` probes).
#![forbid(unsafe_code)]

pub mod auth;
pub mod config;
pub mod control_api;
pub mod executor;
pub mod gateway;
pub mod plane;
pub mod resp_server;
pub mod tls;

pub use config::{KvGatewayConfig, KvTlsMode, KvTlsSettings};
pub use gateway::KvGatewayNode;
pub use resp_server::{
    DEFAULT_MAX_OUTPUT_BUFFER_BYTES, DEFAULT_MAX_PIPELINE_BYTES, DEFAULT_MAX_PIPELINE_COMMANDS,
    DEFAULT_PREAUTH_MEMORY_BUDGET_BYTES, PREAUTH_MAX_REQUEST_BYTES, PREAUTH_MIN_CONN_CHARGE,
    PreAuthLease, PreAuthMemoryBudget, RespServer, RespServerConfig, RespServerLimits,
};

use gateway_kit::GatewayRuntime;

gateway_kit::gateway_entrypoint!(
    KvGatewayConfig,
    KvGatewayNode,
    "resp",
    resp_addr,
    |config| GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers),
    |node| node.exit_future(),
);
