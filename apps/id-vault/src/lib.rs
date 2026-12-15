//! Cluster-native `gamja-id` daemon (`:8084` HTTP + `:9090` probes).
#![forbid(unsafe_code)]

pub mod config;
pub mod node;

pub use config::IdVaultAppConfig;
pub use node::{IdVaultNode, NodePhase};

use gateway_kit::GatewayRuntime;

gateway_kit::gateway_entrypoint!(
    IdVaultAppConfig,
    IdVaultNode,
    "http",
    http_addr,
    |config| GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers),
    |node| node.exit_future(),
);
