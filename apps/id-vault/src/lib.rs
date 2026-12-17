//! Cluster-native `gamja-id` daemon (`:8084` HTTP + `:9090` probes).
#![forbid(unsafe_code)]

pub mod config;
pub mod node;

pub use config::IdVaultAppConfig;
pub use node::{IdVaultNode, NodePhase};

use gateway_kit::GatewayRuntime;

impl gateway_kit::GatewayConfig for IdVaultAppConfig {
    fn read(path: &std::path::Path) -> model::Result<Self> {
        Self::read(path)
    }
    fn from_env() -> model::Result<Self> {
        Self::from_env()
    }
    fn validate(&self) -> model::Result<()> {
        self.validate()
    }
}

gateway_kit::gateway_entrypoint!(
    IdVaultAppConfig,
    IdVaultNode,
    "http",
    http_addr,
    |config| GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers),
    |node| node.exit_future(),
);
