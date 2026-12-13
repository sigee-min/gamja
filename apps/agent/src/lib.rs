#![forbid(unsafe_code)]
//! Standalone `gamja-agent` storage owner binary (`:7000` mTLS multiplex + `:9090` probes/metrics).
//!
//! Owns local SSD/image `pool::approval::Owner` + `Runtime`, container catalog (`Directory` +
//! `UploadActivity`), 2-Tier Quorum + EC/SelfHealer replication, Block RPC + BlockAdmin, and
//! `AgentAdmin` observability & operator RPCs — with ZERO protocol gateway or UI dependencies.

mod block;
mod catalog;
pub mod config;
pub mod lifecycle;
pub mod runtime;
pub mod table_runtime;

#[cfg(feature = "stack-test-support")]
pub use catalog::stack_deploy::TestRegistry;
pub use config::AgentConfig;
pub use runtime::AgentNode;

use gateway_kit::{CliSpec, GatewayConfig};
use model::Result;
use std::{ffi::OsString, path::Path, time::Duration};

impl GatewayConfig for AgentConfig {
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
    "gamja-agent",
    "usage: gamja-agent <serve [config.toml] | check-config [config.toml] | probe <url>>",
)
.with_subcommand_usages(
    "usage: gamja-agent serve [config.toml]",
    "usage: gamja-agent check-config [config.toml]",
    "usage: gamja-agent probe <http://127.0.0.1:9090/readyz|livez>",
)
.with_ok_msg("gamja-agent configuration is valid; no device was opened or formatted.");

/// Execute the `gamja-agent` CLI (`serve [config.toml]` | `check-config [config.toml]` | `probe <url>`).
pub fn run(args: &[OsString]) -> Result<()> {
    gateway_kit::run_cli(&CLI_SPEC, args, serve_blocking)
}

fn serve_blocking(config: AgentConfig) -> Result<()> {
    let node = AgentNode::start(config)?;
    let pool_id = node.pool_id_hex();
    let rpc_addr = node.rpc_addr();
    let metrics_addr = node.metrics_addr();
    model::log::info(
        "gamja-agent",
        "ready",
        &[
            model::log::Field::str("node_id", node.node_id()),
            model::log::Field::str("pool_id", &pool_id),
            model::log::Field::display("rpc", &rpc_addr),
            model::log::Field::debug("metrics", &metrics_addr),
        ],
    );
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            let _ = node.shutdown();
            return Err(err.into());
        }
    };
    let signal_result = runtime.block_on(wait_for_shutdown_signal(&node));
    runtime.shutdown_timeout(Duration::from_secs(5));
    let shutdown_result = node.shutdown();
    signal_result.and(shutdown_result)
}

async fn wait_for_shutdown_signal(node: &AgentNode) -> Result<()> {
    let mut watch = tokio::time::interval(Duration::from_secs(1));
    watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let shutdown = gateway_kit::wait_shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            res = &mut shutdown => return res,
            _ = watch.tick() => {
                if let Some(reason) = node.fatal_error() {
                    return Err(reason);
                }
            }
        }
    }
}
