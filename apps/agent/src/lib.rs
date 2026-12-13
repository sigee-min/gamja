#![forbid(unsafe_code)]
//! Standalone `gamja-agent` storage owner binary (`:7000` mTLS multiplex + `:9090` probes/metrics).
//!
//! Owns local SSD/image `pool::approval::Owner` + `Runtime`, container catalog (`Directory` +
//! `UploadActivity`), 2-Tier Quorum + EC/SelfHealer replication, Block RPC + BlockAdmin, and
//! `AgentAdmin` observability & operator RPCs — with ZERO protocol gateway or UI dependencies.

// Share the integration harness with lifecycle tests that need private supervisor access.
#[cfg(test)]
extern crate self as gamja_agent;
#[cfg(test)]
#[path = "../tests/integration/replicated_pair.rs"]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub mod replicated_pair;

mod block;
mod catalog;
pub mod config;
pub mod lifecycle;
pub mod runtime;
pub mod table_runtime;

pub use catalog::stack_deploy::Publications as StackPublicationService;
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
    supervise(
        || AgentNode::start(config.clone()),
        serve_owner,
        AgentNode::shutdown,
        AgentNode::shutdown_for_reopen,
    )
}

fn supervise<N>(
    mut start: impl FnMut() -> Result<N>,
    mut serve: impl FnMut(&N) -> Result<Stop>,
    shutdown: impl FnOnce(N) -> Result<()>,
    mut shutdown_for_reopen: impl FnMut(N) -> Result<()>,
) -> Result<()> {
    let mut reopened = false;
    loop {
        let node = start()?;
        match serve(&node) {
            Ok(Stop::JournalFenced) => {
                // Consume the old owner and require a successful drain before
                // replay. Never resubmit the request with unknown outcome.
                shutdown_for_reopen(node)?;
                if reopened {
                    return Err(model::Error::outcome_unknown(
                        "approval journal fenced after reopen",
                    ));
                }
                model::log::warn("gamja-agent", "reopening fenced approval journal", &[]);
                reopened = true;
            }
            result => return result.and(shutdown(node)),
        }
    }
}

enum Stop {
    Shutdown,
    JournalFenced,
}

fn serve_owner(node: &AgentNode) -> Result<Stop> {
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
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let signal_result = runtime.block_on(wait_for_shutdown_signal(node));
    runtime.shutdown_timeout(Duration::from_secs(5));
    signal_result
}

async fn wait_for_shutdown_signal(node: &AgentNode) -> Result<Stop> {
    let mut watch = tokio::time::interval(Duration::from_secs(1));
    watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let shutdown = gateway_kit::wait_shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            res = &mut shutdown => return res.map(|()| Stop::Shutdown),
            _ = watch.tick() => {
                if node.journal_fenced() {
                    return Ok(Stop::JournalFenced);
                }
                if let Some(reason) = node.fatal_error() {
                    return Err(reason);
                }
            }
        }
    }
}
