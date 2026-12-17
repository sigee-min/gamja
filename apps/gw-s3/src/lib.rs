#![forbid(unsafe_code)]
//! Stateless `gamja-gw-s3` S3 HTTP gateway (`:9000` HTTP + `:9090` probes/metrics).
//!
//! Connects remotely to `gamja-agent:7000` via `transport::bootstrap` (`GAMJA_CONTROLLER`+
//! `GAMJA_JOIN_TOKEN` or direct `GAMJA_AGENT`), with ZERO `pool`/`volume`/`kv`/`filesystem` deps.

mod branch;
pub mod config;
pub mod function_trigger;
mod gateway;
pub mod kms;
mod notification;
mod plane;
pub mod shield_auth;
mod stack;

pub use config::S3GatewayConfig;
pub use gateway::S3GatewayNode;

gateway_kit::gateway_entrypoint!(
    S3GatewayConfig,
    S3GatewayNode,
    "s3",
    s3_addr,
    |config| config.runtime.into_runtime(),
    |node| node
        .lifecycle
        .exit_future("S3 listener stopped unexpectedly"),
);

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#[path = "../tests/suite/mod.rs"]
mod integration_tests;
