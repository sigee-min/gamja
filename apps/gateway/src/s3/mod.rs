//! Stateless S3 HTTP gateway (`:9000` HTTP + `:9090` probes/metrics).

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

crate::impl_async_gateway!(
    S3GatewayNode,
    S3GatewayConfig,
    "gamja-gw-s3",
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
#[path = "../../tests/s3_suite/mod.rs"]
mod integration_tests;
