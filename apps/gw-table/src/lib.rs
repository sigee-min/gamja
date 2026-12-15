//! Stateless `gamja-gw-table` DynamoDB JSON 1.0 + Vector HTTP gateway (`:8000` + `:9090`).
#![forbid(unsafe_code)]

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

#[cfg(test)]
mod branch_tests;
#[cfg(test)]
mod hybrid_tests;
#[cfg(test)]
mod leading_keys_tests;
#[cfg(test)]
mod lru_tests;
#[cfg(test)]
mod sts_tests;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;

pub use config::TableGatewayConfig;
pub use gateway::TableGatewayNode;

#[cfg(test)]
use gateway_kit::AsyncGateway;
use gateway_kit::GatewayRuntime;

gateway_kit::gateway_entrypoint!(
    TableGatewayConfig,
    TableGatewayNode,
    "http",
    http_addr,
    |config| GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers),
    |node| node
        .lifecycle
        .exit_future("Table HTTP listener stopped unexpectedly"),
);

#[cfg(test)]
mod lib_runtime_tests {
    use super::*;

    #[test]
    fn runtime_for_config_selects_multithread() {
        let mut cfg = TableGatewayConfig::default();
        assert!(matches!(
            TableGatewayNode::runtime(&cfg),
            GatewayRuntime::MultiThread {
                worker_threads,
                max_blocking_workers: Some(_),
                ..
            } if worker_threads >= 1
        ));

        cfg.io_worker_threads = Some(5);
        assert!(matches!(
            TableGatewayNode::runtime(&cfg),
            GatewayRuntime::MultiThread {
                worker_threads: 5,
                max_blocking_workers: Some(_),
                ..
            }
        ));
    }
}

#[cfg(test)]
mod readiness_tests;
