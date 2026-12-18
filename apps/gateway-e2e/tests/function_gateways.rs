#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "function_gateways/async_invoke.rs"]
mod async_invoke;
#[allow(dead_code)]
#[path = "../../gateway/tests/e2e_function/support.rs"]
mod base_support;
#[path = "function_gateways/cluster.rs"]
mod cluster;
mod common;
#[path = "function_gateways/s3_code.rs"]
mod s3_code;
#[path = "../../gateway/tests/e2e_function/schedule.rs"]
mod schedule;
#[path = "function_gateways/stack_triggers.rs"]
mod stack_triggers;
#[path = "function_gateways/support.rs"]
mod support;

use http::StatusCode;
use support::Fixture;

const WORKER_ENV: &str = "GAMJA_SANDBOX_WORKER";

fn sandbox_worker() -> function::runtime::SandboxWorkerSpec {
    function::runtime::SandboxWorkerSpec {
        program: std::env::current_exe().unwrap(),
        args: ["--exact", "sandbox_worker_entry", "--nocapture"]
            .map(String::from)
            .into(),
        denied_read_paths: Vec::new(),
        extra_env: vec![(WORKER_ENV.into(), "1".into())],
    }
}

#[test]
fn sandbox_worker_entry() {
    if std::env::var_os(WORKER_ENV).is_some() {
        assert_eq!(
            function::runtime::run_sandbox_worker_stdio(),
            std::process::ExitCode::SUCCESS
        );
    }
}

const SIMPLE: &str = "exports.handler = () => true;";
const OK: StatusCode = StatusCode::OK;
const CREATED: StatusCode = StatusCode::CREATED;

fn bind_execution_role(f: &Fixture) {
    base_support::bind_execution_role_table(f.table());
}
