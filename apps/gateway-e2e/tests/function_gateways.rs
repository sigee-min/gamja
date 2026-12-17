#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "function_gateways/async_invoke.rs"]
mod async_invoke;
#[allow(dead_code)]
#[path = "../../gw-function/tests/e2e_function/support.rs"]
mod base_support;
#[path = "function_gateways/cluster.rs"]
mod cluster;
mod common;
#[path = "function_gateways/s3_code.rs"]
mod s3_code;
#[path = "../../gw-function/tests/e2e_function/schedule.rs"]
mod schedule;
#[path = "function_gateways/stack_triggers.rs"]
mod stack_triggers;
#[path = "function_gateways/support.rs"]
mod support;

use http::StatusCode;
use support::{Fixture, ROLE};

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
    use contracts::table::{
        AttributeValue::S, GetItemReq, KeyScalar, PlatformTableClient, PutItemReq, ReturnValues,
        TableKey, TablePort, platform_specs::auth_policies_spec,
    };
    let table_id = PlatformTableClient::from_unified(f.table().clone())
        .ensure_table(&auth_policies_spec())
        .unwrap();
    let mut item = f
        .table()
        .get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String("ns:root".into()),
                sk: Some(KeyScalar::String("role/lambda-exec".into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })
        .unwrap()
        .item
        .unwrap();
    item.insert("stack_owner".into(), S(format!("{ROLE}/1")));
    f.table()
        .put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
}
