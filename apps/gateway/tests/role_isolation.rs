//! Blackbox contract tests for unified `gamja-gateway` protocol role isolation,
//! startup fail-closed behavior, and per-role configuration validation.

use gamja_gateway::{Protocol, resolve_role_and_args, run_with_env};
use std::ffi::OsString;

fn os(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

#[test]
fn unknown_role_rejected_at_startup() {
    for (args, env, want) in [
        (
            &["--role", "  BoGuS  ", "check-config"][..],
            None,
            "unknown gateway role 'bogus' (expected one of: s3, sqs, function, rdb, kvstore, table, nfs, registry, webdav)",
        ),
        (&["check-config"], Some("bogus"), "unknown gateway role"),
        (&["--role", "   ", "check-config"], None, "role ''"),
        (&["--role"], None, "missing value for --role <role>"),
        (&["--role="], None, "missing value for --role=<role>"),
        (&["--role", "bogus", "serve"], Some("s3"), "role 'bogus'"),
    ] {
        let err = resolve_role_and_args(&os(args), env).expect_err("invalid role must fail closed");
        assert!(err.to_string().contains(want), "{err}");
    }
}

#[test]
fn missing_role_rejected_in_multi_role_build_and_accepted_in_single_role_build() {
    let args = os(&["check-config"]);
    let res = resolve_role_and_args(&args, None);
    if Protocol::COMPILED.len() == 1 {
        let (role, rest) = res.expect("single-role build defaults to its compiled role");
        assert_eq!(role, Some(Protocol::COMPILED[0]));
        assert_eq!(rest, &args[..]);
    } else if Protocol::COMPILED.len() > 1 {
        let err = res.expect_err("multi-role build must require explicit role");
        assert!(
            err.to_string()
                .contains("multiple gateway roles are compiled in"),
            "{err}"
        );
    } else {
        let err = res.expect_err("zero-role build must fail closed");
        assert!(
            err.to_string().contains("no gateway protocol feature"),
            "{err}"
        );
    }
}

#[test]
fn uncompiled_roles_are_rejected_fail_closed() {
    let slugs: Vec<_> = Protocol::ALL.iter().map(|p| p.slug()).collect();
    let names: Vec<_> = Protocol::ALL.iter().map(|p| p.service_name()).collect();
    let expected = [
        "s3", "sqs", "function", "rdb", "kvstore", "table", "nfs", "registry", "webdav",
    ];
    assert_eq!(slugs, expected);
    assert_eq!(names, expected.map(|s| format!("gamja-gw-{s}")));
    for &proto in Protocol::ALL {
        let args = os(&["--role", proto.slug(), "check-config"]);
        let res = resolve_role_and_args(&args, None);
        if proto.is_compiled() {
            let (role, rest) = res.expect("compiled role must resolve");
            assert_eq!(role, Some(proto));
            assert_eq!(rest, &os(&["check-config"])[..]);
        } else {
            let err = res.expect_err("uncompiled role must fail closed");
            assert!(
                err.to_string().contains("is not compiled into this binary"),
                "{err}"
            );
        }
    }
}

#[test]
fn probe_without_role_resolves_without_selecting_protocol() {
    let args = os(&["probe", "http://127.0.0.1:9090/readyz"]);
    let (role, rest) =
        resolve_role_and_args(&args, None).expect("probe without role must be accepted");
    assert_eq!(role, None);
    assert_eq!(rest, &args[..]);
}

#[test]
fn sandbox_worker_rejected_via_cli_dispatch() {
    let args = os(&["_sandbox-worker"]);
    let err = run_with_env(&args, None)
        .expect_err("_sandbox-worker must not fall through normal CLI dispatch");
    assert!(err.to_string().contains("_sandbox-worker"), "{err}");
}

#[test]
fn compiled_roles_accept_cli_and_env_selection_with_preserved_service_identity() {
    for &proto in Protocol::COMPILED {
        assert_eq!(proto.service_name(), format!("gamja-gw-{}", proto.slug()));
        let spaced = format!("  {}  ", proto.slug().to_ascii_uppercase());
        let eq_flag = format!("--role={}", proto.slug());
        for (args, env) in [
            (os(&["--role", proto.slug(), "serve"]), None),
            (os(&[&eq_flag, "serve"]), Some("bogus")),
            (os(&["--role", &spaced, "serve"]), None),
            (os(&["serve"]), Some(spaced.as_str())),
        ] {
            let (role, rest) = resolve_role_and_args(&args, env).expect("role must resolve");
            assert_eq!(role, Some(proto));
            assert_eq!(rest, &os(&["serve"])[..]);
        }
        let err = run_with_env(&os(&["--role", proto.slug(), "invalid"]), None)
            .expect_err("invalid subcommand must reach run_cli");
        assert!(err.to_string().contains("usage: gamja-gateway"), "{err}");
    }
    let args = os(&["check-config"]);
    let blank = resolve_role_and_args(&args, Some("  "));
    let unset = resolve_role_and_args(&args, None);
    assert_eq!(
        blank.map_err(|e| e.to_string()),
        unset.map_err(|e| e.to_string())
    );
    #[cfg(feature = "nfs")]
    assert_eq!(
        <gamja_gateway::nfs::NfsGatewayNode as gateway_kit::SyncGateway>::SERVICE_NAME,
        "gamja-gw-nfs"
    );
    #[cfg(feature = "s3")]
    assert_eq!(
        <gamja_gateway::s3::S3GatewayNode as gateway_kit::AsyncGateway>::SERVICE_NAME,
        "gamja-gw-s3"
    );
}

#[cfg(any(
    feature = "function",
    feature = "kvstore",
    feature = "nfs",
    feature = "rdb",
    feature = "registry",
    feature = "s3",
    feature = "sqs",
    feature = "table",
    feature = "webdav",
))]
#[test]
fn role_config_adapters_preserve_precedence_and_error_order() {
    use gamja_gateway::*;
    use gateway_kit::{GatewayConfigSpec, parse_toml_config};
    fn env(s: &str) -> impl Fn(&str) -> Option<String> + '_ {
        move |k| {
            s.split(',')
                .find_map(|p| p.split_once('=').filter(|x| x.0 == k).map(|x| x.1.into()))
        }
    }
    macro_rules! bad {
        ($t:ty, env $s:expr, $w:expr) => {{
            let e = <$t>::from_env_with(env($s)).err().expect("err").to_string();
            assert!(e.contains($w), "want '{}', got '{e}'", $w);
        }};
        ($t:ty, toml $x:expr, $w:expr) => {{
            let r = parse_toml_config::<$t>($x, &<$t>::SPEC).and_then(|c| c.validate_config());
            let e = r.expect_err("err").to_string();
            assert!(e.contains($w), "want '{}', got '{e}'", $w);
        }};
    }
    #[cfg(feature = "function")]
    {
        type C = function::FunctionGatewayConfig;
        bad!(C, env "GAMJA_FUNCTION_MAX_CONNECTIONS=x,GAMJA_SECURITY_MAX_STALENESS_SECS=y", "invalid Function max_connections:");
        bad!(C, toml "max_connections = 513\n", "invalid gamja-gw-function resource limits");
        let mut c = C::default();
        c.authz.bootstrap_file = Some("authz.json".into());
        c.resolve_paths(std::path::Path::new("/tmp/fn"));
        assert_eq!(
            c.authz.bootstrap_file.as_deref(),
            Some(std::path::Path::new("/tmp/fn/authz.json"))
        );
    }
    #[cfg(feature = "kvstore")]
    {
        type C = kvstore::KvGatewayConfig;
        let ok =
            "GAMJA_KVSTORE_PUBLIC_ENDPOINT_HOST=127.0.0.1,GAMJA_KVSTORE_PUBLIC_ENDPOINT_PORT=6379";
        let c = C::from_env_with(env(ok)).expect("valid");
        assert_eq!((c.max_connections, c.max_blocking_workers), (256, 32));
        bad!(C, env "GAMJA_KVSTORE_TLS_MODE=bad,GAMJA_KVSTORE_MAX_CONNECTIONS=y", "invalid GAMJA_KVSTORE_TLS_MODE");
        bad!(
            C,
            env & format!("{ok},GAMJA_NODE_ID="),
            "invalid Pub/Sub pod_id"
        );
        bad!(
            C,
            env & format!("{ok},GAMJA_KVSTORE_CLUSTER=a/b,GAMJA_KVSTORE_MAX_CONNECTIONS=513"),
            "invalid KVStore cluster name"
        );
    }
    #[cfg(feature = "nfs")]
    {
        type C = nfs::NfsGatewayConfig;
        let c = C::from_env_with(env("GAMJA_NFS_DATASET=7,GAMJA_NFS_STATE_DATASET=9")).unwrap();
        assert_eq!((c.state_dataset, c.root_dataset), (9, Some(7)));
        bad!(C, env "GAMJA_NFS_DATASET=x,GAMJA_NFS_LEASE_SECS=y", "invalid GAMJA_NFS_DATASET:");
    }
    #[cfg(feature = "rdb")]
    {
        type C = rdb::RdbGatewayConfig;
        let c: C = parse_toml_config("request_timeout_seconds = 5\n", &C::SPEC).unwrap();
        c.validate().expect("derived");
        assert_eq!(
            (
                c.effective_body_read_timeout_seconds(),
                c.effective_max_inflight_body_bytes()
            ),
            (5, 64 << 20)
        );
        bad!(C, toml "body_read_timeout_seconds = 0\n", "invalid gamja-gw-rdb resource limits");
        bad!(C, toml "max_inflight_body_bytes = 0\n", "invalid gamja-gw-rdb resource limits");
        bad!(C, env "GAMJA_RDB_CLUSTER=a:b,GAMJA_RDB_MAX_CONNECTIONS=513", "invalid RDB cluster name");
    }
    #[cfg(feature = "registry")]
    {
        type C = registry::RegistryGatewayConfig;
        bad!(C, env "GAMJA_REGISTRY_REGION=us_east_1", "invalid AWS region");
        bad!(C, toml "io_worker_threads = 65\n", "invalid gamja-gw-registry worker or drain limits");
    }
    #[cfg(feature = "s3")]
    {
        type C = s3::S3GatewayConfig;
        bad!(C, env "GAMJA_S3_MAX_CONNECTIONS=x", "invalid GAMJA_S3_MAX_CONNECTIONS:");
        bad!(C, toml "region = \"   \"\n", "invalid AWS region");
        bad!(C, toml "io_worker_threads = 0\n", "invalid gamja-gw-s3 resource limits");
    }
    #[cfg(feature = "sqs")]
    {
        type C = sqs::SqsGatewayConfig;
        let mut c: C = parse_toml_config("region = \"file\"\n", &C::SPEC).unwrap();
        c.apply_env_with(env("GAMJA_SQS_REGION=env,GAMJA_SQS_MAX_BODY_BYTES=4096"))
            .unwrap();
        c.validate().expect("boundary");
        assert_eq!((c.region.as_str(), c.max_body_bytes), ("env", 4096));
        bad!(C, env "GAMJA_SQS_MAX_INFLIGHT_RESPONSE_BYTES=x,GAMJA_SQS_BODY_READ_TIMEOUT_SECONDS=y", "invalid GAMJA_SQS_MAX_INFLIGHT_RESPONSE_BYTES:");
        bad!(C, toml "body_read_timeout_seconds = 0\n", "invalid gamja-gw-sqs resource limits");
    }
    #[cfg(feature = "table")]
    {
        type C = table::TableGatewayConfig;
        bad!(C, env "GAMJA_TABLE_MAX_CONNECTIONS=x,GAMJA_TABLE_LRU_CAP=y", "invalid GAMJA_TABLE_MAX_CONNECTIONS:");
        let mut c: C =
            parse_toml_config("region = \"file\"\nrequest_timeout_seconds = 5\n", &C::SPEC)
                .unwrap();
        assert_eq!(c.effective_body_read_timeout_seconds(), 5);
        c.apply_env_with(env("GAMJA_TABLE_REGION=env,GAMJA_TABLE_BODY_READ_TIMEOUT_SECONDS=7,GAMJA_SQS_MAX_BODY_BYTES=bad")).unwrap();
        assert_eq!(
            (c.region.as_str(), c.body_read_timeout_seconds),
            ("env", Some(7))
        );
        bad!(C, toml "body_read_timeout_seconds = 0\n", "invalid gamja-gw-table resource limits");
    }
    #[cfg(feature = "webdav")]
    {
        bad!(webdav::WebdavGatewayConfig, env "GAMJA_WEBDAV_MAX_FILE_BYTES=x", "invalid GAMJA_WEBDAV_MAX_FILE_BYTES:");
        bad!(webdav::WebdavGatewayConfig, toml "max_blocking_workers = 65\n", "invalid gamja-gw-webdav resource limits");
    }
}
