//! Blackbox contract tests for unified `gamja-gateway` protocol role isolation,
//! startup fail-closed behavior, and per-role configuration validation.

use gamja_gateway::{Protocol, resolve_role_and_args, run_with_env};
use std::ffi::OsString;

fn os(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

#[test]
fn unknown_role_rejected_at_startup() {
    let args = os(&["--role", "bogus", "check-config"]);
    let err = resolve_role_and_args(&args, None).expect_err("unknown role must fail closed");
    assert!(err.to_string().contains("unknown gateway role"), "{err}");

    let args = os(&["check-config"]);
    let err =
        resolve_role_and_args(&args, Some("bogus")).expect_err("unknown env role must fail closed");
    assert!(err.to_string().contains("unknown gateway role"), "{err}");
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
        assert!(proto.service_name().starts_with("gamja-gw-"));
        let cli_args = os(&["--role", proto.slug(), "serve"]);
        let (role, rest) =
            resolve_role_and_args(&cli_args, None).expect("explicit --role must resolve");
        assert_eq!(role, Some(proto));
        assert_eq!(rest, &os(&["serve"])[..]);

        let env_args = os(&["serve"]);
        let (role, rest) =
            resolve_role_and_args(&env_args, Some(proto.slug())).expect("env role must resolve");
        assert_eq!(role, Some(proto));
        assert_eq!(rest, &os(&["serve"])[..]);
    }
}
