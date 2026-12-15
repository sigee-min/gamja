//! Shared contract checks for gateways with flat configuration keys.

use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;
use std::{path::Path, process::Command};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

/// Compare typed defaults and overrides and run the gateway's actual TOML loader via its CLI.
pub fn assert_flat_config<C: Default + Serialize + DeserializeOwned>(
    binary: &str,
    path: &Path,
    default_port: u16,
    service: &str,
    parse: impl Fn(&str) -> TestResult<C>,
) -> TestResult<C> {
    let check = |input: &str, valid: bool| -> TestResult<()> {
        model::fs::atomic_write(path, input.as_bytes(), None)?;
        let output = Command::new(binary)
            .env_clear()
            .arg("check-config")
            .arg(path)
            .output()?;
        assert_eq!(
            output.status.success(),
            valid,
            "{input}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    };
    let encode = serde_json::to_value::<C>;
    let defaults = encode(C::default())?;
    assert_eq!(defaults["bind"], format!("127.0.0.1:{default_port}"));
    assert_eq!(defaults["metrics_bind"], "127.0.0.1:9090");
    assert_eq!(defaults["drain_timeout_seconds"], 30);
    for key in ["base", "bootstrap", "plane_isolation", "io_worker_threads"] {
        assert!(defaults.get(key).is_none(), "{key}");
    }
    assert_eq!(encode(parse("")?)?, defaults);
    assert_eq!(encode(serde_json::from_str("{}")?)?, defaults);
    check("", true)?;
    let input = format!(
        r#"
bind = "127.0.0.1:18001"
metrics_bind = "127.0.0.1:18002"
drain_timeout_seconds = 47
agent_wait_seconds = 19
io_worker_threads = 2
{service}
[bootstrap]
agent_addr = "127.0.0.1:7000"
tls_dir = "/etc/gamja/tls"
[plane_isolation.control]
max_concurrent = 3
"#
    );
    check(&input, true)?;
    let actual = encode(parse(&input)?)?;
    assert_eq!(actual["bind"], "127.0.0.1:18001");
    assert_eq!(actual["metrics_bind"], "127.0.0.1:18002");
    assert_eq!(actual["drain_timeout_seconds"], 47);
    assert_eq!(actual["agent_wait_seconds"], 19);
    assert_eq!(actual["io_worker_threads"], 2);
    assert_eq!(
        actual["bootstrap"],
        json!({"agent_addr":"127.0.0.1:7000","tls_dir":"/etc/gamja/tls"})
    );
    assert_eq!(
        actual["plane_isolation"],
        json!({"control":{"max_concurrent":3}})
    );
    let round_trip = serde_json::from_value(actual.clone())?;
    assert_eq!(serde_json::to_value(&round_trip)?, actual);
    for (toml, json) in [
        ("unknown=1", r#"{"unknown":1}"#),
        ("drain_timeout_second=5", r#"{"drain_timeout_second":5}"#),
        ("region='a'\nregion='b'", r#"{"region":"a","region":"b"}"#),
        (
            "bind='127.0.0.1:1'\nbind='127.0.0.1:2'",
            r#"{"bind":"127.0.0.1:1","bind":"127.0.0.1:2"}"#,
        ),
        ("bootstrap.extra=1", r#"{"bootstrap":{"extra":1}}"#),
        (
            "plane_isolation.control.bad=1",
            r#"{"plane_isolation":{"control":{"bad":1}}}"#,
        ),
    ] {
        assert!(parse(toml).is_err(), "{toml}");
        assert!(serde_json::from_str::<C>(json).is_err(), "{json}");
        check(toml, false)?;
    }
    check("drain_timeout_seconds=1", false)?;
    Ok(round_trip)
}

/// Exercise the same flat keys through the service's TOML, JSON and env paths.
pub fn assert_base_config<C: Default + Serialize + DeserializeOwned>(
    spec: &super::BaseSpec,
    bind: &str,
    drain: u64,
    parse: impl Fn(&str) -> TestResult<C>,
    apply: impl Fn(&mut C, &dyn Fn(&str) -> Option<String>) -> model::Result<()>,
) -> TestResult<()> {
    let defaults = serde_json::to_value(C::default())?;
    assert_eq!(defaults["bind"], bind);
    assert_eq!(defaults["drain_timeout_seconds"], drain);
    assert_eq!(defaults["metrics_bind"], "127.0.0.1:9090");
    assert!(defaults.get("base").is_none());
    assert_eq!(serde_json::to_value(parse("")?)?, defaults);
    assert_eq!(
        serde_json::to_value(serde_json::from_str::<C>("{}")?)?,
        defaults
    );
    for invalid in [r#"{"bind":null}"#, r#"{"drain_timeout_seconds":null}"#] {
        assert!(serde_json::from_str::<C>(invalid).is_err());
    }
    let mut cfg = parse("bind='127.0.0.1:11000'\ndrain_timeout_seconds=80")?;
    let flat = serde_json::to_value(&cfg)?;
    assert_eq!(flat["bind"], "127.0.0.1:11000");
    assert_eq!(flat["drain_timeout_seconds"], 80);
    assert_eq!(
        serde_json::to_value(serde_json::from_value::<C>(flat.clone())?)?,
        flat
    );
    apply(&mut cfg, &|key| match key {
        k if k == spec.bind_env_key => Some("127.0.0.1:12000".into()),
        model::env::DRAIN_TIMEOUT_SECS => Some("90".into()),
        _ => None,
    })?;
    let env = serde_json::to_value(cfg)?;
    assert_eq!(env["bind"], "127.0.0.1:12000");
    assert_eq!(env["drain_timeout_seconds"], 90);
    for (toml, json) in [
        (
            "bind='127.0.0.1:1'\nbind='127.0.0.1:2'",
            r#"{"bind":"127.0.0.1:1","bind":"127.0.0.1:2"}"#,
        ),
        ("drain_timeout_second=5", r#"{"drain_timeout_second":5}"#),
        (
            "base.bind='127.0.0.1:1'",
            r#"{"base":{"bind":"127.0.0.1:1"}}"#,
        ),
        ("bootstrap.extra=1", r#"{"bootstrap":{"extra":1}}"#),
    ] {
        assert!(parse(toml).is_err(), "{toml}");
        assert!(serde_json::from_str::<C>(json).is_err(), "{json}");
    }
    if matches!(
        spec.bind_env_key,
        model::env::NFS_BIND | model::env::CONSOLE_BIND | model::env::ID_VAULT_BIND
    ) {
        assert!(parse("[plane_isolation]").is_err());
        assert!(serde_json::from_str::<C>(r#"{"plane_isolation":null}"#).is_err());
    }
    if matches!(
        spec.bind_env_key,
        model::env::S3_BIND | model::env::REGISTRY_BIND
    ) {
        assert_eq!(defaults["max_active_requests"], 16);
        assert_eq!(
            defaults["request_timeout_seconds"],
            if spec.bind_env_key == model::env::S3_BIND {
                30
            } else {
                60
            }
        );
        let custom =
            parse("max_active_requests=8\nrequest_timeout_seconds=33\nstream_buffer_count=4")?;
        let flat = serde_json::to_value(custom)?;
        assert_eq!(flat["max_active_requests"], 8);
        assert_eq!(flat["request_timeout_seconds"], 33);
        assert_eq!(flat["stream_buffer_count"], 4);
        assert!(
            serde_json::from_str::<C>(r#"{"max_active_requests":1,"max_active_requests":2}"#)
                .is_err()
        );
    } else {
        assert!(parse("stream_buffer_count=4").is_err());
    }
    Ok(())
}
