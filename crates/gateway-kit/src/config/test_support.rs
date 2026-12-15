//! Shared contract checks for gateways flattening only their base settings.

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
