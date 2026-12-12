#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::{
    io::Write,
    process::{Command, Output},
};

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gamja-gw-function"));
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GAMJA_") {
            command.env_remove(key);
        }
    }
    command.arg("check-config");
    command
}

fn assert_valid(output: Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("valid"));
}

fn check_toml(sqs: &str, table: &str) -> Output {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    write!(
        file,
        r#"
bind = "0.0.0.0:8087"
metrics_bind = "0.0.0.0:9090"
region = "us-east-1"
max_connections = 64
max_active_requests = 32
max_blocking_workers = 16
max_body_bytes = 73400320
max_payload_bytes = 6291456
request_timeout_seconds = 65
drain_timeout_seconds = 70

[runtime]
max_isolates = 4
max_memory_mb = 256
max_timeout_seconds = 60
code_cache_bytes = 67108864

[egress]
enabled = true
connect_timeout_seconds = 5
request_timeout_seconds = 30
max_response_bytes = 4194304

[internal_gateways]
s3_endpoint = "http://gamja-gw-s3:9000"
sqs_endpoint = "{sqs}"
table_endpoint = "{table}"

[auth]
public_origin = "https://localhost"
allow_insecure_loopback = false
trusted_proxy_ips = []
trusted_proxy_cidrs = []

[authz]
security_max_staleness_secs = 120

[bootstrap]
controller_seeds = ["https://gamja-controller:7443"]
pki_dir = "/run/gamja/pki"
node_id = "gamja-gw-function"
"#,
    )
    .unwrap();
    cli().arg(file.path()).output().unwrap()
}

fn check_env(sqs: &str, table: &str) -> Output {
    let mut command = cli();
    command.envs([
        ("GAMJA_NODE_ID", "gamja-gw-function-1"),
        ("GAMJA_FUNCTION_BIND", "0.0.0.0:8087"),
        ("GAMJA_METRICS_BIND", "0.0.0.0:9090"),
        ("GAMJA_FUNCTION_REGION", "us-east-1"),
        ("GAMJA_PUBLIC_ORIGIN", "https://localhost"),
        ("GAMJA_FUNCTION_MAX_CONNECTIONS", "64"),
        ("GAMJA_FUNCTION_S3_ENDPOINT", "http://gamja-gw-s3:9000"),
        ("GAMJA_FUNCTION_SQS_ENDPOINT", sqs),
        ("GAMJA_FUNCTION_TABLE_ENDPOINT", table),
        ("GAMJA_CONTROLLER", "https://gamja-controller:7443"),
        ("GAMJA_JOIN_TOKEN", ""),
        ("GAMJA_PKI_DIR", "/run/gamja/pki"),
        ("GAMJA_DRAIN_TIMEOUT_SECS", "70"),
        ("GAMJA_SECURITY_MAX_STALENESS_SECS", "120"),
        ("GAMJA_AUTHZ_BOOTSTRAP_FILE", ""),
    ]);
    command.output().unwrap()
}

#[test]
fn cluster_endpoint_policy_for_toml_and_env() {
    for check in [check_toml, check_env] {
        // Both fixtures keep the S3 HTTP origin on a remote host.
        assert_valid(check(
            "https://gamja-gw-sqs:8085",
            "https://gamja-gw-table:8000",
        ));
        assert_valid(check("http://127.0.0.1:8085", "http://[::1]:8000"));
        for (sqs, table) in [
            ("http://gamja-gw-sqs:8085", "https://gamja-gw-table:8000"),
            ("https://gamja-gw-sqs:8085", "http://gamja-gw-table:8000"),
        ] {
            let output = check(sqs, table);
            assert!(!output.status.success(), "{sqs} {table}");
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(error.contains("loopback-only"), "{error}");
        }
    }
}
