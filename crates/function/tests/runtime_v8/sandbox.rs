use super::{
    failed,
    support::{
        MockBridge, TEST_SECRET, TEST_TOKEN, request, runtime_for_worker,
        sandboxed, sandboxed_default, value,
    },
};
use function::{
    aws::types::LogType,
    ports::{FunctionRuntime, InternalService},
    runtime::{SandboxWorkerSpec, V8FunctionRuntime},
};
use serde_json::json;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

async fn assert_healthy(runtime: &V8FunctionRuntime) {
    let outcome = runtime
        .invoke(request("exports.handler = event => event.text;"))
        .await
        .unwrap();
    assert_eq!(outcome.function_error, None, "{}", value(&outcome));
    assert_eq!(value(&outcome), "hello");
}

#[tokio::test]
async fn giant_array_aborts_only_its_own_sandbox() {
    let runtime = sandboxed_default();
    let mut req = request(
        r#"exports.handler = () => {
          console.log("before");
          const a = new Array(1e7).fill(1.5);
          globalThis.b = a.concat(a,a,a,a,a,a,a,a,a,a,a);
          const k = []; for (;;) k.push({});
        };"#,
    );
    req.log_type = LogType::Tail;
    req.deadline = Instant::now() + Duration::from_secs(30);
    let outcome = runtime.invoke(req).await.unwrap();
    // Output up to the crash survives, because the worker streams it.
    assert_eq!(outcome.log_tail.as_deref(), Some("before\n"));
    let output = failed(outcome, "Sandbox.OutOfMemory");
    // This message is the parent's: the worker died without reporting a result.
    assert_eq!(
        output["errorMessage"],
        "Function exceeded memory limit and sandbox exited"
    );
    assert_healthy(&runtime).await;
}

#[tokio::test]
async fn heap_and_array_buffers_share_the_function_memory_budget() {
    let runtime = sandboxed_default();
    let mut req = request(
        r#"exports.handler = () => {
          // Retain 150 MiB of non-Smi numbers in double-element arrays.
          globalThis.keep = Array.from({length: 150}, () => new Array(131072).fill(1.5));
          globalThis.buffer = new Uint8Array(150 * 1024 * 1024);
          return 'allocated';
        };"#,
    );
    req.memory_mb = 256;
    req.deadline = Instant::now() + Duration::from_secs(30);
    let output = failed(runtime.invoke(req).await.unwrap(), "RangeError");
    assert_eq!(
        output["errorMessage"],
        "Array buffer allocation exceeds the function memory limit"
    );
    assert_healthy(&runtime).await;
}


#[tokio::test]
async fn wasm_and_shared_memory_are_unavailable() {
    let runtime = sandboxed_default();
    for source in [
        "new WebAssembly.Memory({ initial: 8192 })",
        "new SharedArrayBuffer(1)",
    ] {
        let source = format!("exports.handler = () => {{ {source}; return 'allocated'; }};");
        let outcome = runtime.invoke(request(&source)).await.unwrap();
        failed(outcome, "ReferenceError");
    }
    let outcome = runtime
        .invoke(request(
            "exports.handler = () => [typeof new ArrayBuffer(1, {maxByteLength: 9}).resize,
               'WebAssembly' in globalThis, 'SharedArrayBuffer' in globalThis];",
        ))
        .await
        .unwrap();
    assert_eq!(value(&outcome), json!(["undefined", false, false]));
}

#[tokio::test]
async fn host_calls_and_environment_cross_the_process_boundary() {
    // The test runner always sets this, standing in for a gateway secret.
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
    let bridge = Arc::new(MockBridge::default());
    let runtime = sandboxed(true, bridge.clone());
    let outcome = runtime
        .invoke(request(
            r#"exports.handler = async () => {
          const blocked = await Promise.all([
            "http://example.com/", "https://127.0.0.1/", "https://169.254.169.254/latest/meta-data/",
          ].map(url => fetch(url).then(() => null, error => error.message)));
          const response = await gamja.fetchInternal("s3", "/bucket/key?x=1", {
            method: "PUT", headers: {"x-sent": "yes"}, body: new Uint8Array([0, 255, 10]),
          });
          const rejected = await Promise.all([["controller", "/"], ["s3", "/a/../b"]].map(
            ([service, path]) => gamja.fetchInternal(service, path).then(() => false, () => true)));
          return {blocked, rejected, status: response.status, header: response.headers.get("x-test"),
                  body: await response.json(), env: process.env};
        };"#,
        ))
        .await
        .unwrap();
    assert_eq!(outcome.function_error, None, "{}", value(&outcome));
    let output = value(&outcome);
    for message in output["blocked"].as_array().unwrap() {
        let message = message.as_str().unwrap();
        assert!(
            !message.is_empty() && !message.contains("sandbox host"),
            "{message}"
        );
    }
    assert_eq!(output["rejected"], json!([true, true]));
    assert_eq!(output["status"], 201);
    assert_eq!(output["header"], "mock");
    assert_eq!(output["body"], json!({"data":"✓"}));
    assert_eq!(
        output["env"],
        json!({
            "CUSTOM": "configured", "AWS_ACCESS_KEY_ID": "ASIA0000000000000001",
            "AWS_SECRET_ACCESS_KEY": TEST_SECRET, "AWS_SESSION_TOKEN": TEST_TOKEN,
            "AWS_REGION": "us-east-1", "AWS_LAMBDA_FUNCTION_NAME": "my-function",
            "AWS_LAMBDA_FUNCTION_VERSION": "2", "AWS_LAMBDA_FUNCTION_MEMORY_SIZE": "128",
            "_HANDLER": "index.handler",
        })
    );
    let calls = bridge.calls.lock();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].service, InternalService::S3);
    assert_eq!(
        (calls[0].path.as_str(), calls[0].query.as_str()),
        ("/bucket/key", "x=1")
    );
    assert_eq!(calls[0].headers["x-sent"], "yes");
    assert_eq!(calls[0].body.as_ref(), [0, 255, 10]);
    assert_eq!(calls[0].credentials.access_key_id, "ASIA0000000000000001");
}

const TEST_MODE: &str = "GAMJA_SANDBOX_TEST_MODE";

fn test_worker(mode: &str) -> SandboxWorkerSpec {
    let mut worker = super::support::sandbox_worker();
    worker.args = vec![
        "--exact".into(),
        "sandbox::sandbox_test_worker_entry".into(),
        "--nocapture".into(),
    ];
    worker.extra_env = vec![(TEST_MODE.into(), mode.into())];
    worker
}

#[test]
fn sandbox_test_worker_entry() {
    use std::io::Write;
    let Ok(mode) = std::env::var(TEST_MODE) else {
        return;
    };
    match mode.as_str() {
        "before-ready" => return,
        "before-ready-stderr" | "before-ready-stderr-hang" => {
            {
                let mut stderr = std::io::stderr().lock();
                stderr.write_all(b"sandbox startup diagnostic\n").unwrap();
                stderr.write_all(&[b'x'; 128 * 1024]).unwrap();
            }
            if mode.ends_with("-hang") {
                loop {
                    std::thread::park();
                }
            }
            return;
        }
        "before-ready-hang" => loop {
            std::thread::park();
        },
        "environment" => {
            assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_none());
            assert!(std::env::var_os("HOME").is_none());
        }
        _ => {}
    }
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(b"\0gamja-sandbox-worker/1\n").unwrap();
    stdout.flush().unwrap();
    match mode.as_str() {
        "environment" => {
            stdout
                .write_all(b"\x11\0\0\0\x04\0\0\0{\"Finished\":null}true")
                .unwrap();
            stdout.flush().unwrap();
            std::thread::park();
        }
        "abort" => std::process::abort(),
        "invalid-frame" => stdout.write_all(&[b'0'; 80]).unwrap(),
        _ => {}
    }
}

#[tokio::test]
async fn worker_process_inherits_no_environment() {
    let runtime = runtime_for_worker(None, test_worker("environment"));
    let outcome = runtime.invoke(request("")).await.unwrap();
    assert_eq!(outcome.function_error, None, "{}", value(&outcome));
    assert_eq!(value(&outcome), true);
}

#[test]
#[allow(clippy::disallowed_methods)] // Exercise the native filesystem boundary directly.
fn os_boundary_probe_entry() {
    let Ok(address) = std::env::var("GAMJA_PROBE_ADDR") else {
        return;
    };
    let address = address.parse().unwrap();
    let secret = std::env::var_os("GAMJA_PROBE_SECRET").unwrap();
    assert!(std::net::TcpStream::connect_timeout(&address, Duration::from_secs(1)).is_err());
    assert!(std::fs::read(secret).is_err());
}

#[tokio::test]
async fn os_boundary_blocks_native_network_and_secret_reads() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::net::TcpStream::connect(address).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let secret = directory.path().join("gateway-secret");
    model::fs::atomic_write(&secret, b"gateway private key", None).unwrap();
    let mut worker = super::support::sandbox_worker();
    worker.denied_read_paths.push(directory.path().into());
    let mut probe = worker.clone();
    probe.args = vec!["--exact".into(), "sandbox::os_boundary_probe_entry".into()];
    probe.extra_env = vec![
        ("GAMJA_PROBE_ADDR".into(), address.to_string()),
        ("GAMJA_PROBE_SECRET".into(), secret.to_str().unwrap().into()),
    ];
    let output = probe.command().unwrap().output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let runtime = runtime_for_worker(None, worker);
    assert_healthy(&runtime).await;
}
