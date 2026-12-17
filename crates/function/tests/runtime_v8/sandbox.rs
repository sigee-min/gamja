use super::{
    failed,
    support::{
        MockBridge, TEST_SECRET, TEST_TOKEN, default_runtime, request, runtime_for_worker,
        sandboxed, sandboxed_default, value,
    },
};
use function::{
    FunctionError,
    aws::types::LogType,
    ports::{FunctionRuntime, InternalService},
    runtime::{SandboxWorkerSpec, V8FunctionRuntime},
};
use serde_json::json;
use std::{
    path::PathBuf,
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
async fn gradual_heap_exhaustion_and_infinite_loop_release_the_sandbox() {
    let runtime = sandboxed_default();
    let mut req = request(
        r#"exports.handler = () => { const keep = [];
        while (true) keep.push(new Array(10000).fill("retained")); };"#,
    );
    req.memory_mb = 16;
    failed(runtime.invoke(req).await.unwrap(), "Sandbox.OutOfMemory");
    for source in [
        r#"exports.handler = () => { console.log("spinning"); for (;;) {} };"#,
        r#"exports.handler = () => { console.log("spinning"); return new Promise(() => {}); };"#,
    ] {
        let mut req = request(source);
        req.log_type = LogType::Tail;
        req.deadline = Instant::now() + Duration::from_secs(2);
        let started = Instant::now();
        let outcome = runtime.invoke(req).await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(4));
        assert_eq!(outcome.log_tail.as_deref(), Some("spinning\n"));
        failed(outcome, "Sandbox.Timedout");
    }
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

/// Each snippet retains more off-heap memory than the function's 128 MiB.
const OFF_HEAP: &[&str] = &[
    "keep.push(new Uint8Array(512 * 1024 * 1024));",
    "for (;;) keep.push(new ArrayBuffer(16 * 1024 * 1024));",
    "for (;;) keep.push(new Uint8Array(16 * 1024 * 1024).fill(1));",
    "keep.push(new Float64Array(17 * 1024 * 1024));",
    "keep.push(new Float64Array(new Uint8Array(17 * 1024 * 1024)));",
    "keep.push(new Float64Array({length: 17 * 1024 * 1024}));",
    "const a = new ArrayBuffer(16 * 1024 * 1024); for (;;) keep.push(a.slice());",
    "keep.push(new ArrayBuffer(1).transfer(512 * 1024 * 1024));",
    "keep.push(new (class extends Uint8Array {})(512 * 1024 * 1024));",
    "keep.push(new (Object.getPrototypeOf(new Uint8Array(1)).constructor)(512 * 1024 * 1024));",
    "keep.push(Reflect.construct(new ArrayBuffer(1).constructor, [512 * 1024 * 1024]));",
    // Without a constructor, species falls back to the engine's own intrinsic.
    "const a = new Uint8Array(16 * 1024 * 1024); a.constructor = undefined; for (;;) keep.push(a.slice());",
    "const a = new Uint8Array(16 * 1024 * 1024); for (;;) keep.push(a.toReversed());",
    "const a = new Uint8Array(16 * 1024 * 1024); for (;;) keep.push(a.with(0, 1));",
    "const s = 'A'.repeat(16 * 1024 * 1024); for (;;) keep.push(Uint8Array.fromBase64(s));",
    "const s = 'A'.repeat(16 * 1024 * 1024); for (;;) keep.push(new TextEncoder().encode(s));",
    // Nested coercions must not all pass the check before any of them allocates.
    "const nest = n => n && keep.push(new Uint8Array({valueOf() { nest(n - 1); return 1; }, \
       get length() { nest(n - 1); return 16 * 1024 * 1024; }})); nest(16);",
];

#[tokio::test]
async fn array_buffer_exhaustion_is_rejected() {
    let runtime = sandboxed_default();
    for source in OFF_HEAP {
        let mut req = request(&format!(
            "exports.handler = () => {{ const keep = globalThis.keep = []; {source} \
             return 'allocated'; }};"
        ));
        req.deadline = Instant::now() + Duration::from_secs(30);
        let outcome = runtime.invoke(req).await.unwrap();
        let (kind, message) = if source.contains("TextEncoder") {
            ("Error", "cannot allocate encoded bytes")
        } else {
            (
                "RangeError",
                "Array buffer allocation exceeds the function memory limit",
            )
        };
        assert!(outcome.function_error.is_some(), "{source}");
        assert_eq!(failed(outcome, kind)["errorMessage"], message, "{source}");
    }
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
async fn guarded_typed_arrays_keep_their_semantics_and_reclaim_garbage() {
    let runtime = default_runtime();
    let mut req = request(
        r#"exports.handler = () => {
          class Sub extends Uint8Array { total() { return this.reduce((a, b) => a + b, 0); } }
          const a = new Uint8Array([3, 1, 2]);
          const buffer = new Uint16Array([1, 2, 3]).buffer;
          let churned = 0;
          // 1 GiB in total, but never more than 16 MiB live.
          for (let i = 0; i < 64; i++) churned += new Uint8Array(16 * 1024 * 1024).length;
          return {
            slice: [...a.slice(-2)], map: [...a.map(x => x * 2)], filter: [...a.filter(x => x > 1)],
            sorted: [...a.toSorted()], reversed: [...a.toReversed()], with: [...a.with(-1, 9)],
            big: String(new BigInt64Array([1n]).with(0, -5n)[0]),
            from: [...Uint8Array.from(new Set([1, 2]), x => x + 1)], of: [...Float32Array.of(1.5)],
            view: [...new Uint16Array(buffer, 2, 1)], sub: [...a.subarray(1)],
            bufferSlice: buffer.slice(2).byteLength, transfer: buffer.transfer(4).byteLength,
            detached: buffer.byteLength, iterable: [...new Uint8Array(new Set([7]))],
            subclass: new Sub([1, 2]).total(), base64: [...Uint8Array.fromBase64("AQI=")],
            names: [a.constructor.name, a.constructor === Uint8Array, a instanceof Uint8Array,
                    a.buffer instanceof ArrayBuffer, Uint8Array.BYTES_PER_ELEMENT, ArrayBuffer.isView(a)],
            empty: [new Uint8Array().length, new ArrayBuffer().byteLength],
            errors: [() => Uint8Array(1), () => new Uint8Array(-1), () => a.map(1)].map(f => {
              try { f(); return null; } catch (e) { return e.name; }
            }), churned,
          };
        };"#,
    );
    req.deadline = Instant::now() + Duration::from_secs(30);
    let outcome = runtime.invoke(req).await.unwrap();
    assert_eq!(outcome.function_error, None, "{}", value(&outcome));
    assert_eq!(
        value(&outcome),
        json!({
            "slice": [1, 2], "map": [6, 2, 4], "filter": [3, 2], "sorted": [1, 2, 3],
            "reversed": [2, 1, 3], "with": [3, 1, 9], "big": "-5", "from": [2, 3], "of": [1.5],
            "view": [2], "sub": [1, 2], "bufferSlice": 4, "transfer": 4, "detached": 0,
            "iterable": [7], "subclass": 3, "base64": [1, 2],
            "names": ["Uint8Array", true, true, true, 1, true], "empty": [0, 0],
            "errors": ["TypeError", "RangeError", "TypeError"], "churned": 1_u64 << 30,
        })
    );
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
async fn startup_failure_reports_bounded_stderr() {
    let runtime = runtime_for_worker(None, test_worker("before-ready-stderr"));
    let Err(FunctionError::Service(detail)) = runtime.invoke(request("")).await else {
        panic!("sandbox startup failure should be a service error");
    };
    assert!(detail.contains("sandbox startup diagnostic"));
    assert!(
        detail.len() < 4200,
        "startup stderr exceeded the diagnostic limit"
    );
}

#[tokio::test]
async fn noisy_worker_with_open_pipes_is_stopped_at_deadline() {
    let runtime = runtime_for_worker(Some(1), test_worker("before-ready-stderr-hang"));
    let mut req = request("");
    req.deadline = Instant::now() + Duration::from_millis(250);
    let result = tokio::time::timeout(Duration::from_secs(3), runtime.invoke(req))
        .await
        .expect("parked worker should terminate promptly")
        .unwrap();
    failed(result, "Sandbox.Timedout");
}

#[tokio::test]
async fn worker_process_inherits_no_environment() {
    let runtime = runtime_for_worker(None, test_worker("environment"));
    let outcome = runtime.invoke(request("")).await.unwrap();
    assert_eq!(outcome.function_error, None, "{}", value(&outcome));
    assert_eq!(value(&outcome), true);
}

#[tokio::test]
async fn broken_workers_are_contained() {
    let start = |spec| runtime_for_worker(Some(1), spec);
    let missing = SandboxWorkerSpec {
        program: PathBuf::from("/nonexistent/worker"),
        args: vec![],
        extra_env: vec![],
        denied_read_paths: Vec::new(),
    };
    // A worker that never starts is a platform fault, and must not consume the only permit.
    for spec in [missing, test_worker("before-ready")] {
        let runtime = start(spec);
        for _ in 0..2 {
            assert!(matches!(
                runtime.invoke(request("")).await,
                Err(FunctionError::Service(_))
            ));
        }
    }
    for mode in ["abort", "close", "invalid-frame"] {
        let runtime = start(test_worker(mode));
        for _ in 0..2 {
            let outcome = runtime.invoke(request("")).await.unwrap();
            failed(outcome, "Sandbox.OutOfMemory");
        }
    }
    let runtime = start(test_worker("before-ready-hang"));
    let mut req = request("");
    req.deadline = Instant::now() + Duration::from_millis(200);
    failed(runtime.invoke(req).await.unwrap(), "Sandbox.Timedout");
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
