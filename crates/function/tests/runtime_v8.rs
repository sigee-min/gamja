#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "runtime_v8/bridges.rs"]
mod bridges;
#[path = "runtime_v8/credentials.rs"]
mod credentials;
#[path = "runtime_v8/sandbox.rs"]
mod sandbox;
#[path = "runtime_v8/support.rs"]
mod support;

use bytes::Bytes;
use flate2::{Compression, write::DeflateEncoder};
use function::{
    FunctionError,
    aws::types::LogType,
    ports::{FunctionErrorKind, FunctionRuntime, InvocationOutcome, RuntimePolicyConfig},
    runtime::run_sandbox_worker_stdio,
};
use rawzip::{CompressionMethod, ZipArchiveWriter, path::EntryPath};
use serde_json::json;
use std::{io::Write, sync::Arc, time::Duration};
use support::{MockBridge, SANDBOX_WORKER_ENV, bundle, default_runtime, request, runtime, value};

/// Not a test: `support::sandbox_worker` re-executes this binary to run only this function. It is
/// a no-op in an ordinary test run.
#[test]
fn __sandbox_worker_entry() {
    if std::env::var_os(SANDBOX_WORKER_ENV).is_some() {
        assert_eq!(run_sandbox_worker_stdio(), std::process::ExitCode::SUCCESS);
    }
}

fn failed(outcome: InvocationOutcome, kind: &str) -> serde_json::Value {
    assert_eq!(outcome.function_error, Some(FunctionErrorKind::Unhandled));
    let output = value(&outcome);
    assert_eq!(output["errorType"], kind, "{output}");
    assert!(output["errorMessage"].as_str().is_some());
    output
}

#[tokio::test]
async fn sync_context_environment_and_fresh_globals() {
    let runtime = default_runtime();
    let req = request(
        r#"
        exports.handler = (event, context) => {
          globalThis.counter = (globalThis.counter ?? 0) + 1;
          const {getRemainingTimeInMillis, ...fields} = context;
          const {AWS_REGION, AWS_LAMBDA_FUNCTION_NAME, AWS_LAMBDA_FUNCTION_VERSION,
            AWS_LAMBDA_FUNCTION_MEMORY_SIZE, _HANDLER, CUSTOM} = process.env;
          return {event, fields, remaining: getRemainingTimeInMillis(), counter,
            frozen: Object.isFrozen(process.env), AWS_REGION, AWS_LAMBDA_FUNCTION_NAME,
            AWS_LAMBDA_FUNCTION_VERSION, AWS_LAMBDA_FUNCTION_MEMORY_SIZE, _HANDLER, CUSTOM};
        };
    "#,
    );
    for _ in 0..2 {
        let outcome = runtime.invoke(req.clone()).await.unwrap();
        assert_eq!(outcome.function_error, None);
        assert_eq!(outcome.executed_version, "2");
        let output = value(&outcome);
        assert_eq!(
            output["fields"],
            json!({
                "awsRequestId": req.request_id, "functionName": req.function_name,
                "functionVersion": "2", "invokedFunctionArn": req.function_arn, "memoryLimitInMB": "128",
            })
        );
        assert!((1..=5000).contains(&output["remaining"].as_u64().unwrap()));
        assert_eq!(output["event"], json!({"text":"hello"}));
        assert_eq!(output["counter"], 1);
        assert_eq!(output["frozen"], true);
        assert_eq!(output["AWS_REGION"], "us-east-1");
        assert_eq!(output["AWS_LAMBDA_FUNCTION_NAME"], req.function_name);
        assert_eq!(output["AWS_LAMBDA_FUNCTION_VERSION"], "2");
        assert_eq!(output["AWS_LAMBDA_FUNCTION_MEMORY_SIZE"], "128");
        assert_eq!(output["_HANDLER"], "index.handler");
        assert_eq!(output["CUSTOM"], "configured");
    }
}

#[tokio::test]
async fn nested_async_handler_and_circular_jail() {
    let runtime = default_runtime();
    let mut req = request("");
    req.handler = "src/app.run".into();
    req.code_bytes = bundle(&[
        (
            "src/app.cjs",
            "module.exports.run = async () => { const h = require('./helper'); await Promise.resolve(); return h.run(); };",
        ),
        (
            "src/helper.js",
            r#"
            exports.active = true;
            const linked = require("../shared");
            exports.run = () => {
              const rejected = ["../../shared", "node:fs", "/shared"].map(path => {
                try { require(path); return false; } catch { return true; }
              });
              return {linked, rejected};
            };
        "#,
        ),
        (
            "shared.mjs",
            "module.exports = require('./src/helper').active;",
        ),
    ]);
    let outcome = runtime.invoke(req).await.unwrap();
    assert_eq!(outcome.function_error, None);
    assert_eq!(
        value(&outcome),
        json!({"linked":true,"rejected":[true,true,true]})
    );
}

#[tokio::test]
async fn direct_function_export_returns_undefined_as_null() {
    let runtime = default_runtime();
    let outcome = runtime
        .invoke(request("module.exports = () => undefined;"))
        .await
        .unwrap();
    assert_eq!(outcome.function_error, None);
    assert_eq!(value(&outcome), serde_json::Value::Null);
}

#[tokio::test]
async fn standard_web_utilities() {
    let runtime = default_runtime();
    let outcome = runtime
        .invoke(request(
            r#"
        exports.handler = () => {
          const url = new URL("/test?q=a+b", "https://example.com/base");
          const query = url.searchParams.get("q");
          const params = url.searchParams;
          url.search = "?other=x";
          params.delete("other");
          params.set("q", "💡");
          url.pathname = "/new";
          url.hash = "section";
          const encoded = new TextEncoder().encode("hé💡");
          return {decoded: new TextDecoder().decode(encoded), binary: atob(btoa("é")),
                   query, href: url.href, bytes: Array.from(encoded)};
        };
    "#,
        ))
        .await
        .unwrap();
    assert_eq!(outcome.function_error, None);
    assert_eq!(
        value(&outcome),
        json!({
            "decoded":"hé💡", "binary":"é", "query":"a b",
            "href":"https://example.com/new?q=%F0%9F%92%A1#section",
            "bytes":[104,195,169,240,159,146,161],
        })
    );
}

fn write_deflated_entry(
    archive: &mut ZipArchiveWriter<Vec<u8>>,
    name: &str,
    blocks: usize,
    byte: u8,
) {
    let block = [byte; 64 << 10];
    let (mut entry, config) = archive
        .new_file(name)
        .compression_method(CompressionMethod::DEFLATE)
        .start()
        .unwrap();
    let mut writer = config.wrap(DeflateEncoder::new(&mut entry, Compression::fast()));
    for _ in 0..blocks {
        writer.write_all(&block).unwrap();
    }
    let (encoder, descriptor) = writer.finish().unwrap();
    encoder.finish().unwrap();
    entry.finish(descriptor).unwrap();
}

async fn assert_invalid_bundle(
    runtime: &function::runtime::V8FunctionRuntime,
    code: Bytes,
    needle: Option<&str>,
) {
    let mut req = request("");
    req.code_bytes = code;
    let output = failed(runtime.invoke(req).await.unwrap(), "Runtime.InvalidBundle");
    if let Some(needle) = needle {
        assert!(
            output["errorMessage"].as_str().unwrap().contains(needle),
            "{output}"
        );
    }
}

#[tokio::test]
async fn zip_rejects_unsafe_paths_corrupt_crc_and_size_or_entry_bombs() {
    let runtime = default_runtime();
    for path in [
        b"../evil.js".as_slice(),
        b"/evil.js",
        b"dir\\evil.js",
        b"evil\0.js",
    ] {
        let mut archive = ZipArchiveWriter::new(Vec::new());
        let (mut entry, config) = archive.new_file(EntryPath::verbatim(path)).start().unwrap();
        let mut writer = config.wrap(&mut entry);
        writer.write_all(b"module.exports = () => true").unwrap();
        let (_, descriptor) = writer.finish().unwrap();
        entry.finish(descriptor).unwrap();
        assert_invalid_bundle(&runtime, archive.finish().unwrap().into(), None).await;
    }

    // Oversized single entry and forged central-directory size
    for forged in [false, true] {
        let mut archive = ZipArchiveWriter::new(Vec::new());
        write_deflated_entry(&mut archive, "index.js", 513, b'x');
        let mut code = archive.finish().unwrap();
        assert!(code.len() < 1 << 20);
        if forged {
            let parsed = rawzip::ZipArchive::from_slice(&code).unwrap();
            let offset = parsed
                .entries()
                .next_entry()
                .unwrap()
                .unwrap()
                .central_directory_offset() as usize;
            code[offset + 24..offset + 28].copy_from_slice(&1_u32.to_le_bytes());
        }
        assert_invalid_bundle(&runtime, code.into(), None).await;
    }

    // Corrupt CRC
    let mut code = request("exports.handler = () => 10;").code_bytes.to_vec();
    let parsed = rawzip::ZipArchive::from_slice(&code).unwrap();
    let header = parsed.entries().next_entry().unwrap().unwrap();
    let offset = parsed
        .get_entry(header.wayfinder())
        .unwrap()
        .compressed_data_range()
        .0 as usize;
    code[offset] ^= 1;
    assert_invalid_bundle(&runtime, Bytes::from(code), None).await;

    // Excess entries
    let mut archive = ZipArchiveWriter::new(Vec::new());
    for i in 0..4097 {
        archive.new_dir(format!("d{i}/").as_str()).create().unwrap();
    }
    assert_invalid_bundle(
        &runtime,
        archive.finish().unwrap().into(),
        Some("too many entries"),
    )
    .await;

    // Aggregate uncompressed size across individually bounded entries
    let mut archive = ZipArchiveWriter::new(Vec::new());
    for index in 0..5 {
        write_deflated_entry(
            &mut archive,
            &format!("entry-{index}.bin"),
            if index == 4 { 1 } else { 512 },
            0,
        );
    }
    assert_invalid_bundle(
        &runtime,
        archive.finish().unwrap().into(),
        Some("uncompressed size limit exceeded"),
    )
    .await;
}

#[tokio::test]
async fn console_capture_and_tail_bound() {
    let runtime = default_runtime();
    let mut req = request(
        r#"exports.handler = () => {
        console.log("old");
        console.info("a".repeat(80000));
        console.log("message", {value: 7});
        console.error("error");
    };"#,
    );
    req.log_type = LogType::Tail;
    let outcome = runtime.invoke(req.clone()).await.unwrap();
    assert_eq!(outcome.function_error, None);
    let tail = outcome.log_tail.unwrap();
    assert!(tail.ends_with("message {\"value\":7}\nerror\n"));
    assert!(tail.len() <= 64 << 10);
    assert!(!tail.contains("old"));
    req.log_type = LogType::None;
    let outcome = runtime.invoke(req).await.unwrap();
    assert_eq!(outcome.function_error, None);
    assert!(outcome.log_tail.is_none());
}

#[tokio::test]
async fn thrown_error_and_missing_export_are_function_errors() {
    let runtime = default_runtime();
    let mut req = request(
        r#"exports.handler = () => { console.error("before throw"); throw new TypeError("broken"); };"#,
    );
    req.log_type = LogType::Tail;
    let outcome = runtime.invoke(req).await.unwrap();
    assert_eq!(outcome.log_tail.as_deref(), Some("before throw\n"));
    assert_eq!(failed(outcome, "TypeError")["errorMessage"], "broken");
    let outcome = runtime
        .invoke(request("exports.other = () => 1;"))
        .await
        .unwrap();
    assert!(
        failed(outcome, "Error")["errorMessage"]
            .as_str()
            .unwrap()
            .contains("Handler export")
    );
}

#[tokio::test]
async fn saturation_fails_immediately_while_first_invocation_is_active() {
    let bridge = Arc::new(MockBridge {
        gate: Some(tokio::sync::Notify::new()),
        ..MockBridge::default()
    });
    let runtime = Arc::new(runtime(
        RuntimePolicyConfig {
            max_isolates: 1,
            ..RuntimePolicyConfig::default()
        },
        bridge.clone(),
    ));
    let first = {
        let runtime = runtime.clone();
        tokio::spawn(async move {
            runtime.invoke(request(r#"exports.handler = async () => (await gamja.fetchInternal("s3", "/ready")).ok;"#)).await
        })
    };
    tokio::time::timeout(Duration::from_secs(3), bridge.received.notified())
        .await
        .unwrap();
    assert!(matches!(
        runtime.invoke(request("exports.handler = () => 1;")).await,
        Err(FunctionError::TooManyRequests(_))
    ));
    bridge.gate.as_ref().unwrap().notify_one();
    assert_eq!(value(&first.await.unwrap().unwrap()), true);
}
