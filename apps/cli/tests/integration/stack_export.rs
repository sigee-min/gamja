use super::mock_http;
use serde_json::{Value, json};
use std::{fs, process::Command};

const SHOP: &str = include_str!("../../../../crates/stack/tests/fixtures/shop.toml");
const CRD: &str =
    include_str!("../../../../tools/deploy/helm/charts/operator/templates/crds/gamjastacks.yaml");
const PREVIEW_CRD: &str =
    include_str!("../../../../tools/deploy/helm/charts/operator/templates/crds/gamjapreviews.yaml");
const SECRET: &str = "example-only-secret-value";

#[test]
fn content_addressed_export_matches_the_operator_crd() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("functions/ingest");
    fs::create_dir_all(&path).unwrap();
    let code = b"export const handler = () => 42;";
    fs::write(path.join("index.js"), code).unwrap();
    let file = dir.path().join("shop.toml");
    fs::write(&file, SHOP).unwrap();
    let package = stack::package::pack([("index.js", code.as_slice())]).unwrap();
    let key = format!("gamja/functions/{}.zip", package.sha256);
    let object = format!("/packages/{key}");
    let mut methods = ["HEAD", "PUT", "HEAD"].into_iter();
    let (addr, requests) = mock_http(3, move |raw, body| {
        let method = methods.next().unwrap();
        assert!(raw.starts_with(&format!("{method} {object} HTTP/1.1")));
        assert!(raw.contains("/s3/aws4_request"));
        if method == "PUT" {
            assert_eq!(body, String::from_utf8_lossy(&package.bytes));
        }
        (
            if methods.len() == 2 { 404 } else { 200 },
            "application/octet-stream",
            String::new(),
        )
    });
    let emit = || {
        let out = Command::new(env!("CARGO_BIN_EXE_gamja"))
            .env_clear()
            .env("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE123456789")
            .env("AWS_SECRET_ACCESS_KEY", SECRET)
            .env("GAMJA_ENDPOINT", format!("http://{addr}"))
            .args([
                "stack",
                "export",
                "--format",
                "k8s",
                "--name",
                "orders",
                "--k8s-namespace",
                "shop",
                "--role-arn",
                "arn:gamja:iam::acme:role/Stack",
                "--package-bucket",
                "packages",
                "-f",
            ])
            .arg(&file)
            .output()
            .unwrap();
        assert!(!String::from_utf8_lossy(&out.stderr).contains(SECRET));
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };
    let first = emit();
    assert_eq!(first, emit());
    requests.join().unwrap();
    let doc: Value = serde_yaml_ng::from_slice(&first).unwrap();
    let crd: Value = serde_yaml_ng::from_str(
        &CRD.lines()
            .filter(|line| !line.starts_with("{{"))
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();
    let version = &crd["spec"]["versions"][0];
    assert_eq!(
        doc["apiVersion"],
        format!(
            "{}/{}",
            crd["spec"]["group"].as_str().unwrap(),
            version["name"].as_str().unwrap()
        )
    );
    assert_eq!(doc["kind"], crd["spec"]["names"]["kind"]);
    assert_eq!(doc["metadata"], json!({"name":"orders","namespace":"shop"}));
    assert_eq!(doc["spec"]["roleArn"], "arn:gamja:iam::acme:role/Stack");
    assert_eq!(
        doc["spec"]["functions"]["ingest"]["code"],
        json!({"bucket":"packages","key":key})
    );
    jsonschema::validate(&version["schema"]["openAPIV3Schema"], &doc).unwrap();
}

#[test]
fn refuse_unconfirmed_writes_and_reject_plaintext_without_echoing_it() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("gamja.toml");
    fs::write(&file, SHOP).unwrap();
    let reject = |line: &str, reason: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_gamja"))
            .env_clear()
            .current_dir(dir.path())
            .env("GAMJA_ENDPOINT", "http://127.0.0.1:1")
            .args(line.split_whitespace())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        let logs = String::from_utf8(out.stderr).unwrap();
        assert!(!logs.contains(SECRET));
        assert!(logs.contains(reason), "{line} {logs}");
    };
    reject("stack export --format k8s", "--package-bucket");
    reject("stack apply --take-over", "--yes");
    reject("stack destroy", "--yes");
    reject("deploy", "--yes");
    reject("stack plan --target preview", "unsupported");
    fs::write(
        file,
        format!("{SHOP}\n[functions.ingest.env]\nAPI_KEY='{SECRET}'"),
    )
    .unwrap();
    for line in [
        "stack plan --format json",
        "stack apply --yes",
        "deploy --yes",
    ] {
        reject(line, "PlaintextSecret");
    }
}

// Regenerate with UPDATE_STACK_REFERENCE=1 cargo test -p gamja --test integration stack_reference
#[test]
fn stack_reference_tracks_the_spec_schema() {
    use std::fmt::Write;
    let path = "../website/content/docs/stack.mdx";
    let docs = fs::read_to_string(path).unwrap();
    let (intro, tail) = docs.split_once("{/* begin stack schema */}").unwrap();
    let (_, end) = tail.split_once("{/* end stack schema */}").unwrap();
    let schema = stack::spec::json_schema();
    let mut table = String::from("| Type | Fields |\n| --- | --- |\n");
    let defs = schema["$defs"].as_object().unwrap();
    for (name, def) in
        std::iter::once(("StackSpec", &schema)).chain(defs.iter().map(|(k, v)| (k.as_str(), v)))
    {
        let mut fields = Vec::new();
        let description = def["description"]
            .as_str()
            .unwrap_or_default()
            .replace('\n', " ")
            .replace("; ", ", and ");
        if let Some(props) = def["properties"].as_object() {
            for (key, prop) in props {
                let mark = if def["required"]
                    .as_array()
                    .is_some_and(|keys| keys.iter().any(|k| k == key))
                {
                    "*"
                } else {
                    ""
                };
                let mut field = format!("`{key}{mark}`");
                if let Some(description) = prop["description"].as_str() {
                    write!(field, " {}", description.replace('\n', " ")).unwrap();
                }
                fields.push(field);
            }
        }
        if !fields.is_empty() || !description.is_empty() {
            let text = format!("{description} {}", fields.join(", "));
            writeln!(table, "| `{name}` | {} |", text.trim()).unwrap();
        }
    }
    let generated =
        format!("{intro}{{/* begin stack schema */}}\n\n{table}\n{{/* end stack schema */}}{end}");
    if std::env::var("UPDATE_STACK_REFERENCE").as_deref() == Ok("1") {
        fs::write(path, &generated).unwrap();
    } else {
        assert_eq!(docs, generated);
    }
}

#[test]
fn deploy_uploads_to_code_bucket_before_signed_main_apply() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("index.js"), "handler").unwrap();
    fs::write(
        dir.path().join("gamja.toml"),
        r#"apiVersion="stack.gamja.io/v1alpha1"
name="app"
codeBucket="app-code"
[functions.handler]
runtime="js"
handler="index.handler"
code={path="index.js"}
"#,
    )
    .unwrap();
    let mut step = 0;
    let (addr, server) = mock_http(3, move |raw, _| {
        step += 1;
        let (start, status) = match step {
            1 => ("HEAD /app-code/gamja/functions/", 404),
            2 => ("PUT /app-code/gamja/functions/", 200),
            _ => ("POST /stack/v1/", 403),
        };
        assert!(raw.starts_with(start));
        if step == 3 {
            assert!(raw.contains("/stack/aws4_request"));
            assert!(raw.contains("\"target\":\"main\""));
        }
        (status, "application/octet-stream", String::new())
    });
    let out = Command::new(env!("CARGO_BIN_EXE_gamja"))
        .current_dir(dir.path())
        .env_clear()
        .env("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE123456789")
        .env("AWS_SECRET_ACCESS_KEY", SECRET)
        .env("GAMJA_ENDPOINT", format!("http://{addr}"))
        .args(["deploy", "--yes"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("AccessDenied"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    server.join().unwrap();
}

#[test]
fn preview_export_matches_crd_and_check_detects_staleness() {
    let dir = tempfile::tempdir().unwrap();
    let fn_dir = dir.path().join("functions/ingest");
    fs::create_dir_all(&fn_dir).unwrap();
    let code = b"export const handler = () => 'preview';";
    fs::write(fn_dir.join("index.js"), code).unwrap();
    let preview_toml = r#"apiVersion = "stack.gamja.io/v1alpha1"
name = "shop"

[tables.items]
partitionKey = { name = "pk", type = "S" }

[iam.policies]
app-read = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:GetItem","dynamodb:PutItem"],"Resource":["ref:table.items"]}]}'

[iam.roles.app]
policies = ["app-read"]
trust = { document = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Gamja":"acme"},"Action":"sts:AssumeRole"}]}' }

[functions.ingest]
runtime = "js"
handler = "index.handler"
code = { path = "functions/ingest" }
role = "app"

[outputs]
appRole = "app"
"#;
    let file = dir.path().join("gamja.toml");
    fs::write(&file, preview_toml).unwrap();

    let package = stack::package::pack([("index.js", code.as_slice())]).unwrap();
    let key = format!("gamja/functions/{}.zip", package.sha256);
    let object = format!("/packages/{key}");
    let mut step = 0usize;
    let (addr, requests) = mock_http(2, move |raw, _| {
        step += 1;
        let method = if step == 1 { "HEAD" } else { "PUT" };
        assert!(raw.starts_with(&format!("{method} {object} HTTP/1.1")));
        (
            if step == 1 { 404 } else { 200 },
            "application/octet-stream",
            String::new(),
        )
    });

    let base_args = [
        "stack",
        "export",
        "--format",
        "k8s",
        "--kind",
        "preview",
        "--name",
        "pr-42",
        "--k8s-namespace",
        "preview-42",
        "--role-arn",
        "arn:gamja:iam::acme:role/Stack",
        "--package-bucket",
        "packages",
        "--base",
        "shop",
        "--branch",
        "pr-42",
        "--app-service-account",
        "shop-app",
        "--ttl",
        "72h",
        "-f",
    ];
    let exported = Command::new(env!("CARGO_BIN_EXE_gamja"))
        .env_clear()
        .env("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE123456789")
        .env("AWS_SECRET_ACCESS_KEY", SECRET)
        .env("GAMJA_ENDPOINT", format!("http://{addr}"))
        .args(base_args)
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        exported.status.success(),
        "{}",
        String::from_utf8_lossy(&exported.stderr)
    );
    requests.join().unwrap();

    let doc: Value = serde_yaml_ng::from_slice(&exported.stdout).unwrap();
    let crd: Value = serde_yaml_ng::from_str(
        &PREVIEW_CRD
            .lines()
            .filter(|line| !line.starts_with("{{"))
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();
    let version = &crd["spec"]["versions"][0];
    assert_eq!(doc["apiVersion"], "stack.gamja.io/v1alpha1");
    assert_eq!(doc["kind"], "GamjaPreview");
    assert_eq!(
        doc["metadata"],
        json!({"name": "pr-42", "namespace": "preview-42"})
    );
    assert_eq!(doc["spec"]["base"], "shop");
    assert_eq!(doc["spec"]["branch"], "pr-42");
    assert_eq!(doc["spec"]["appServiceAccount"], "shop-app");
    assert_eq!(doc["spec"]["ttl"], "72h");
    assert_eq!(
        doc["spec"]["stack"]["roleArn"],
        "arn:gamja:iam::acme:role/Stack"
    );
    assert_eq!(
        doc["spec"]["stack"]["functions"]["ingest"]["code"],
        json!({"bucket": "packages", "key": key})
    );
    jsonschema::validate(&version["schema"]["openAPIV3Schema"], &doc).unwrap();

    // --check passes offline (no credentials or endpoint) when the file is fresh.
    let manifest = dir.path().join("preview.yaml");
    fs::write(&manifest, &exported.stdout).unwrap();
    let fresh = Command::new(env!("CARGO_BIN_EXE_gamja"))
        .env_clear()
        .args(base_args)
        .arg(&file)
        .arg("--check")
        .arg(&manifest)
        .output()
        .unwrap();
    assert!(
        fresh.status.success(),
        "fresh --check failed: {}",
        String::from_utf8_lossy(&fresh.stderr)
    );
    assert!(fresh.stdout.is_empty());

    // Editing the exported file makes --check exit 1.
    let mut drifted = exported.stdout.clone();
    drifted.extend_from_slice(b"# stale\n");
    fs::write(&manifest, &drifted).unwrap();
    let stale_manifest = Command::new(env!("CARGO_BIN_EXE_gamja"))
        .env_clear()
        .args(base_args)
        .arg(&file)
        .arg("--check")
        .arg(&manifest)
        .output()
        .unwrap();
    assert_eq!(stale_manifest.status.code(), Some(1));
    assert!(stale_manifest.stdout.is_empty());

    // Restoring manifest and changing gamja.toml also makes --check exit 1.
    fs::write(&manifest, &exported.stdout).unwrap();
    fs::write(
        fn_dir.join("index.js"),
        b"export const handler = () => 'v2';",
    )
    .unwrap();
    let stale_code = Command::new(env!("CARGO_BIN_EXE_gamja"))
        .env_clear()
        .args(base_args)
        .arg(&file)
        .arg("--check")
        .arg(&manifest)
        .output()
        .unwrap();
    assert_eq!(stale_code.status.code(), Some(1));

    // Missing check file exits 1.
    let missing = Command::new(env!("CARGO_BIN_EXE_gamja"))
        .env_clear()
        .args(base_args)
        .arg(&file)
        .arg("--check")
        .arg(dir.path().join("does-not-exist.yaml"))
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(1));

    // Preview-only flags are rejected for --kind stack.
    let bad_kind = Command::new(env!("CARGO_BIN_EXE_gamja"))
        .env_clear()
        .args([
            "stack", "export", "--format", "k8s", "--branch", "pr-42", "-f",
        ])
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(bad_kind.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bad_kind.stderr).contains("--kind preview"),
        "{}",
        String::from_utf8_lossy(&bad_kind.stderr)
    );
}
