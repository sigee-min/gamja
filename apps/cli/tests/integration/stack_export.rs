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
    let miss_object = object.clone();
    let (addr, requests) = mock_http(2, move |raw, _| {
        step += 1;
        let method = if step == 1 { "HEAD" } else { "PUT" };
        assert!(raw.starts_with(&format!("{method} {miss_object} HTTP/1.1")));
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
    let run = |ep: Option<String>, args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_gamja"));
        cmd.env_clear();
        if let Some(ep) = ep {
            cmd.env("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE123456789")
                .env("AWS_SECRET_ACCESS_KEY", SECRET)
                .env("GAMJA_ENDPOINT", ep);
        }
        cmd.args(args).arg(&file).output().unwrap()
    };
    let exported = run(Some(format!("http://{addr}")), &base_args);
    assert!(
        exported.status.success(),
        "{}",
        String::from_utf8_lossy(&exported.stderr)
    );
    requests.join().unwrap();

    // Cache hit (HEAD 200) skips PUT and produces the exact same manifest.
    let (hit_addr, hit_srv) = mock_http(1, move |raw, _| {
        assert!(raw.starts_with(&format!("HEAD {object} HTTP/1.1")));
        (200, "application/octet-stream", String::new())
    });
    let hit = run(Some(format!("http://{hit_addr}")), &base_args);
    assert!(hit.status.success());
    assert_eq!(hit.stdout, exported.stdout);
    hit_srv.join().unwrap();

    // Transfer failure (HEAD 500) fails without emitting a manifest.
    let (fail_addr, fail_srv) = mock_http(1, |_, _| (500, "text/plain", "boom".into()));
    let fail = run(Some(format!("http://{fail_addr}")), &base_args);
    assert_eq!(fail.status.code(), Some(1));
    assert!(fail.stdout.is_empty());
    assert!(String::from_utf8_lossy(&fail.stderr).contains("500"));
    fail_srv.join().unwrap();

    // Invalid preview (Bad_SA) fails before any client or HEAD/PUT request.
    let bad_args = base_args.map(|a| if a == "shop-app" { "Bad_SA" } else { a });
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let bad_ep = format!("http://{}", listener.local_addr().unwrap());
    for ep in [Some(bad_ep), None] {
        let out = run(ep, &bad_args);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("invalid preview (InvalidName)"), "{stderr}");
    }
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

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

#[test]
fn package_golden_determinism_boundaries_and_read_failures() {
    use stack::package::{pack, pack_readers};
    use std::{io::ErrorKind as K, net::TcpListener};
    let dir = tempfile::tempdir().unwrap();
    let fdir = dir.path().join("fn");
    let toml = "apiVersion=\"stack.gamja.io/v1alpha1\"\nname=\"app\"\ncodeBucket=\"b\"\n[functions.h]\nruntime=\"js\"\nhandler=\"i.h\"\ncode={path=\"fn\"}\n";
    fs::write(dir.path().join("gamja.toml"), toml).unwrap();
    let cli = |ep: String, line: &str| {
        Command::new(env!("CARGO_BIN_EXE_gamja"))
            .current_dir(dir.path())
            .env_clear()
            .env("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE123456789")
            .env("AWS_SECRET_ACCESS_KEY", SECRET)
            .env("GAMJA_ENDPOINT", ep)
            .args(line.split_whitespace())
            .output()
            .unwrap()
    };
    let put = |pkg: stack::package::Package| {
        let key = format!("/b/gamja/functions/{}.zip", pkg.sha256);
        let (exp, mut n) = (pkg.bytes, 0);
        let (addr, srv) = mock_http(2, move |raw, body| {
            n += 1;
            let (m, st) = if n == 1 { ("HEAD", 404) } else { ("PUT", 200) };
            assert!(raw.starts_with(&format!("{m} {key} HTTP/1.1")));
            assert!(n == 1 || body == String::from_utf8_lossy(&exp));
            (st, "application/octet-stream", String::new())
        });
        let args = "stack export --format k8s --package-bucket b -f gamja.toml";
        assert!(cli(format!("http://{addr}"), args).status.success());
        srv.join().unwrap();
    };
    let deny = || {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let out = cli(
            format!("http://{}", l.local_addr().unwrap()),
            "deploy --yes",
        );
        assert!(out.status.code() == Some(1) && l.accept().err().unwrap().kind() == K::WouldBlock);
    };
    let clr = || {
        let _ = fs::remove_dir_all(&fdir);
        fs::create_dir_all(&fdir).unwrap();
    };
    let sp = |n, l| fs::File::create(fdir.join(n)).unwrap().set_len(l).unwrap();
    clr();
    fs::create_dir_all(fdir.join("a")).unwrap();
    let s = [("z.js", &b"z"[..]), ("empty", b""), ("a/i.js", b"a")];
    for (p, c) in s {
        fs::write(fdir.join(p), c).unwrap();
    }
    put(pack([s[2], s[0], s[1]]).unwrap());
    clr();
    let big = vec![b'x'; 32 << 20];
    fs::write(fdir.join("a"), &big).unwrap();
    put(pack([("a", big.as_slice())]).unwrap());
    sp("a", (32 << 20) + 1);
    deny();
    sp("a", 32 << 20);
    sp("b", (18 << 20) - 227);
    deny(); // 50 MiB + 1 incl. 228B overhead
    clr();
    let names: Vec<String> = (0..4096).map(|i| format!("f{i:04}")).collect();
    for n in &names {
        fs::write(fdir.join(n), b"").unwrap();
    }
    put(pack(names.iter().map(|n| (n.as_str(), &[][..]))).unwrap());
    fs::write(fdir.join("f4096"), b"").unwrap();
    deny();
    let re = [("z", &b"z"[..]), ("a", b"")];
    let got = pack_readers(
        re.into_iter()
            .map(|(n, d)| (n, d.len() as u64, move || Ok(d))),
    );
    assert_eq!(got.unwrap().bytes, pack([re[1], re[0]]).unwrap().bytes);
    for (len, d, w) in [
        (4, Ok(&b"hi"[..]), K::UnexpectedEof),
        (2, Ok(&b"hi!"[..]), K::InvalidData),
        (1, Err(K::BrokenPipe), K::BrokenPipe),
    ] {
        let e = pack_readers([("a", len, || d.map_err(Into::into))]).err();
        assert_eq!(e.unwrap().kind(), w);
    }
    #[cfg(unix)]
    {
        clr();
        std::os::unix::fs::symlink("/etc/hosts", fdir.join("link")).unwrap();
        deny();
        fs::remove_file(fdir.join("link")).unwrap();
        let fifo = Command::new("mkfifo").arg(fdir.join("pipe")).status();
        assert!(fifo.unwrap().success());
        deny();
    }
}
