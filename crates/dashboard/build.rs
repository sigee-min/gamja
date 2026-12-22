use std::env;
use std::fmt::Write as _;
use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{self, Read};
use std::path::Path;
use std::process::Command;

// Hash relative names as well as bytes so a move or deletion invalidates the
// bundle. This local cache key does not require a stable cross-toolchain format.
fn fingerprint(path: &Path, hash: &mut DefaultHasher) -> io::Result<()> {
    path.hash(hash);
    if path.is_dir() {
        let mut entries = fs::read_dir(path)?.collect::<io::Result<Vec<_>>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            fingerprint(&entry.path(), hash)?;
        }
    } else {
        let mut file = fs::File::open(path)?;
        let mut buffer = [0; 16 * 1024];
        let mut remaining = file.metadata()?.len();
        remaining.hash(hash);
        while remaining != 0 {
            let n = remaining.min(buffer.len() as u64) as usize;
            file.read_exact(&mut buffer[..n])?;
            hash.write(&buffer[..n]);
            remaining -= n as u64;
        }
    }
    Ok(())
}

fn inputs(hash: &mut DefaultHasher, files: &[&str]) -> String {
    for file in files {
        println!("cargo:rerun-if-changed=web/{file}");
        fingerprint(&Path::new("web").join(file), hash)
            .unwrap_or_else(|err| panic!("cannot inspect web/{file}: {err}"));
    }
    format!("{:016x}", hash.finish())
}

fn matches_stamp(path: &str, key: &str) -> bool {
    fs::File::open(path).is_ok_and(|mut file| {
        let mut stamp = [0; 16];
        file.read_exact(&mut stamp).is_ok() && stamp == key.as_bytes()
    })
}

fn stamp(path: &str, key: &str) {
    use io::Write;
    fs::File::create(path)
        .and_then(|mut file| file.write_all(key.as_bytes()))
        .unwrap_or_else(|err| panic!("cannot write {path}: {err}"));
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Cargo,
    Ensure,
    Verified,
    Restored,
}

fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_USER_UI");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_ADMIN_UI");

    let mode = match env::args().nth(1).as_deref() {
        Some("--ensure-dist") => Mode::Ensure,
        Some("--stamp-dist") => Mode::Verified,
        Some("--stamp-restored") => Mode::Restored,
        _ => Mode::Cargo,
    };
    let user = mode != Mode::Cargo || env::var_os("CARGO_FEATURE_USER_UI").is_some();
    let admin = mode != Mode::Cargo || env::var_os("CARGO_FEATURE_ADMIN_UI").is_some();
    if !user && !admin {
        return;
    }
    let mut shared = DefaultHasher::new();
    let dependencies = inputs(&mut shared, &["package.json", "package-lock.json"]);
    if mode == Mode::Verified {
        stamp("web/node_modules/.gamja-inputs", &dependencies);
    }
    inputs(&mut shared, &["src", "tsconfig.json", "vite.config.ts"]);
    for (target, mount, enabled) in [
        ("user", "/console/user/", user),
        ("admin", "/console/", admin),
    ] {
        if enabled {
            let key = inputs(&mut shared.clone(), &[&format!("{target}.html")]);
            ensure_bundle(target, mount, mode, &dependencies, &key);
        }
    }
}

fn ensure_bundle(target: &str, mount: &str, mode: Mode, dependencies: &str, key: &str) {
    let dist_dir = &format!("ui/dist-{target}");
    let npm_script = &format!("build:{target}");
    let assets_dir_rel = format!("{dist_dir}/assets");
    let required_files = [
        format!("{dist_dir}/index.html"),
        format!("{dist_dir}/assets/console.js"),
        format!("{dist_dir}/assets/console.css"),
    ];

    // Include split chunks in the fingerprint so deleting a lazy-loaded
    // asset invalidates an otherwise complete bundle.
    let bundle_key = || {
        let mut hash = DefaultHasher::new();
        key.hash(&mut hash);
        fingerprint(Path::new(&assets_dir_rel), &mut hash)
            .unwrap_or_else(|err| panic!("cannot inspect {assets_dir_rel}: {err}"));
        format!("{:016x}", hash.finish())
    };
    let bundle = format!("{dist_dir}/.gamja-inputs");
    let complete = || {
        required_files
            .iter()
            .all(|path| fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() > 0))
    };
    // The Console Dockerfiles copy only Cargo files, apps and crates into
    // the Rust stage. Its Vite stage is already keyed by COPY of the web tree.
    let prebuilt = mode == Mode::Cargo
        && !Path::new(&bundle).exists()
        && Path::new("../../Cargo.toml").is_file()
        && !Path::new("../../tools").exists();
    // Only an exact CI cache hit may initialize a legacy unstamped dist.
    // Never bless a mismatched stamp or claim node_modules was restored.
    if mode == Mode::Restored && Path::new(&bundle).exists() {
        return;
    }
    let ready = complete();
    let verified = matches!(mode, Mode::Verified | Mode::Restored) || (ready && prebuilt);
    let rebuild = !verified && (!ready || !matches_stamp(&bundle, &bundle_key()));
    if rebuild {
        let install = "web/node_modules/.gamja-inputs";
        if !matches_stamp(install, dependencies) {
            run_npm(
                dist_dir,
                &[
                    "--prefix",
                    "web",
                    "ci",
                    "--prefer-offline",
                    "--no-audit",
                    "--no-fund",
                ],
            );
            stamp(install, dependencies);
        }
        run_npm(dist_dir, &["--prefix", "web", "run", npm_script]);
    }
    if verified || rebuild {
        assert!(complete(), "missing Console assets after {npm_script}");
        stamp(&bundle, &bundle_key());
    }

    if mode == Mode::Cargo {
        watch_output(&bundle, verified || rebuild);
        watch_output(&required_files[0], rebuild);
        generate_assets(target, dist_dir, mount, rebuild);
    }
}

// Cargo compares watched paths with the start of this invocation. Give
// files created by this run a known pre-invocation timestamp so the next
// check is fresh. Never touch restored assets or frontend inputs.
fn watch_output(path: &str, generated: bool) {
    if generated {
        let baseline = fs::metadata("build.rs")
            .and_then(|m| m.modified())
            .unwrap_or_else(|err| panic!("cannot read build script timestamp: {err}"));
        fs::File::options()
            .write(true)
            .open(path)
            .and_then(|file| file.set_modified(baseline))
            .unwrap_or_else(|err| panic!("cannot normalize {path}: {err}"));
    }
    println!("cargo:rerun-if-changed={path}");
}

// Cargo compiles this file with the UI features and the encoder. tools/ci compiles it alone to
// inspect or stamp bundles; that build has neither and never generates a table.
#[cfg(any(feature = "user-ui", feature = "admin-ui"))]
fn gzip(bytes: &[u8]) -> Vec<u8> {
    use io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    encoder
        .write_all(bytes)
        .and_then(|()| encoder.finish())
        .unwrap_or_else(|err| panic!("cannot compress an asset: {err}"))
}

#[cfg(not(any(feature = "user-ui", feature = "admin-ui")))]
fn gzip(_: &[u8]) -> Vec<u8> {
    unreachable!("the asset table needs a UI feature")
}

/// Generates `get_{target}_asset`: every static file of one binary with its identity and gzip
/// bytes and one strong entity tag for each.
#[allow(clippy::disallowed_methods)]
// Cargo build script reading its own inputs and writing into OUT_DIR without model dep.
fn generate_assets(target: &str, dist_dir: &str, mount: &str, rebuild: bool) {
    let read =
        |path: &str| fs::read(path).unwrap_or_else(|err| panic!("cannot read {path}: {err}"));
    // The template links bundle paths; the page needs URLs that resolve below this mount.
    let template = "ui/not-found.html";
    println!("cargo:rerun-if-changed={template}");
    let not_found = String::from_utf8(read(template))
        .unwrap_or_else(|err| panic!("cannot read {template}: {err}"))
        .replace("/console/", mount);
    let mut assets = vec![
        (
            "/console/".to_owned(),
            read(&format!("{dist_dir}/index.html")),
        ),
        ("/console/404".to_owned(), not_found.into_bytes()),
    ];
    for name in [
        "favicon.svg",
        "brand/logo.svg",
        "brand/logo-inverse.svg",
        "brand/mark.svg",
        "brand/mark-inverse.svg",
    ] {
        let path = format!("ui/{name}");
        println!("cargo:rerun-if-changed={path}");
        assets.push((format!("/console/assets/{name}"), read(&path)));
    }
    let assets_dir = format!("{dist_dir}/assets");
    let mut files = fs::read_dir(&assets_dir)
        .and_then(|entries| entries.collect::<io::Result<Vec<_>>>())
        .unwrap_or_else(|err| panic!("failed to read {assets_dir}: {err}"));
    files.sort_by_key(|entry| entry.file_name());
    for name in files
        .iter()
        .filter_map(|entry| entry.file_name().into_string().ok())
    {
        if name.ends_with(".js") || name.ends_with(".css") {
            let path = format!("{assets_dir}/{name}");
            watch_output(&path, rebuild);
            assets.push((format!("/console/assets/{name}"), read(&path)));
        }
    }

    let out_dir = env::var_os("OUT_DIR").unwrap_or_else(|| panic!("OUT_DIR must be set by Cargo"));
    let write = |name: &str, bytes: &[u8]| {
        let path = Path::new(&out_dir).join(name);
        fs::write(&path, bytes)
            .unwrap_or_else(|err| panic!("failed to write {}: {err}", path.display()));
    };
    let mut code = format!(
        "/// Embedded static asset of the {target} bundle.\npub fn get_{target}_asset(path: &str) -> Option<ConsoleAsset> {{\n    Some(match path {{\n"
    );
    for (index, (route, bytes)) in assets.iter().enumerate() {
        let content_type = match route.rsplit_once('.') {
            Some((_, "js")) => "text/javascript; charset=utf-8",
            Some((_, "css")) => "text/css; charset=utf-8",
            Some((_, "svg")) => "image/svg+xml",
            _ => "text/html; charset=utf-8",
        };
        // Both files stand beside the generated source, where `include_bytes!` looks for them.
        let representation = |suffix: &str, bytes: &[u8]| {
            let file = format!("{target}_asset_{index}{suffix}");
            write(&file, bytes);
            let mut hash = DefaultHasher::new();
            hash.write(bytes);
            (file, format!("\"{:016x}\"", hash.finish()))
        };
        let (identity, etag) = representation("", bytes);
        let (gzip, gzip_etag) = representation(".gz", &gzip(bytes));
        let _ = writeln!(
            code,
            "        {route:?} => ConsoleAsset {{\n            content_type: {content_type:?},\n            bytes: include_bytes!({identity:?}),\n            etag: {etag:?},\n            gzip: include_bytes!({gzip:?}),\n            gzip_etag: {gzip_etag:?},\n        }},"
        );
    }
    code.push_str("        _ => return None,\n    })\n}\n");
    write(&format!("{target}_assets.rs"), code.as_bytes());
}

fn run_npm(dist_dir: &str, args: &[&str]) {
    let status = Command::new("npm").args(args).status().unwrap_or_else(|err| {
        panic!(
            "crates/dashboard/{dist_dir} assets are missing and failed to invoke `npm {}`: {err}. \
             Install Node.js/npm and run `npm --prefix crates/dashboard/web ci && npm --prefix crates/dashboard/web run build` first.",
            args.join(" ")
        )
    });
    assert!(
        status.success(),
        "crates/dashboard/{dist_dir} build command `npm {}` exited with {status}",
        args.join(" ")
    );
}
