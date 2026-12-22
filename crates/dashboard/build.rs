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
        generate_dist_assets(
            dist_dir,
            &assets_dir_rel,
            mount,
            &format!("get_{target}_dist_asset"),
            &format!("{target}_dist_assets.rs"),
            rebuild,
        );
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

fn generate_dist_assets(
    dist_dir: &str,
    assets_dir_rel: &str,
    mount: &str,
    fn_name: &str,
    out_file: &str,
    rebuild: bool,
) {
    let assets_dir = Path::new(assets_dir_rel);
    let mut files = Vec::new();
    let entries = fs::read_dir(assets_dir)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", assets_dir.display()));

    for entry in entries {
        let entry = entry.unwrap_or_else(|err| panic!("failed to read dir entry: {err}"));
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.ends_with(".js") || name.ends_with(".css") {
            files.push(name);
        }
    }

    files.sort();

    let mut code = format!(
        "pub(crate) fn {fn_name}(path: &str) -> Option<ConsoleAsset> {{\n    match path {{\n"
    );
    let manifest_prefix = format!("/{dist_dir}/assets/");
    for name in &files {
        watch_output(&format!("{assets_dir_rel}/{name}"), rebuild);
        let content_type = if name.ends_with(".js") {
            "text/javascript; charset=utf-8"
        } else {
            "text/css; charset=utf-8"
        };
        let route = format!("/console/assets/{name}");
        let _ = writeln!(
            code,
            "        {route:?} => Some(ConsoleAsset {{\n            content_type: {content_type:?},\n            bytes: include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), {manifest_prefix:?}, {name:?})),\n        }}),"
        );
    }
    // The template links bundle paths; the page needs URLs that resolve below this mount.
    let template = "ui/not-found.html";
    println!("cargo:rerun-if-changed={template}");
    #[allow(clippy::disallowed_methods)]
    // Cargo build script reading its own checked-in template without model dep.
    let page = fs::read_to_string(template)
        .unwrap_or_else(|err| panic!("cannot read {template}: {err}"))
        .replace("/console/", mount);
    let _ = writeln!(
        code,
        "        \"/console/404\" => Some(ConsoleAsset {{\n            content_type: \"text/html; charset=utf-8\",\n            bytes: {page:?}.as_bytes(),\n        }}),"
    );
    code.push_str("        _ => None,\n    }\n}\n");

    let out_dir = env::var_os("OUT_DIR").unwrap_or_else(|| panic!("OUT_DIR must be set by Cargo"));
    let out_path = Path::new(&out_dir).join(out_file);
    #[allow(clippy::disallowed_methods)]
    // Cargo build script writing generated source into OUT_DIR without model dep.
    fs::write(&out_path, code)
        .unwrap_or_else(|err| panic!("failed to write {}: {err}", out_path.display()));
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
