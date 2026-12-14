use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::SystemTime;

fn newest_input(path: &Path) -> std::io::Result<SystemTime> {
    let meta = path.metadata()?;
    let mut newest = meta.modified()?;
    // Directory timestamps also invalidate the bundle on removal or rename.
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            newest = newest.max(newest_input(&entry?.path())?);
        }
    }
    Ok(newest)
}

fn input_time(input: &str) -> SystemTime {
    println!("cargo:rerun-if-changed=web/{input}");
    newest_input(&Path::new("web").join(input))
        .unwrap_or_else(|err| panic!("cannot inspect web/{input}: {err}"))
}

fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_USER_UI");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_ADMIN_UI");

    let standalone = env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--ensure-dist");
    for (target, feature) in [
        ("user", "CARGO_FEATURE_USER_UI"),
        ("admin", "CARGO_FEATURE_ADMIN_UI"),
    ] {
        if standalone || env::var_os(feature).is_some() {
            ensure_bundle(target, standalone);
        }
    }
}

fn ensure_bundle(target: &str, standalone: bool) {
    let dist_dir = &format!("ui/dist-{target}");
    let npm_script = &format!("build:{target}");
    let dependencies = input_time("package.json").max(input_time("package-lock.json"));
    let newest = dependencies
        .max(input_time("src"))
        .max(input_time("tsconfig.json"))
        .max(input_time("vite.config.ts"))
        .max(input_time(&format!("{target}.html")));
    let assets_dir_rel = format!("{dist_dir}/assets");
    let required_files = [
        format!("{dist_dir}/index.html"),
        format!("{dist_dir}/assets/console.js"),
        format!("{dist_dir}/assets/console.css"),
    ];

    println!("cargo:rerun-if-changed={dist_dir}");
    println!("cargo:rerun-if-changed={assets_dir_rel}");
    for rel in &required_files {
        println!("cargo:rerun-if-changed={rel}");
    }

    let fresh = |path: &str, since: SystemTime| {
        fs::metadata(path).is_ok_and(|m| {
            m.is_file() && m.len() > 0 && m.modified().is_ok_and(|time| time >= since)
        })
    };
    if !required_files.iter().all(|rel| fresh(rel, newest)) {
        if !fresh("web/node_modules/.package-lock.json", dependencies) {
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
        }
        run_npm(dist_dir, &["--prefix", "web", "run", npm_script]);

        for rel in &required_files {
            assert!(
                Path::new(rel).is_file(),
                "missing console asset after Vite build ({npm_script}): {rel}"
            );
        }
    }

    if !standalone {
        generate_dist_assets(
            dist_dir,
            &assets_dir_rel,
            &format!("get_{target}_dist_asset"),
            &format!("{target}_dist_assets.rs"),
        );
    }
}

fn generate_dist_assets(dist_dir: &str, assets_dir_rel: &str, fn_name: &str, out_file: &str) {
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
            println!("cargo:rerun-if-changed={assets_dir_rel}/{name}");
            files.push(name);
        }
    }

    files.sort();

    let mut code = format!(
        "pub(crate) fn {fn_name}(path: &str) -> Option<ConsoleAsset> {{\n    match path {{\n"
    );
    let manifest_prefix = format!("/{dist_dir}/assets/");
    for name in &files {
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
