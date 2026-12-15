//! Shared contracts and CI parity.
#![forbid(unsafe_code)]

#[path = "architecture/parity_guards.rs"]
mod parity_guards;

use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;

const STORAGE_CORE_NO_JSON: &[&str] = &[
    "volume",
    "kv",
    "metadata",
    "branch",
    "replication",
    "filesystem",
    "objects",
    "table",
    "rdb",
    "vector",
    "erasure",
];

struct MemberMeta {
    name: String,
    manifest_path: PathBuf,
    normal_deps: Vec<String>,
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap_or_else(|e| panic!("workspace root must resolve: {e}"))
}

fn load_workspace_members(root: &Path) -> BTreeMap<String, MemberMeta> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .current_dir(root)
        .args(["metadata", "--no-deps", "--format-version=1"])
        .output()
        .unwrap_or_else(|e| panic!("failed to execute cargo metadata: {e}"));
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let json: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("cargo metadata stdout must be valid JSON: {e}"));
    let packages = json["packages"]
        .as_array()
        .unwrap_or_else(|| panic!("cargo metadata must include packages array"));

    let mut members = BTreeMap::new();
    for pkg in packages {
        let name = pkg["name"]
            .as_str()
            .unwrap_or_else(|| panic!("package name must be string"))
            .to_owned();
        let manifest_path = PathBuf::from(
            pkg["manifest_path"]
                .as_str()
                .unwrap_or_else(|| panic!("manifest_path must be string")),
        );
        let mut normal_deps = Vec::new();
        for dep in pkg["dependencies"]
            .as_array()
            .unwrap_or_else(|| panic!("dependencies must be array"))
        {
            let dep_name = dep["name"]
                .as_str()
                .unwrap_or_else(|| panic!("dependency name must be string"))
                .to_owned();
            let kind = dep["kind"].as_str().unwrap_or("normal");
            if kind == "normal" {
                normal_deps.push(dep_name);
            }
        }
        members.insert(
            name.clone(),
            MemberMeta {
                name,
                manifest_path,
                normal_deps,
            },
        );
    }
    members
}

fn is_dependency_section(section: &str) -> bool {
    let trimmed = section.trim();
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return false;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    matches!(
        inner,
        "dependencies" | "dev-dependencies" | "build-dependencies"
    ) || inner.ends_with(".dependencies")
        || inner.ends_with(".dev-dependencies")
        || inner.ends_with(".build-dependencies")
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

#[test]
fn workspace_dependency_ssot_and_storage_json_policy() {
    let root = workspace_root();
    let members = load_workspace_members(&root);
    let mut violations = Vec::new();

    // 1. Every external dependency in every member Cargo.toml must use `workspace = true`
    //    (except `workspace-hack`, which is auto-generated from `Cargo.lock` by
    //    `tools/ci/workspace_hack.py` to unify transitive third-party features across CI scopes).
    for pkg in members.values() {
        if pkg.name == "workspace-hack" {
            continue;
        }
        let content = model::fs::read_text(&pkg.manifest_path, MAX_MANIFEST_BYTES)
            .expect("member Cargo.toml must be readable UTF-8");
        let rel = pkg
            .manifest_path
            .strip_prefix(&root)
            .unwrap_or(&pkg.manifest_path);
        let mut in_dep_section = false;
        let mut sub_dep_table = false;
        let mut brace_depth: i32 = 0;

        for (idx, raw_line) in content.lines().enumerate() {
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if brace_depth == 0 && line.starts_with('[') && line.ends_with(']') {
                in_dep_section = is_dependency_section(line);
                // Detect sub-table entries like `[dependencies.foo]`
                sub_dep_table = !in_dep_section
                    && (line.starts_with("[dependencies.")
                        || line.starts_with("[dev-dependencies.")
                        || line.starts_with("[build-dependencies."));
                continue;
            }

            if sub_dep_table {
                if let Some((k, _)) = line.split_once('=')
                    && matches!(k.trim(), "version" | "git")
                {
                    violations.push(format!(
                        "{}:{}: pinned dependency `{line}` must use `workspace = true`",
                        rel.display(),
                        idx + 1
                    ));
                }
                continue;
            }

            if !in_dep_section {
                continue;
            }

            if brace_depth == 0
                && let Some((lhs, rhs)) = line.split_once('=')
            {
                let key = lhs.trim();
                let val = rhs.trim();
                let is_workspace = key.ends_with(".workspace") || val.contains("workspace = true");
                let is_path = val.contains("path =");
                if !is_workspace
                    && !is_path
                    && (val.starts_with('"') || val.contains("version =") || val.contains("git ="))
                {
                    violations.push(format!(
                        "{}:{}: external dependency `{key}` must use `workspace = true` (found `{val}`)",
                        rel.display(),
                        idx + 1
                    ));
                }
            }

            for ch in line.chars() {
                match ch {
                    '{' => brace_depth += 1,
                    '}' => brace_depth = brace_depth.saturating_sub(1),
                    _ => {}
                }
            }
        }
    }

    // 2. Zero `serde_json` in storage-core `[dependencies]` (pool's external backup
    //    manifest verification is the only documented storage exception).
    for &core_crate in STORAGE_CORE_NO_JSON {
        let pkg = members
            .get(core_crate)
            .unwrap_or_else(|| panic!("expected storage-core crate `{core_crate}` in workspace"));
        if pkg.normal_deps.iter().any(|d| d == "serde_json") {
            violations.push(format!(
                "storage-core JSON ban violation: `{core_crate}` has `serde_json` in [dependencies]"
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "Workspace dependency SSOT violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path();
        if path.is_dir() {
            if path
                .file_name()
                .is_some_and(|n| n == "target" || n == "node_modules")
            {
                continue;
            }
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn contains_raw_gamja_magic_decl(lines: &[&str], idx: usize) -> bool {
    let trimmed = lines[idx].trim();
    if trimmed.starts_with("//") || !trimmed.contains("const ") || !trimmed.contains("MAGIC") {
        return false;
    }
    // Check that an identifier ending in or containing MAGIC is declared as a const.
    let Some(after_const) = trimmed.split("const ").nth(1) else {
        return false;
    };
    let ident: String = after_const
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if !ident.contains("MAGIC") {
        return false;
    }
    // Inspect this line and up to 2 continuation lines for a raw b"GJ..." / b"GAMJA..." literal.
    let end = (idx + 3).min(lines.len());
    let mut stmt = String::new();
    for line in &lines[idx..end] {
        stmt.push_str(line);
        if line.contains(';') {
            break;
        }
    }
    stmt.contains("b\"GJ") || stmt.contains("b\"GAMJA")
}

#[test]
fn magic_registry() {
    let root = workspace_root();
    let mut rs_files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut rs_files);
    collect_rs_files(&root.join("apps"), &mut rs_files);
    rs_files.sort();

    let mut violations = Vec::new();

    for path in &rs_files {
        let rel_path = path.strip_prefix(&root).unwrap_or(path);
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let all_lines: Vec<&str> = content.lines().collect();

        // Magic Registry SSOT: zero raw `const *_MAGIC = b"GJ..." / b"GAMJA..."`
        // outside `crates/model/src/binary/magic.rs`.
        if rel != "crates/model/src/binary/magic.rs" {
            for idx in 0..all_lines.len() {
                if contains_raw_gamja_magic_decl(&all_lines, idx) {
                    violations.push(format!(
                        "{}:{}: raw Gamja magic constant outside crates/model/src/binary/magic.rs: {}",
                        rel,
                        idx + 1,
                        all_lines[idx].trim()
                    ));
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "Magic registry violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}
