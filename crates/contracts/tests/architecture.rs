//! Executable Architecture Constitution for the Gamja workspace.
//!
//! Enforces Clean Architecture layer boundaries, domain isolation invariants,
//! workspace dependency SSOT, banned crates, Magic registry centralization,
//! production hygiene rules, and v0.4.6 anti-regression meta-guards on every
//! `cargo nextest run`.
#![forbid(unsafe_code)]

#[path = "architecture/catalog_epoch_guards.rs"]
mod catalog_epoch_guards;
#[path = "architecture/meta_guards.rs"]
mod meta_guards;
#[path = "architecture/parity_guards.rs"]
mod parity_guards;
#[path = "architecture/rdb_outbox_guards.rs"]
mod rdb_outbox_guards;
#[path = "architecture/ssot_guards.rs"]
mod ssot_guards;
#[path = "architecture/table_id_guards.rs"]
mod table_id_guards;

use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;
const MAX_PROD_FILE_LOC: usize = 620;

/// Strict Clean Architecture layer hierarchy.
///
/// Normal workspace dependencies must flow downward (`member.layer >= dep.layer`).
/// `L6Binaries` must strictly depend on lower layers (`member.layer > dep.layer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Layer {
    L0Foundation = 0,
    L1Contracts = 1,
    L2CoreAndTransport = 2,
    L3StorageFabric = 3,
    L4PoolAndControl = 4,
    L5Protocols = 5,
    L6Binaries = 6,
}

/// Complete declarative classification of every workspace member.
///
/// Adding a new crate without classifying it here fails the constitution test.
const WORKSPACE_LAYERS: &[(&str, Layer)] = &[
    // L0: Zero-business-logic foundation primitives
    ("model", Layer::L0Foundation),
    // L1: Boundary contracts, crypto/PKI, erasure, SIMD vector kernels, streaming framing
    ("contracts", Layer::L1Contracts),
    ("pki", Layer::L1Contracts),
    ("erasure", Layer::L1Contracts),
    ("vector", Layer::L1Contracts),
    ("streaming", Layer::L1Contracts),
    ("stack", Layer::L1Contracts),
    // L2: Single-node storage core & wire transport (cross-isolated via domain rules)
    ("volume", Layer::L2CoreAndTransport),
    ("kv", Layer::L2CoreAndTransport),
    ("metadata", Layer::L2CoreAndTransport),
    ("placement", Layer::L2CoreAndTransport),
    ("transport", Layer::L2CoreAndTransport),
    // L3: Storage fabric engines
    ("stack-client", Layer::L3StorageFabric),
    ("branch", Layer::L3StorageFabric),
    ("replication", Layer::L3StorageFabric),
    ("filesystem", Layer::L3StorageFabric),
    ("objects", Layer::L3StorageFabric),
    ("table", Layer::L3StorageFabric),
    ("rdb", Layer::L3StorageFabric),
    // L4: Multi-device pool & control-plane services
    ("pool", Layer::L4PoolAndControl),
    ("auth", Layer::L4PoolAndControl),
    ("autopilot", Layer::L4PoolAndControl),
    ("gateway-kit", Layer::L4PoolAndControl),
    ("dashboard", Layer::L4PoolAndControl),
    ("hooks", Layer::L4PoolAndControl),
    ("sqs", Layer::L4PoolAndControl),
    // L5: Stateless protocol wire adapters
    ("s3", Layer::L5Protocols),
    ("nfs", Layer::L5Protocols),
    ("registry", Layer::L5Protocols),
    ("webdav", Layer::L5Protocols),
    ("function", Layer::L5Protocols),
    ("id-vault", Layer::L5Protocols),
    ("kvstore", Layer::L5Protocols),
    // L6: MSA binaries & benchmark CLI
    ("gamja", Layer::L6Binaries),
    ("gamja-agent", Layer::L6Binaries),
    ("gamja-autopilot", Layer::L6Binaries),
    ("gamja-console", Layer::L6Binaries),
    ("gamja-controller", Layer::L6Binaries),
    ("gamja-csi", Layer::L6Binaries),
    ("gamja-operator", Layer::L6Binaries),
    ("gamja-gw-nfs", Layer::L6Binaries),
    ("gamja-gw-registry", Layer::L6Binaries),
    ("gamja-gw-s3", Layer::L6Binaries),
    ("gamja-gw-sqs", Layer::L6Binaries),
    ("gamja-gw-function", Layer::L6Binaries),
    ("gamja-gw-rdb", Layer::L6Binaries),
    ("gamja-gw-kvstore", Layer::L6Binaries),
    ("gamja-gw-table", Layer::L6Binaries),
    ("gamja-gw-webdav", Layer::L6Binaries),
    ("gamja-id", Layer::L6Binaries),
    ("gamja-edge", Layer::L6Binaries),
    ("bench", Layer::L6Binaries),
    // CI feature-unification crate (zero workspace deps, zero reverse deps; selected only by CI).
    ("workspace-hack", Layer::L6Binaries),
];

const STORAGE_ENGINES: &[&str] = &[
    "volume",
    "kv",
    "metadata",
    "placement",
    "branch",
    "replication",
    "filesystem",
    "objects",
    "table",
    "rdb",
    "pool",
];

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

const PROTOCOL_AND_CONTROL: &[&str] = &[
    "transport",
    "gateway-kit",
    "hooks",
    "auth",
    "autopilot",
    "dashboard",
    "s3",
    "nfs",
    "registry",
    "webdav",
    "function",
    "id-vault",
    "kvstore",
];

const PROTOCOL_GATEWAYS: &[&str] = &[
    "s3",
    "nfs",
    "registry",
    "webdav",
    "function",
    "kvstore",
    "gamja-gw-s3",
    "gamja-gw-sqs",
    "gamja-gw-function",
    "gamja-gw-rdb",
    "gamja-gw-kvstore",
    "gamja-gw-nfs",
    "gamja-gw-registry",
    "gamja-gw-webdav",
    "gamja-gw-table",
    "gamja-edge",
];

const BANNED_CRATES: &[&str] = &["reqwest", "percent-encoding", "hex"];

/// Narrow explicit allowlist for files exceeding 620 LOC:
/// - SIMD kernel dispatch/intrinsics
/// - `contracts::test_support::mem_table` (opt-in `feature = "test-support"` test double, never
///   enabled in production `[dependencies]`, kept in the production scan so all other guards apply).
const PROD_LOC_ALLOWLIST: &[&str] = &[
    "crates/vector/src/simd/mod.rs",
    "crates/vector/src/simd/avx2.rs",
    "crates/vector/src/simd/avx512.rs",
    "crates/vector/src/simd/neon.rs",
    "crates/contracts/src/test_support/mem_table.rs",
];

struct MemberMeta {
    name: String,
    manifest_path: PathBuf,
    normal_deps: Vec<String>,
    all_deps: Vec<(String, String)>,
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
        let mut all_deps = Vec::new();
        for dep in pkg["dependencies"]
            .as_array()
            .unwrap_or_else(|| panic!("dependencies must be array"))
        {
            let dep_name = dep["name"]
                .as_str()
                .unwrap_or_else(|| panic!("dependency name must be string"))
                .to_owned();
            let kind = dep["kind"].as_str().unwrap_or("normal").to_owned();
            if kind == "normal" {
                normal_deps.push(dep_name.clone());
            }
            all_deps.push((dep_name, kind));
        }
        members.insert(
            name.clone(),
            MemberMeta {
                name,
                manifest_path,
                normal_deps,
                all_deps,
            },
        );
    }
    members
}

fn transitive_workspace_deps(
    start: &str,
    members: &BTreeMap<String, MemberMeta>,
) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    if let Some(pkg) = members.get(start) {
        for dep in &pkg.normal_deps {
            if members.contains_key(dep) && visited.insert(dep.clone()) {
                queue.push_back(dep.clone());
            }
        }
    }
    while let Some(curr) = queue.pop_front() {
        if let Some(pkg) = members.get(&curr) {
            for dep in &pkg.normal_deps {
                if members.contains_key(dep) && visited.insert(dep.clone()) {
                    queue.push_back(dep.clone());
                }
            }
        }
    }
    visited
}

fn assert_forbidden_deps(
    crate_name: &str,
    deps: &BTreeSet<String>,
    forbidden: &[&str],
    violations: &mut Vec<String>,
) {
    for &ban in forbidden {
        if deps.contains(ban) {
            violations.push(format!(
                "domain isolation violation: `{crate_name}` transitively depends on forbidden `{ban}`"
            ));
        }
    }
}

#[test]
fn layer_constitution_and_domain_isolation() {
    let root = workspace_root();
    let members = load_workspace_members(&root);

    let mut layer_map = BTreeMap::new();
    for &(name, layer) in WORKSPACE_LAYERS {
        assert!(
            layer_map.insert(name, layer).is_none(),
            "duplicate crate `{name}` in WORKSPACE_LAYERS"
        );
    }

    let mut violations = Vec::new();

    // 1. Every workspace member must be explicitly classified (and no stale entries).
    for name in members.keys() {
        if !layer_map.contains_key(name.as_str()) {
            violations.push(format!(
                "unclassified workspace member `{name}` — classify it in WORKSPACE_LAYERS"
            ));
        }
    }
    for &name in layer_map.keys() {
        if !members.contains_key(name) {
            violations.push(format!(
                "stale classification `{name}` in WORKSPACE_LAYERS (not in workspace)"
            ));
        }
    }

    // 2. Strict downward-only normal dependency DAG.
    for pkg in members.values() {
        let Some(&member_layer) = layer_map.get(pkg.name.as_str()) else {
            continue;
        };
        for dep in &pkg.normal_deps {
            let Some(&dep_layer) = layer_map.get(dep.as_str()) else {
                continue;
            };
            if member_layer < dep_layer {
                violations.push(format!(
                    "upward layer violation: `{}` ({member_layer:?}) depends on `{dep}` ({dep_layer:?})",
                    pkg.name
                ));
            }
            if member_layer == Layer::L6Binaries && dep_layer == Layer::L6Binaries {
                violations.push(format!(
                    "binary-to-binary violation: `{}` depends on `{dep}`",
                    pkg.name
                ));
            }
        }
    }

    // 3. Domain isolation invariants on transitive normal dependency graph.
    let branch_deps = transitive_workspace_deps("branch", &members);
    let branch_allowed: BTreeSet<&str> = ["model", "contracts", "volume"].into_iter().collect();
    for dep in &branch_deps {
        if !branch_allowed.contains(dep.as_str()) {
            violations.push(format!(
                "branch isolation violation: `branch` depends on `{dep}` (allowed: {branch_allowed:?})"
            ));
        }
    }

    let repl_deps = transitive_workspace_deps("replication", &members);
    assert_forbidden_deps(
        "replication",
        &repl_deps,
        &[
            "pool",
            "branch",
            "filesystem",
            "objects",
            "table",
            "transport",
            "gateway-kit",
            "hooks",
            "auth",
            "autopilot",
            "dashboard",
            "s3",
            "nfs",
            "registry",
            "webdav",
        ],
        &mut violations,
    );

    let table_deps = transitive_workspace_deps("table", &members);
    assert_forbidden_deps(
        "table",
        &table_deps,
        &[
            "pool",
            "replication",
            "filesystem",
            "objects",
            "rdb",
            "transport",
            "gateway-kit",
            "hooks",
            "auth",
            "autopilot",
            "dashboard",
            "s3",
            "nfs",
            "registry",
            "webdav",
        ],
        &mut violations,
    );

    let rdb_deps = transitive_workspace_deps("rdb", &members);
    assert_forbidden_deps(
        "rdb",
        &rdb_deps,
        &[
            "pool",
            "replication",
            "filesystem",
            "objects",
            "table",
            "sqs",
            "transport",
            "gateway-kit",
            "hooks",
            "auth",
            "autopilot",
            "dashboard",
            "s3",
            "nfs",
            "registry",
            "webdav",
            "id-vault",
        ],
        &mut violations,
    );

    let pki_deps = transitive_workspace_deps("pki", &members);
    assert_forbidden_deps(
        "pki",
        &pki_deps,
        &["transport", "gateway-kit"],
        &mut violations,
    );

    let transport_deps = transitive_workspace_deps("transport", &members);
    assert_forbidden_deps(
        "transport",
        &transport_deps,
        STORAGE_ENGINES,
        &mut violations,
    );
    assert_forbidden_deps(
        "transport",
        &transport_deps,
        &[
            "gateway-kit",
            "hooks",
            "auth",
            "autopilot",
            "dashboard",
            "s3",
            "nfs",
            "registry",
            "webdav",
        ],
        &mut violations,
    );

    for &engine in STORAGE_ENGINES {
        let deps = transitive_workspace_deps(engine, &members);
        assert_forbidden_deps(engine, &deps, PROTOCOL_AND_CONTROL, &mut violations);
    }

    let gateway_forbidden_storage: &[&str] = &[
        "pool",
        "replication",
        "volume",
        "kv",
        "metadata",
        "filesystem",
        "objects",
        "branch",
        "erasure",
        "table",
        "rdb",
        "vector",
    ];
    for &gw in PROTOCOL_GATEWAYS {
        let deps = transitive_workspace_deps(gw, &members);
        assert_forbidden_deps(gw, &deps, gateway_forbidden_storage, &mut violations);
    }

    let ctrl_deps = transitive_workspace_deps("gamja-controller", &members);
    assert_forbidden_deps(
        "gamja-controller",
        &ctrl_deps,
        &["id-vault"],
        &mut violations,
    );
    let agent_deps = transitive_workspace_deps("gamja-agent", &members);
    assert_forbidden_deps("gamja-agent", &agent_deps, &["id-vault"], &mut violations);

    if let Some(kvstore) = members.get("kvstore") {
        let allowed: BTreeSet<&str> = [
            "model",
            "contracts",
            "bytes",
            "tokio",
            "thiserror",
            "serde",
            "serde_json",
        ]
        .into_iter()
        .collect();
        for dep in &kvstore.normal_deps {
            if !allowed.contains(dep.as_str()) {
                violations.push(format!(
                    "kvstore direct normal dependency `{dep}` is outside the #697 allowlist"
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "Architecture layer/isolation violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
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
fn workspace_dependency_ssot_and_banned_crates() {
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

    // 2. Zero banned crates (`reqwest`, `percent-encoding`, `hex`) anywhere in workspace metadata.
    for pkg in members.values() {
        for (dep_name, kind) in &pkg.all_deps {
            if BANNED_CRATES.contains(&dep_name.as_str()) {
                violations.push(format!(
                    "banned crate `{dep_name}` found in `{}` ({kind} dependencies)",
                    pkg.name
                ));
            }
        }
    }

    // Also verify .config/deny.toml locks the same banned crates.
    let deny_toml = model::fs::read_text(&root.join(".config/deny.toml"), MAX_MANIFEST_BYTES)
        .expect(".config/deny.toml must be readable");
    for &banned in BANNED_CRATES {
        let needle = format!("crate = \"{banned}\"");
        if !deny_toml.contains(&needle) {
            violations.push(format!(
                ".config/deny.toml must explicitly ban `{banned}` with `{needle}`"
            ));
        }
    }

    // 3. Zero `serde_json` in storage-core `[dependencies]` (pool's external backup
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

fn is_test_only_file(rel: &str) -> bool {
    !rel.contains("/src/")
        && (rel.contains("/tests/") || rel.contains("/benches/") || rel.contains("/examples/"))
}

fn normalize_rel_path(path: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                parts.pop();
            }
            std::path::Component::Normal(s) => {
                parts.push(s.to_string_lossy().into_owned());
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {}
        }
    }
    parts.join("/")
}

fn unquote_rust_string_literal(raw: &str) -> Option<String> {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
        return Some(inner.to_owned());
    }
    if let Some(rest) = s.strip_prefix('r') {
        let hashes = rest.bytes().take_while(|&b| b == b'#').count();
        let after_hashes = &rest[hashes..];
        let close = format!("\"{}", "#".repeat(hashes));
        if let Some(inner) = after_hashes
            .strip_prefix('"')
            .and_then(|t| t.strip_suffix(&close))
        {
            return Some(inner.to_owned());
        }
    }
    None
}

fn has_file_level_cfg_test(tokens: &[CfgTok<'_>]) -> bool {
    let mut brace_depth = 0usize;
    let mut i = 0usize;
    while i < tokens.len() {
        match tokens[i].kind {
            CfgTokKind::LBrace => brace_depth += 1,
            CfgTokKind::RBrace => brace_depth = brace_depth.saturating_sub(1),
            CfgTokKind::Hash
                if brace_depth == 0
                    && tokens.get(i + 1).map(|t| t.kind) == Some(CfgTokKind::Bang)
                    && tokens.get(i + 2).map(|t| t.kind) == Some(CfgTokKind::LBracket) =>
            {
                if let Some(close_idx) =
                    find_matching_delim(tokens, i + 2, CfgTokKind::LBracket, CfgTokKind::RBracket)
                {
                    if is_cfg_test_attr_body(&tokens[i + 3..close_idx]) {
                        return true;
                    }
                    i = close_idx + 1;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Determine which source files under `src/` are test-only by inspecting `#![cfg(test)]`
/// inner attributes and external `mod <name>;` declarations (including `#[path = "..."]`
/// and inline `#[cfg(test)] mod { ... }` blocks).
///
/// A file is excluded as test-only iff it has `#![cfg(test)]` itself, OR it is declared by
/// at least one `mod` declaration and EVERY `mod` declaration targeting it is test-only
/// (either directly gated by `#[cfg(test)]` or declared inside a test-only parent module).
fn find_cfg_test_only_module_files(
    files: &std::collections::BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut test_only: BTreeSet<String> = BTreeSet::new();
    // child_rel -> Vec<(parent_rel, edge_is_cfg_test)>
    let mut incoming_edges: std::collections::BTreeMap<String, Vec<(String, bool)>> =
        std::collections::BTreeMap::new();

    for (rel, content) in files {
        let tokens = lex_cfg_tokens(content);
        if has_file_level_cfg_test(&tokens) {
            test_only.insert(rel.clone());
            continue;
        }

        let parent_path = Path::new(rel);
        let base_dir = parent_path.parent().unwrap_or_else(|| Path::new(""));
        let file_stem = parent_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let is_crate_root_or_mod_rs = matches!(file_stem, "lib" | "main" | "mod" | "build")
            || base_dir.file_name().and_then(|n| n.to_str()) == Some("bin");

        // Stack of active inline `mod <name> { ... }` frames:
        // (resolved_dir, is_cfg_test, entered_depth)
        let mut inline_mods: Vec<(PathBuf, bool, usize)> = Vec::new();
        let mut brace_depth = 0usize;
        let mut pending_cfg_test = false;
        let mut pending_path: Option<String> = None;

        let mut i = 0usize;
        while i < tokens.len() {
            // Skip inner attributes `#![...]` without disturbing pending outer attrs.
            if tokens[i].kind == CfgTokKind::Hash
                && tokens.get(i + 1).map(|t| t.kind) == Some(CfgTokKind::Bang)
                && tokens.get(i + 2).map(|t| t.kind) == Some(CfgTokKind::LBracket)
                && let Some(close_idx) =
                    find_matching_delim(&tokens, i + 2, CfgTokKind::LBracket, CfgTokKind::RBracket)
            {
                i = close_idx + 1;
                continue;
            }
            // Outer attribute `#[...]`
            if tokens[i].kind == CfgTokKind::Hash
                && tokens.get(i + 1).map(|t| t.kind) == Some(CfgTokKind::LBracket)
                && let Some(attr_end) =
                    find_matching_delim(&tokens, i + 1, CfgTokKind::LBracket, CfgTokKind::RBracket)
            {
                let body = &tokens[i + 2..attr_end];
                if is_cfg_test_attr_body(body) {
                    pending_cfg_test = true;
                } else if body.len() == 3
                    && body[0].kind == CfgTokKind::Ident("path")
                    && body[1].kind == CfgTokKind::Eq
                    && body[2].kind == CfgTokKind::Other
                    && let Some(p) =
                        unquote_rust_string_literal(&content[body[2].start..body[2].end])
                {
                    pending_path = Some(p);
                }
                i = attr_end + 1;
                continue;
            }
            // Visibility modifier `pub` or `pub(...)` before `mod`
            if tokens[i].kind == CfgTokKind::Ident("pub") {
                i += 1;
                if tokens.get(i).map(|t| t.kind) == Some(CfgTokKind::LParen)
                    && let Some(close_idx) =
                        find_matching_delim(&tokens, i, CfgTokKind::LParen, CfgTokKind::RParen)
                {
                    i = close_idx + 1;
                }
                continue;
            }
            // Module item: `mod <name>;` or `mod <name> { ... }`
            if tokens[i].kind == CfgTokKind::Ident("mod")
                && let Some(CfgTokKind::Ident(mod_name)) = tokens.get(i + 1).map(|t| t.kind)
            {
                let inside_test_inline = inline_mods.iter().any(|(_, is_test, _)| *is_test);
                let mod_is_test = pending_cfg_test || inside_test_inline;
                let explicit_path = pending_path.take();
                pending_cfg_test = false;

                match tokens.get(i + 2).map(|t| t.kind) {
                    Some(CfgTokKind::Semi) => {
                        let mut candidates: Vec<String> = Vec::new();
                        if let Some(exp) = explicit_path {
                            let dir = inline_mods
                                .last()
                                .map(|(dir, _, _)| dir.as_path())
                                .unwrap_or(base_dir);
                            candidates.push(normalize_rel_path(&dir.join(&exp)));
                        } else {
                            let dir = if let Some((parent_dir, _, _)) = inline_mods.last() {
                                parent_dir.clone()
                            } else {
                                let mut d = base_dir.to_path_buf();
                                if !is_crate_root_or_mod_rs {
                                    d.push(file_stem);
                                }
                                d
                            };
                            candidates
                                .push(normalize_rel_path(&dir.join(format!("{mod_name}.rs"))));
                            candidates.push(normalize_rel_path(&dir.join(mod_name).join("mod.rs")));
                        }

                        for cand in candidates {
                            if files.contains_key(&cand) {
                                incoming_edges
                                    .entry(cand)
                                    .or_default()
                                    .push((rel.clone(), mod_is_test));
                                break;
                            }
                        }
                        i += 3;
                        continue;
                    }
                    Some(CfgTokKind::LBrace) => {
                        let inline_dir = if let Some(exp) = explicit_path {
                            let parent_dir = inline_mods
                                .last()
                                .map(|(dir, _, _)| dir.as_path())
                                .unwrap_or(base_dir);
                            parent_dir.join(exp)
                        } else if let Some((parent_dir, _, _)) = inline_mods.last() {
                            parent_dir.join(mod_name)
                        } else {
                            let mut d = base_dir.to_path_buf();
                            if !is_crate_root_or_mod_rs {
                                d.push(file_stem);
                            }
                            d.push(mod_name);
                            d
                        };
                        inline_mods.push((inline_dir, mod_is_test, brace_depth));
                        brace_depth += 1;
                        i += 3;
                        continue;
                    }
                    _ => {}
                }
            }

            match tokens[i].kind {
                CfgTokKind::LBrace => brace_depth += 1,
                CfgTokKind::RBrace => {
                    brace_depth = brace_depth.saturating_sub(1);
                    while inline_mods
                        .last()
                        .is_some_and(|(_, _, entered_depth)| *entered_depth == brace_depth)
                    {
                        inline_mods.pop();
                    }
                }
                _ => {}
            }
            pending_cfg_test = false;
            pending_path = None;
            i += 1;
        }
    }

    loop {
        let mut changed = false;
        for (child_rel, edges) in &incoming_edges {
            if test_only.contains(child_rel) || edges.is_empty() {
                continue;
            }
            if edges
                .iter()
                .all(|(parent_rel, edge_is_test)| *edge_is_test || test_only.contains(parent_rel))
            {
                test_only.insert(child_rel.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    test_only
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CfgTokKind<'a> {
    Hash,
    Bang,
    LBracket,
    RBracket,
    LParen,
    RParen,
    LBrace,
    RBrace,
    Semi,
    Comma,
    Eq,
    Ident(&'a str),
    Other,
}

#[derive(Debug, Clone, Copy)]
struct CfgTok<'a> {
    start: usize,
    end: usize,
    kind: CfgTokKind<'a>,
}

/// Lex Rust source into structural tokens while skipping `//` comments, nested `/* ... */`
/// comments, normal/byte/c string literals, raw string literals, and char/byte-char literals.
fn lex_cfg_tokens(content: &str) -> Vec<CfgTok<'_>> {
    let bytes = content.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment `//...`
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment `/* ... */`
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Raw string literal: `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`
        if let Some((prefix_len, hashes)) = detect_raw_string_start(bytes, i) {
            let start = i;
            i += prefix_len;
            while i < bytes.len() {
                if bytes[i] == b'"'
                    && i + 1 + hashes <= bytes.len()
                    && bytes[i + 1..i + 1 + hashes].iter().all(|&h| h == b'#')
                {
                    i += 1 + hashes;
                    break;
                }
                i += 1;
            }
            tokens.push(CfgTok {
                start,
                end: i,
                kind: CfgTokKind::Other,
            });
            continue;
        }
        // Normal / byte / c string literal: `"..."`, `b"..."`, `c"..."`
        let is_prefixed_str = (b == b'b' || b == b'c')
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'"'
            && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'));
        if b == b'"' || is_prefixed_str {
            let start = i;
            i += if is_prefixed_str { 2 } else { 1 };
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            tokens.push(CfgTok {
                start,
                end: i,
                kind: CfgTokKind::Other,
            });
            continue;
        }
        // Char / byte-char literal: `'{'`, `'\''`, `'\u{7b}'`, `b'{'`
        if let Some(char_len) = detect_char_literal_len(content, i) {
            let start = i;
            i += char_len;
            tokens.push(CfgTok {
                start,
                end: i,
                kind: CfgTokKind::Other,
            });
            continue;
        }
        // Identifier
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(CfgTok {
                start,
                end: i,
                kind: CfgTokKind::Ident(&content[start..i]),
            });
            continue;
        }
        // Structural punctuation
        let start = i;
        let kind = match b {
            b'#' => CfgTokKind::Hash,
            b'!' => CfgTokKind::Bang,
            b'[' => CfgTokKind::LBracket,
            b']' => CfgTokKind::RBracket,
            b'(' => CfgTokKind::LParen,
            b')' => CfgTokKind::RParen,
            b'{' => CfgTokKind::LBrace,
            b'}' => CfgTokKind::RBrace,
            b';' => CfgTokKind::Semi,
            b',' => CfgTokKind::Comma,
            b'=' => CfgTokKind::Eq,
            _ => {
                // Advance safely by UTF-8 char width for non-ASCII characters.
                let ch = content[i..].chars().next().unwrap_or('\0');
                i += ch.len_utf8();
                tokens.push(CfgTok {
                    start,
                    end: i,
                    kind: CfgTokKind::Other,
                });
                continue;
            }
        };
        i += 1;
        tokens.push(CfgTok {
            start,
            end: i,
            kind,
        });
    }

    tokens
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CfgProdVal {
    AlwaysFalse,
    AlwaysTrue,
    Unknown,
}

fn find_matching_delim(
    tokens: &[CfgTok<'_>],
    open_idx: usize,
    open: CfgTokKind<'_>,
    close: CfgTokKind<'_>,
) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        if tok.kind == open {
            depth += 1;
        } else if tok.kind == close {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

/// Evaluate a `cfg(...)` predicate under production compilation (`test = false`).
/// Returns `(value, mentions_test)`.
fn eval_cfg_predicate(tokens: &[CfgTok<'_>]) -> (CfgProdVal, bool) {
    let Some(first) = tokens.first() else {
        return (CfgProdVal::Unknown, false);
    };
    let CfgTokKind::Ident(name) = first.kind else {
        return (CfgProdVal::Unknown, false);
    };

    match tokens.get(1).map(|t| t.kind) {
        Some(CfgTokKind::LParen) => {
            let Some(close_idx) =
                find_matching_delim(tokens, 1, CfgTokKind::LParen, CfgTokKind::RParen)
            else {
                return (CfgProdVal::Unknown, false);
            };
            let args = split_top_level_commas(&tokens[2..close_idx]);
            match name {
                "not" => {
                    if args.len() != 1 {
                        return (CfgProdVal::Unknown, false);
                    }
                    let (inner, mentions_test) = eval_cfg_predicate(args[0]);
                    let flipped = match inner {
                        CfgProdVal::AlwaysFalse => CfgProdVal::AlwaysTrue,
                        CfgProdVal::AlwaysTrue => CfgProdVal::AlwaysFalse,
                        CfgProdVal::Unknown => CfgProdVal::Unknown,
                    };
                    (flipped, mentions_test)
                }
                "all" => {
                    let mut val = CfgProdVal::AlwaysTrue;
                    let mut mentions_test = false;
                    for arg in args {
                        let (child_val, child_test) = eval_cfg_predicate(arg);
                        mentions_test |= child_test;
                        match child_val {
                            CfgProdVal::AlwaysFalse => val = CfgProdVal::AlwaysFalse,
                            CfgProdVal::Unknown if val == CfgProdVal::AlwaysTrue => {
                                val = CfgProdVal::Unknown;
                            }
                            _ => {}
                        }
                    }
                    (val, mentions_test)
                }
                "any" => {
                    let mut val = CfgProdVal::AlwaysFalse;
                    let mut mentions_test = false;
                    for arg in args {
                        let (child_val, child_test) = eval_cfg_predicate(arg);
                        mentions_test |= child_test;
                        match child_val {
                            CfgProdVal::AlwaysTrue => val = CfgProdVal::AlwaysTrue,
                            CfgProdVal::Unknown if val == CfgProdVal::AlwaysFalse => {
                                val = CfgProdVal::Unknown;
                            }
                            _ => {}
                        }
                    }
                    (val, mentions_test)
                }
                _ => (CfgProdVal::Unknown, false),
            }
        }
        Some(CfgTokKind::Eq) => (CfgProdVal::Unknown, false),
        None => {
            if name == "test" {
                (CfgProdVal::AlwaysFalse, true)
            } else {
                (CfgProdVal::Unknown, false)
            }
        }
        _ => (CfgProdVal::Unknown, false),
    }
}

fn split_top_level_commas<'a>(tokens: &'a [CfgTok<'a>]) -> Vec<&'a [CfgTok<'a>]> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut paren_depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate() {
        match tok.kind {
            CfgTokKind::LParen => paren_depth += 1,
            CfgTokKind::RParen => paren_depth = paren_depth.saturating_sub(1),
            CfgTokKind::Comma if paren_depth == 0 => {
                if start < idx {
                    parts.push(&tokens[start..idx]);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < tokens.len() {
        parts.push(&tokens[start..]);
    }
    parts
}

/// Returns true iff `attr_body` (tokens inside `#[...]` or `#![...]`) is `cfg(<pred>)` where
/// `<pred>` is guaranteed false when `cfg(test)` is false (e.g. `#[cfg(test)]`,
/// `#[cfg(all(test, unix))]`, `#[cfg(not(not(test)))]`, but NOT `#[cfg(all(not(test)))]`
/// and NOT `#[cfg(any(test, feature = "foo"))]`).
fn is_cfg_test_attr_body(attr_body: &[CfgTok<'_>]) -> bool {
    if attr_body.len() < 3 {
        return false;
    }
    if attr_body[0].kind != CfgTokKind::Ident("cfg") || attr_body[1].kind != CfgTokKind::LParen {
        return false;
    }
    let Some(close_idx) = find_matching_delim(attr_body, 1, CfgTokKind::LParen, CfgTokKind::RParen)
    else {
        return false;
    };
    if close_idx + 1 != attr_body.len() {
        return false;
    }
    let (val, mentions_test) = eval_cfg_predicate(&attr_body[2..close_idx]);
    val == CfgProdVal::AlwaysFalse && mentions_test
}

/// Extract production lines `(1-based line_no, text)` by masking `#[cfg(test)]` item spans
/// with proper `cfg(...)` predicate evaluation and lexer-aware brace tracking, while
/// preserving surrounding production tokens on shared boundary lines and exact line numbers.
fn extract_production_lines(content: &str) -> Vec<(usize, String)> {
    if content.is_empty() {
        return Vec::new();
    }
    let tokens = lex_cfg_tokens(content);

    // Check crate/file-level `#![cfg(...)]` inner attributes (only at brace depth 0).
    if has_file_level_cfg_test(&tokens) {
        return Vec::new();
    }

    let mut excluded_spans: Vec<(usize, usize)> = Vec::new();
    let mut idx = 0usize;
    while idx < tokens.len() {
        if tokens[idx].kind == CfgTokKind::Hash
            && tokens.get(idx + 1).map(|t| t.kind) == Some(CfgTokKind::LBracket)
            && let Some(attr_end) =
                find_matching_delim(&tokens, idx + 1, CfgTokKind::LBracket, CfgTokKind::RBracket)
            && is_cfg_test_attr_body(&tokens[idx + 2..attr_end])
        {
            let span_start = tokens[idx].start;
            let mut k = attr_end + 1;
            // Skip sibling outer attributes attached to the same `#[cfg(test)]` item.
            while k + 1 < tokens.len()
                && tokens[k].kind == CfgTokKind::Hash
                && tokens[k + 1].kind == CfgTokKind::LBracket
            {
                if let Some(next_end) =
                    find_matching_delim(&tokens, k + 1, CfgTokKind::LBracket, CfgTokKind::RBracket)
                {
                    k = next_end + 1;
                } else {
                    break;
                }
            }
            // Skip the item body up to its terminating `;` or matching `}`.
            let mut item_braces = 0usize;
            let mut item_parens = 0usize;
            let mut item_brackets = 0usize;
            let mut saw_brace = false;
            let mut span_end = content.len();
            while k < tokens.len() {
                match tokens[k].kind {
                    CfgTokKind::LParen => item_parens += 1,
                    CfgTokKind::RParen => item_parens = item_parens.saturating_sub(1),
                    CfgTokKind::LBracket => item_brackets += 1,
                    CfgTokKind::RBracket => item_brackets = item_brackets.saturating_sub(1),
                    CfgTokKind::LBrace => {
                        if item_parens == 0 && item_brackets == 0 {
                            saw_brace = true;
                        }
                        item_braces += 1;
                    }
                    CfgTokKind::RBrace => {
                        item_braces = item_braces.saturating_sub(1);
                        if saw_brace && item_braces == 0 && item_parens == 0 && item_brackets == 0 {
                            span_end = tokens[k].end;
                            k += 1;
                            break;
                        }
                    }
                    CfgTokKind::Semi
                        if !saw_brace
                            && item_braces == 0
                            && item_parens == 0
                            && item_brackets == 0 =>
                    {
                        span_end = tokens[k].end;
                        k += 1;
                        break;
                    }
                    _ => {}
                }
                k += 1;
            }
            excluded_spans.push((span_start, span_end));
            idx = k;
            continue;
        }
        idx += 1;
    }

    if excluded_spans.is_empty() {
        return content
            .lines()
            .enumerate()
            .map(|(line_idx, line)| (line_idx + 1, line.to_owned()))
            .collect();
    }

    // Replace excluded token byte spans with ASCII spaces while preserving `\r` and `\n`
    // so every token boundary stays valid UTF-8 and 1-based line numbers never shift.
    let mut masked = content.as_bytes().to_vec();
    let mut touched_bytes = vec![false; masked.len()];
    for (start, end) in excluded_spans {
        let clamped_end = end.min(masked.len());
        for pos in start..clamped_end {
            touched_bytes[pos] = true;
            if masked[pos] != b'\n' && masked[pos] != b'\r' {
                masked[pos] = b' ';
            }
        }
    }

    let masked_str = String::from_utf8(masked)
        .unwrap_or_else(|e| panic!("span masking on token boundaries must stay valid UTF-8: {e}"));
    let mut out = Vec::new();
    let mut byte_pos = 0usize;
    let raw_bytes = content.as_bytes();
    let mut line_no = 1usize;

    while byte_pos < raw_bytes.len() {
        let line_start = byte_pos;
        while byte_pos < raw_bytes.len() && raw_bytes[byte_pos] != b'\n' {
            byte_pos += 1;
        }
        let line_end = if byte_pos > line_start && raw_bytes[byte_pos - 1] == b'\r' {
            byte_pos - 1
        } else {
            byte_pos
        };
        let line_span_end = (byte_pos + 1).min(touched_bytes.len());
        let line_touched = touched_bytes[line_start..line_span_end].iter().any(|&t| t);
        let masked_line = &masked_str[line_start..line_end];
        if !line_touched || !masked_line.trim().is_empty() {
            out.push((line_no, masked_line.to_owned()));
        }
        if byte_pos < raw_bytes.len() && raw_bytes[byte_pos] == b'\n' {
            byte_pos += 1;
        }
        line_no += 1;
    }

    out
}

/// Strip Rust `//` and nested `/* ... */` comments across production lines while preserving
/// exact line numbers and multiline string/raw-string literal state.
fn strip_rust_comments<S: AsRef<str>>(prod_lines: &[(usize, S)]) -> Vec<(usize, String)> {
    enum StripState {
        Code,
        BlockComment(usize),
        NormalString,
        RawString(usize),
    }

    let mut out = Vec::with_capacity(prod_lines.len());
    let mut state = StripState::Code;

    for (line_no, line) in prod_lines {
        let line_no = *line_no;
        let line = line.as_ref();
        let bytes = line.as_bytes();
        let mut cleaned = String::with_capacity(line.len());
        let mut i = 0;

        while i < bytes.len() {
            match &mut state {
                StripState::BlockComment(depth) => {
                    if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                        *depth += 1;
                        i += 2;
                    } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        if *depth == 1 {
                            state = StripState::Code;
                        } else {
                            *depth -= 1;
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                StripState::RawString(hashes) => {
                    let hashes = *hashes;
                    let ch = line[i..].chars().next().unwrap_or('\0');
                    cleaned.push(ch);
                    i += ch.len_utf8();
                    if ch == '"'
                        && i + hashes <= bytes.len()
                        && bytes[i..i + hashes].iter().all(|&b| b == b'#')
                    {
                        for _ in 0..hashes {
                            cleaned.push('#');
                        }
                        i += hashes;
                        state = StripState::Code;
                    }
                    continue;
                }
                StripState::NormalString => {
                    let ch = line[i..].chars().next().unwrap_or('\0');
                    cleaned.push(ch);
                    i += ch.len_utf8();
                    if ch == '\\' && i < bytes.len() {
                        let next = line[i..].chars().next().unwrap_or('\0');
                        cleaned.push(next);
                        i += next.len_utf8();
                    } else if ch == '"' {
                        state = StripState::Code;
                    }
                    continue;
                }
                StripState::Code => {}
            }

            // Detect raw string literals: r"...", r#"..."#, br"...", br#"..."#, cr"...", cr#"..."#
            if let Some((prefix_len, hashes)) = detect_raw_string_start(bytes, i) {
                cleaned.push_str(&line[i..i + prefix_len]);
                i += prefix_len;
                state = StripState::RawString(hashes);
                continue;
            }

            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                break;
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                state = StripState::BlockComment(1);
                i += 2;
                continue;
            }

            // Skip single-character/byte literals like '\'' or '"' or b'"' so they do not toggle string state.
            if let Some(char_len) = detect_char_literal_len(line, i) {
                cleaned.push_str(&line[i..i + char_len]);
                i += char_len;
                continue;
            }

            let ch = line[i..].chars().next().unwrap_or('\0');
            if ch == '"' {
                state = StripState::NormalString;
            }
            cleaned.push(ch);
            i += ch.len_utf8();
        }

        out.push((line_no, cleaned));
    }
    out
}

fn detect_raw_string_start(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    // Must not be preceded by an identifier character (e.g. `foo_r"..."` is not a raw string).
    if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
        return None;
    }
    let start =
        if (bytes[i] == b'b' || bytes[i] == b'c') && i + 1 < bytes.len() && bytes[i + 1] == b'r' {
            i + 2
        } else if bytes[i] == b'r' {
            i + 1
        } else {
            return None;
        };
    let mut k = start;
    while k < bytes.len() && bytes[k] == b'#' {
        k += 1;
    }
    if k < bytes.len() && bytes[k] == b'"' {
        Some((k + 1 - i, k - start))
    } else {
        None
    }
}

fn detect_char_literal_len(code: &str, i: usize) -> Option<usize> {
    let bytes = code.as_bytes();
    let quote_idx = if bytes.get(i) == Some(&b'b')
        && bytes.get(i + 1) == Some(&b'\'')
        && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
    {
        i + 1
    } else if bytes.get(i) == Some(&b'\'') {
        i
    } else {
        return None;
    };
    let rest = &code[quote_idx + 1..];
    let mut chars = rest.char_indices();
    let (_, first) = chars.next()?;
    if first == '\\' {
        let (_, _) = chars.next()?;
        let mut count = 0usize;
        for (offset, ch) in chars {
            count += 1;
            if ch == '\'' {
                return Some((quote_idx + 1 - i) + offset + 1);
            }
            if count > 12 {
                return None;
            }
        }
        None
    } else if first != '\'' && first != '\n' && first != '\r' {
        let (offset, next) = chars.next()?;
        if next == '\'' {
            Some((quote_idx + 1 - i) + offset + 1)
        } else {
            None
        }
    } else {
        None
    }
}

/// Blank out string literal contents (replacing bytes inside `"..."` with spaces) so token
/// scanners only inspect executable Rust code, never string contents.
fn mask_rust_string_literals(code: &str) -> String {
    let bytes = code.as_bytes();
    let mut out = String::with_capacity(code.len());
    let mut i = 0;
    let mut in_string = false;
    let mut raw_hashes: Option<usize> = None;

    while i < bytes.len() {
        if let Some(hashes) = raw_hashes {
            let ch = code[i..].chars().next().unwrap_or('\0');
            i += ch.len_utf8();
            if ch == '"'
                && i + hashes <= bytes.len()
                && bytes[i..i + hashes].iter().all(|&b| b == b'#')
            {
                out.push('"');
                i += hashes;
                raw_hashes = None;
            } else {
                out.push(' ');
            }
            continue;
        }

        if in_string {
            let ch = code[i..].chars().next().unwrap_or('\0');
            i += ch.len_utf8();
            if ch == '\\' && i < bytes.len() {
                let next = code[i..].chars().next().unwrap_or('\0');
                i += next.len_utf8();
                out.push_str("  ");
            } else if ch == '"' {
                out.push('"');
                in_string = false;
            } else {
                out.push(' ');
            }
            continue;
        }

        if let Some((prefix_len, hashes)) = detect_raw_string_start(bytes, i) {
            out.push('"');
            i += prefix_len;
            raw_hashes = Some(hashes);
            continue;
        }

        if let Some(char_len) = detect_char_literal_len(code, i) {
            out.push_str("' '");
            i += char_len;
            continue;
        }

        let ch = code[i..].chars().next().unwrap_or('\0');
        i += ch.len_utf8();
        if ch == '"' {
            in_string = true;
            out.push('"');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Extract Rust identifier tokens (`[A-Za-z_][A-Za-z0-9_]*`) from non-string Rust code.
fn rust_identifiers(code: &str) -> Vec<&str> {
    let mut idents = Vec::new();
    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            idents.push(&code[start..i]);
        } else {
            i += 1;
        }
    }
    idents
}

/// Collect all production `.rs` files under `crates/` and `apps/` sorted by workspace-relative path.
///
/// Non-production Cargo targets (`tests/`, `benches/`, `examples/`) are excluded by target
/// directory, while source modules under `src/` are excluded only when their module declarations
/// (or `#![cfg(test)]`) prove them test-only.
fn collect_production_rs_files(root: &Path) -> Vec<(String, PathBuf)> {
    static CACHE: std::sync::OnceLock<(PathBuf, Vec<(String, PathBuf)>)> =
        std::sync::OnceLock::new();
    let compute = || {
        let mut rs_files = Vec::new();
        collect_rs_files(&root.join("crates"), &mut rs_files);
        collect_rs_files(&root.join("apps"), &mut rs_files);
        rs_files.sort();

        let mut candidates: Vec<(String, PathBuf)> = Vec::new();
        let mut source_map: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        for path in rs_files {
            let rel_path = path.strip_prefix(root).unwrap_or(&path);
            let rel = rel_path.to_string_lossy().replace('\\', "/");
            if is_test_only_file(&rel) {
                continue;
            }
            if let Ok(content) = model::fs::read_text(&path, MAX_SOURCE_BYTES) {
                source_map.insert(rel.clone(), content);
            }
            candidates.push((rel, path));
        }

        let cfg_test_only = find_cfg_test_only_module_files(&source_map);
        candidates
            .into_iter()
            .filter(|(rel, _)| !cfg_test_only.contains(rel))
            .collect::<Vec<_>>()
    };

    let (cached_root, cached_files) = CACHE.get_or_init(|| (root.to_path_buf(), compute()));
    if cached_root == root {
        cached_files.clone()
    } else {
        compute()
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

fn contains_forbidden_prod_allow(trimmed: &str) -> Option<&'static str> {
    if trimmed.starts_with("//") || !trimmed.contains("allow(") {
        return None;
    }
    if trimmed.contains("dead_code") {
        return Some("#[allow(dead_code)]");
    }
    if trimmed.contains("clippy::too_many_arguments") {
        return Some("#[allow(clippy::too_many_arguments)]");
    }
    None
}

#[test]
fn magic_registry_and_production_hygiene() {
    let root = workspace_root();
    let mut rs_files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut rs_files);
    collect_rs_files(&root.join("apps"), &mut rs_files);
    rs_files.sort();

    let loc_allowlist: BTreeSet<&str> = PROD_LOC_ALLOWLIST.iter().copied().collect();
    let prod_file_set: BTreeSet<String> = collect_production_rs_files(&root)
        .into_iter()
        .map(|(rel, _)| rel)
        .collect();
    let mut violations = Vec::new();

    for path in &rs_files {
        let rel_path = path.strip_prefix(&root).unwrap_or(path);
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let all_lines: Vec<&str> = content.lines().collect();

        // 1. Magic Registry SSOT: zero raw `const *_MAGIC = b"GJ..." / b"GAMJA..."`
        //    outside `crates/model/src/binary/magic.rs`.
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

        if !prod_file_set.contains(&rel) {
            continue;
        }

        let prod_lines = extract_production_lines(&content);

        // 2. Zero prod `#[allow(dead_code)]` or `#[allow(clippy::too_many_arguments)]`.
        for (line_no, line) in &prod_lines {
            if let Some(attr) = contains_forbidden_prod_allow(line.trim()) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden production lint suppression `{attr}`"
                ));
            }
        }

        // 3. Production runtime files <= 620 prod LOC (excluding benchmark harness apps/bench/
        //    and explicit SIMD kernel allowlist).
        if !rel.starts_with("apps/bench/")
            && !loc_allowlist.contains(rel.as_str())
            && prod_lines.len() > MAX_PROD_FILE_LOC
        {
            violations.push(format!(
                "{rel}: {} production LOC exceeds {MAX_PROD_FILE_LOC}-LOC budget",
                prod_lines.len()
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "Magic registry / production hygiene violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn cfg_test_predicate_lexer_and_filename_exclusion_guards() {
    // D1: `#[cfg(all(not(test)))]` and other prod-reachable predicates MUST be scanned as prod.
    let d1_sample = r####"
        #[cfg(all(not(test)))]
        fn prod_all_not_test() {}

        #[cfg(not(test))]
        fn prod_not_test() {}

        #[cfg(all(not(test), unix))]
        fn prod_not_test_unix() {}

        #[cfg(any(test, feature = "fuzz"))]
        fn prod_any_feature() {}

        #[cfg(feature = "test")]
        fn prod_feature_named_test() {}

        #[cfg(test_helpers)]
        fn prod_unrelated_cfg_ident() {}

        #[cfg(test)]
        fn test_with_unbalanced_braces_in_literals() {
            let _ = "{{{";
            let _ = r#"{"#;
            let _ = '{';
            let _ = b'{';
            let _ = "café {{ 🦀";
            // {{{
            /* {{{ */
        }
        fn prod_after_open_brace_literals() {}

        #[cfg(test)]
        fn test_with_closing_braces_in_literals() {
            let _ = "}}}";
            let _ = r#"}"#;
            let _ = '}';
            /* } */
        }
        fn prod_after_close_brace_literals() {}

        #[cfg(test)]
        fn test_with_semi_in_comment_and_array() /* ; */ -> [u8; 2] {
            let _ = "hidden_test_body";
            [1, 2]
        }
        fn prod_after_semi_edge_case() {}

        const FAKE_CFG_IN_RAW: &str = r#"
#[cfg(test)]
"#;
        fn prod_after_fake_cfg_in_raw_string() {}

        /* #[cfg(test)] */
        fn prod_after_commented_cfg_attr() {}

        #[cfg( test )]
        fn hidden_spaced_cfg_test() {}

        #[cfg(all(
            test,
            unix
        ))]
        fn hidden_multiline_all_test() {}

        #[cfg(not(not(test)))]
        fn hidden_double_negated_test() {}

        #[cfg(any(test, all(test, unix)))]
        fn hidden_any_all_test() {}

        #[cfg(test)]
        mod hidden_semicolon_mod;
    "####;

    let prod_text: String = extract_production_lines(d1_sample)
        .into_iter()
        .map(|(_, line)| line)
        .collect::<Vec<_>>()
        .join("\n");

    for expected_prod in [
        "fn prod_all_not_test()",
        "fn prod_not_test()",
        "fn prod_not_test_unix()",
        "fn prod_any_feature()",
        "fn prod_feature_named_test()",
        "fn prod_unrelated_cfg_ident()",
        "fn prod_after_open_brace_literals()",
        "fn prod_after_close_brace_literals()",
        "fn prod_after_semi_edge_case()",
        "fn prod_after_fake_cfg_in_raw_string()",
        "fn prod_after_commented_cfg_attr()",
    ] {
        assert!(
            prod_text.contains(expected_prod),
            "D1 regression: expected production item `{expected_prod}` to be preserved"
        );
    }

    for expected_hidden in [
        "fn test_with_unbalanced_braces_in_literals()",
        "fn test_with_closing_braces_in_literals()",
        "hidden_test_body",
        "fn hidden_spaced_cfg_test()",
        "fn hidden_multiline_all_test()",
        "fn hidden_double_negated_test()",
        "fn hidden_any_all_test()",
        "mod hidden_semicolon_mod;",
    ] {
        assert!(
            !prod_text.contains(expected_hidden),
            "D1 regression: expected #[cfg(test)] item `{expected_hidden}` to be excluded"
        );
    }

    // Crate-level `#![cfg(...)]` inner attributes
    assert!(extract_production_lines("#![cfg(test)]\nfn hidden() {}").is_empty());
    assert!(extract_production_lines("#![cfg(all(test, unix))]\nfn hidden() {}").is_empty());
    let not_test_inner = extract_production_lines("#![cfg(not(test))]\nfn kept() {}");
    assert!(
        not_test_inner.iter().any(|(_, l)| l.contains("fn kept()")),
        "#![cfg(not(test))] file must be scanned as production"
    );
    let fake_inner =
        extract_production_lines("const S: &str = \"#![cfg(test)]\";\nfn kept_after_str() {}");
    assert!(
        fake_inner
            .iter()
            .any(|(_, l)| l.contains("fn kept_after_str()")),
        "#![cfg(test)] inside a string literal must not skip the file"
    );

    // D1 boundary-line preservation: production code sharing a line with a `#[cfg(test)]`
    // item (before, after, or on the closing brace line) must be preserved with exact line numbers.
    let boundary_sample = "\
fn prod_before_same_line() {} #[cfg(test)] fn hidden_inline() {} fn prod_after_same_line() {}
#[cfg(test)]
mod hidden_multiline {
    fn hidden_body() {}
} fn prod_on_closing_line() {}
fn prod_next_line() {}
";
    let boundary_lines = extract_production_lines(boundary_sample);
    assert_eq!(
        boundary_lines.iter().map(|(ln, _)| *ln).collect::<Vec<_>>(),
        vec![1, 5, 6],
        "D1 regression: exact line numbers must be preserved at cfg(test) boundaries: {boundary_lines:?}"
    );
    assert!(
        boundary_lines[0].1.contains("fn prod_before_same_line()")
            && boundary_lines[0].1.contains("fn prod_after_same_line()")
            && !boundary_lines[0].1.contains("hidden_inline"),
        "D1 regression: same-line production items must survive while cfg(test) span is stripped: {:?}",
        boundary_lines[0]
    );
    assert!(
        boundary_lines[1].1.contains("fn prod_on_closing_line()")
            && !boundary_lines[1].1.contains("hidden_body"),
        "D1 regression: production item on closing-brace line must survive: {:?}",
        boundary_lines[1]
    );
    assert!(
        boundary_lines[2].1.contains("fn prod_next_line()"),
        "D1 regression: following line must survive: {:?}",
        boundary_lines[2]
    );

    // D2: path exclusions apply only to non-production Cargo targets (`tests/`, `benches/`,
    // `examples/`); source modules under `src/` are classified by their `mod` declarations.
    assert!(
        !is_test_only_file("crates/table/src/test_helpers.rs")
            && !is_test_only_file("crates/table/src/test_support.rs")
            && !is_test_only_file("crates/table/src/test_support/mod.rs")
            && !is_test_only_file("crates/table/src/tests.rs")
            && !is_test_only_file("crates/table/src/foo_tests.rs"),
        "D2 regression: src/ modules must NOT be excluded by filename/directory name alone"
    );
    assert!(
        is_test_only_file("crates/table/tests/test_helpers.rs")
            && is_test_only_file("crates/table/benches/test_helpers.rs")
            && is_test_only_file("crates/table/examples/demo.rs"),
        "non-production Cargo target directories must remain excluded"
    );

    let mut mod_graph = std::collections::BTreeMap::new();
    mod_graph.insert(
        "crates/demo/src/lib.rs".to_owned(),
        r#"
            pub mod test_support;
            #[cfg(test)]
            pub(crate) mod gated_support;
            #[cfg(test)]
            #[path = "custom_tests.rs"]
            mod custom;
            pub mod prod_mod;
            pub mod foo;
            #[cfg(test)]
            #[path = "foo/inner/helper.rs"]
            mod test_alias_helper;
            #[cfg(test)]
            #[path = "custom_inline_dir/sub/prod.rs"]
            mod test_alias_nested;
        "#
        .to_owned(),
    );
    mod_graph.insert(
        "crates/demo/src/foo.rs".to_owned(),
        r#"
            mod inner {
                #[path = "helper.rs"]
                pub mod live;
            }
            #[path = "custom_inline_dir"]
            mod custom_inline {
                #[path = "sub"]
                mod nested {
                    #[path = "prod.rs"]
                    pub mod live;
                }
            }
            #[cfg(test)]
            mod test_inline {
                #[path = "only_test.rs"]
                mod t;
            }
        "#
        .to_owned(),
    );
    mod_graph.insert(
        "crates/demo/src/foo/inner/helper.rs".to_owned(),
        "pub fn shared_prod_helper() {}".to_owned(),
    );
    mod_graph.insert(
        "crates/demo/src/custom_inline_dir/sub/prod.rs".to_owned(),
        "pub fn nested_inline_prod() {}".to_owned(),
    );
    mod_graph.insert(
        "crates/demo/src/foo/test_inline/only_test.rs".to_owned(),
        "fn inline_only_test() {}".to_owned(),
    );
    mod_graph.insert(
        "crates/demo/src/test_support.rs".to_owned(),
        "pub fn ungated_helper() {}".to_owned(),
    );
    mod_graph.insert(
        "crates/demo/src/gated_support/mod.rs".to_owned(),
        "mod child_helper;".to_owned(),
    );
    mod_graph.insert(
        "crates/demo/src/gated_support/child_helper.rs".to_owned(),
        "pub fn transitive_test_only() {}".to_owned(),
    );
    mod_graph.insert(
        "crates/demo/src/custom_tests.rs".to_owned(),
        "fn custom_test() {}".to_owned(),
    );
    mod_graph.insert(
        "crates/demo/src/prod_mod.rs".to_owned(),
        "#[cfg(test)] mod tests;".to_owned(),
    );
    mod_graph.insert(
        "crates/demo/src/prod_mod/tests.rs".to_owned(),
        "fn unit_test() {}".to_owned(),
    );
    let excluded_mods = find_cfg_test_only_module_files(&mod_graph);
    assert!(
        !excluded_mods.contains("crates/demo/src/test_support.rs"),
        "D2 regression: ungated `pub mod test_support;` must NOT be excluded: {excluded_mods:?}"
    );
    assert!(
        !excluded_mods.contains("crates/demo/src/prod_mod.rs"),
        "D2 regression: production module must NOT be excluded: {excluded_mods:?}"
    );
    assert!(
        !excluded_mods.contains("crates/demo/src/foo/inner/helper.rs"),
        "D2 regression: non-root inline module explicit #[path] production edge must prevent test-only classification: {excluded_mods:?}"
    );
    assert!(
        !excluded_mods.contains("crates/demo/src/custom_inline_dir/sub/prod.rs"),
        "D2 regression: nested inline #[path] production edge must prevent test-only classification: {excluded_mods:?}"
    );
    for expected_test_only in [
        "crates/demo/src/gated_support/mod.rs",
        "crates/demo/src/gated_support/child_helper.rs",
        "crates/demo/src/custom_tests.rs",
        "crates/demo/src/prod_mod/tests.rs",
        "crates/demo/src/foo/test_inline/only_test.rs",
    ] {
        assert!(
            excluded_mods.contains(expected_test_only),
            "D2 regression: #[cfg(test)]-declared module `{expected_test_only}` must be excluded: {excluded_mods:?}"
        );
    }
}
