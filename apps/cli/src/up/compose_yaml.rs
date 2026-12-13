//! Compose YAML inspection, directory discovery, owner-label override rendering, and
//! Compose-compatible env-interpolation resolution (SSOT).

use super::{
    paths_match,
    runner::BOOTSTRAP_OWNER_LABEL,
    spec::{DEFAULT_PROJECT_NAME, OptionalService, StackProfile},
};
#[cfg(test)]
use super::{spec::ServiceSpec, state::EnvFile};
use contracts::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    path::{Path, PathBuf},
};

/// Read each service's `GAMJA_JOIN_TOKEN: ${<ENV_KEY>:-}` variable name directly from the
/// active `tools/deploy/docker/compose*.yaml` files (SSOT).
pub fn resolve_service_token_env_keys(
    compose_dir: &Path,
    profile: StackProfile,
) -> Result<BTreeMap<String, String>> {
    let mut keys = BTreeMap::new();
    for file in profile.compose_files() {
        let raw = model::fs::read_text(&compose_dir.join(file), MAX_CONFIG_BYTES)?;
        extract_compose_service_env(&raw, "GAMJA_JOIN_TOKEN:", &mut |svc, val| {
            if let Some(var) = extract_compose_env_var(val) {
                keys.insert(svc.to_owned(), var.to_owned());
            }
        });
    }
    Ok(keys)
}

/// Resolve each workload's effective `GAMJA_NODE_ID` directly from the active Compose YAML files
/// evaluated against the Compose-compatible resolved `<state-dir>/.env` values (SSOT), validating
/// every node ID before any state or Docker mutation.
#[cfg(test)]
pub fn resolve_service_node_ids(
    compose_dir: &Path,
    profile: StackProfile,
    workloads: &[ServiceSpec],
    env_file: &EnvFile,
) -> Result<BTreeMap<String, String>> {
    let resolved_env = env_file.resolve_all()?;
    let mut raw_exprs = BTreeMap::new();
    for file in profile.compose_files() {
        let raw = model::fs::read_text(&compose_dir.join(file), MAX_CONFIG_BYTES)?;
        extract_compose_service_env(&raw, "GAMJA_NODE_ID:", &mut |svc, val| {
            raw_exprs.insert(svc.to_owned(), val.to_owned());
        });
    }
    let mut resolved = BTreeMap::new();
    for svc in workloads {
        let node_id = match raw_exprs.get(svc.service) {
            Some(expr) => eval_compose_env_expr(expr, &resolved_env),
            None => svc.node_id.to_owned(),
        };
        pki::validate_node_id(&node_id).map_err(|_| {
            Error::InvalidArgument(
                format!(
                    "invalid effective GAMJA_NODE_ID `{node_id}` for service `{}`",
                    svc.service
                )
                .into(),
            )
        })?;
        resolved.insert(svc.service.to_owned(), node_id);
    }
    Ok(resolved)
}

/// Render a Compose override YAML file that binds every service container and named volume
/// defined in `profile.compose_files()` to `io.gamja.bootstrap.owner=<owner_id>`.
pub fn render_owner_override_yaml(
    compose_dir: &Path,
    profile: StackProfile,
    owner_id: &str,
    node_ids: &BTreeMap<String, String>,
) -> Result<String> {
    let mut services = BTreeSet::new();
    let mut volumes = BTreeSet::new();
    for file in profile.compose_files() {
        let raw = model::fs::read_text(&compose_dir.join(file), MAX_CONFIG_BYTES)?;
        collect_top_level_mapping_keys(&raw, "services:", &mut services);
        collect_top_level_mapping_keys(&raw, "volumes:", &mut volumes);
    }
    let mut out = String::new();
    if !services.is_empty() {
        out.push_str("services:\n");
        for svc in &services {
            let _ = writeln!(out, "  {svc}:");
            out.push_str("    labels:\n");
            let _ = writeln!(out, "      {BOOTSTRAP_OWNER_LABEL}: \"{owner_id}\"");
            // Keep identity fixed when bootstrap later adds generated environment values.
            if let Some(node_id) = node_ids.get(svc) {
                out.push_str("    environment:\n");
                let _ = writeln!(out, "      GAMJA_NODE_ID: \"{node_id}\"");
            }
        }
    }
    if !volumes.is_empty() {
        out.push_str("volumes:\n");
        for vol in &volumes {
            let _ = writeln!(out, "  {vol}:");
            out.push_str("    labels:\n");
            let _ = writeln!(out, "      {BOOTSTRAP_OWNER_LABEL}: \"{owner_id}\"");
        }
    }
    Ok(out)
}

/// Verify that every `--with` service is actually defined in `<compose_dir>/compose.yaml`.
pub fn validate_with_services(compose_dir: &Path, with: &[OptionalService]) -> Result<()> {
    if with.is_empty() {
        return Ok(());
    }
    let compose_path = compose_dir.join("compose.yaml");
    let raw = model::fs::read_text(&compose_path, MAX_CONFIG_BYTES)?;
    for &extra in with {
        let svc = extra.service_spec().service;
        if !compose_yaml_defines_service(&raw, svc) {
            return Err(Error::InvalidArgument(
                format!(
                    "optional service `{}` ({svc}) is not defined in {}",
                    extra.compose_profile(),
                    compose_path.display()
                )
                .into(),
            ));
        }
    }
    Ok(())
}

/// Return true if `compose.yaml` defines `service` under its top-level `services:` mapping.
pub fn compose_yaml_defines_service(yaml: &str, service: &str) -> bool {
    let mut services = BTreeSet::new();
    collect_top_level_mapping_keys(yaml, "services:", &mut services);
    services.contains(service)
}

/// Parse the top-level `name:` field from `compose.yaml`, falling back to `gamja-msa`.
pub fn compose_project_name(compose_dir: &Path) -> String {
    let compose_path = compose_dir.join("compose.yaml");
    let Ok(raw) = model::fs::read_text(&compose_path, MAX_CONFIG_BYTES) else {
        return DEFAULT_PROJECT_NAME.to_owned();
    };
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("name:") {
            let name = rest.trim().trim_matches('"').trim_matches('\'');
            if !name.is_empty() {
                return name.to_owned();
            }
        }
    }
    DEFAULT_PROJECT_NAME.to_owned()
}

/// Locate the `tools/deploy/docker` directory containing `compose.yaml` for a newly initialized stack.
pub fn discover_compose_dir(explicit: Option<&Path>) -> Result<PathBuf> {
    let env_dir = read_env_compose_dir();
    discover_compose_dir_with_env(explicit, env_dir.as_deref())
}

pub(crate) fn discover_compose_dir_with_env(
    explicit: Option<&Path>,
    env_dir: Option<&Path>,
) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        return validate_compose_dir(dir);
    }
    if let Some(dir) = env_dir {
        return validate_compose_dir(dir);
    }
    if let Ok(cwd) = std::env::current_dir()
        && let Some(found) = search_ancestors_for_compose(&cwd)
    {
        return Ok(found);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
        && let Some(found) = search_ancestors_for_compose(parent)
    {
        return Ok(found);
    }
    Err(Error::InvalidArgument(
        "could not locate tools/deploy/docker/compose.yaml (run inside the gamja repository or pass --compose-dir <dir>)"
            .into(),
    ))
}

/// Resolve and enforce the saved compose-directory binding for an existing managed stack.
///
/// Rejects ANY mismatch whether supplied via `--compose-dir` or ambient `GAMJA_COMPOSE_DIR`,
/// and never falls back to cwd/exe discovery to silently rebind an existing stack.
pub fn resolve_existing_compose_dir(
    explicit: Option<&Path>,
    saved_compose_dir: &Path,
    state_dir: &Path,
) -> Result<PathBuf> {
    let env_dir = read_env_compose_dir();
    resolve_existing_compose_dir_with_env(
        explicit,
        env_dir.as_deref(),
        saved_compose_dir,
        state_dir,
    )
}

pub(crate) fn resolve_existing_compose_dir_with_env(
    explicit: Option<&Path>,
    env_dir: Option<&Path>,
    saved_compose_dir: &Path,
    state_dir: &Path,
) -> Result<PathBuf> {
    if let Some(requested) = explicit {
        let resolved = validate_compose_dir(requested)?;
        if !paths_match(&resolved, saved_compose_dir) {
            return Err(Error::Conflict(
                format!(
                    "state directory `{}` is bound to compose directory `{}` and cannot switch to `{}`",
                    state_dir.display(),
                    saved_compose_dir.display(),
                    resolved.display(),
                )
                .into(),
            ));
        }
        return Ok(resolved);
    }
    if let Some(env_requested) = env_dir {
        let resolved = validate_compose_dir(env_requested)?;
        if !paths_match(&resolved, saved_compose_dir) {
            return Err(Error::Conflict(
                format!(
                    "state directory `{}` is bound to compose directory `{}` and conflicts with `GAMJA_COMPOSE_DIR={}`",
                    state_dir.display(),
                    saved_compose_dir.display(),
                    resolved.display(),
                )
                .into(),
            ));
        }
        return Ok(resolved);
    }
    validate_compose_dir(saved_compose_dir).map_err(|_| {
        Error::Conflict(
            format!(
                "state directory `{}` is bound to compose directory `{}`, which no longer contains compose.yaml; restore it or pass a separate `--dir`",
                state_dir.display(),
                saved_compose_dir.display(),
            )
            .into(),
        )
    })
}

fn read_env_compose_dir() -> Option<PathBuf> {
    std::env::var("GAMJA_COMPOSE_DIR")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn collect_top_level_mapping_keys(yaml: &str, section_header: &str, out: &mut BTreeSet<String>) {
    let mut in_section = false;
    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            in_section = trimmed == section_header;
            continue;
        }
        if in_section
            && let Some(after_indent) = line.strip_prefix("  ")
            && !after_indent.starts_with(' ')
            && let Some(key) = after_indent.trim_end().strip_suffix(':')
            && !key.is_empty()
        {
            out.insert(key.to_owned());
        }
    }
}

fn extract_compose_service_env(yaml: &str, env_prefix: &str, on_match: &mut dyn FnMut(&str, &str)) {
    let mut in_services = false;
    let mut current_service: Option<&str> = None;
    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            in_services = trimmed == "services:";
            current_service = None;
            continue;
        }
        if !in_services {
            continue;
        }
        if let Some(after_two) = line.strip_prefix("  ")
            && !after_two.starts_with(' ')
            && let Some(svc) = after_two.trim_end().strip_suffix(':')
        {
            current_service = Some(svc);
            continue;
        }
        if let Some(svc) = current_service
            && let Some(rest) = trimmed.strip_prefix(env_prefix)
        {
            on_match(svc, rest.trim());
        }
    }
}

#[cfg(test)]
fn eval_compose_env_expr(expr: &str, resolved_env: &BTreeMap<String, String>) -> String {
    let unquoted = strip_matching_quotes(expr.trim());
    super::state::interpolate_env_str(unquoted, resolved_env)
}

fn strip_matching_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn extract_compose_env_var(expr: &str) -> Option<&str> {
    let inner = strip_matching_quotes(expr.trim())
        .strip_prefix("${")?
        .strip_suffix('}')?;
    let name = inner
        .split_once(":-")
        .or_else(|| inner.split_once('-'))
        .map_or(inner, |(k, _)| k)
        .trim();
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    Some(name)
}

fn validate_compose_dir(dir: &Path) -> Result<PathBuf> {
    let compose = dir.join("compose.yaml");
    if !compose.is_file() {
        return Err(Error::InvalidArgument(
            format!("compose directory missing compose.yaml: {}", dir.display()).into(),
        ));
    }
    Ok(dir.canonicalize().or_else(|_| std::path::absolute(dir))?)
}

fn search_ancestors_for_compose(start: &Path) -> Option<PathBuf> {
    for ancestor in start.ancestors() {
        if ancestor.join("compose.yaml").is_file() && ancestor.join(".env.example").is_file() {
            return Some(
                ancestor
                    .canonicalize()
                    .unwrap_or_else(|_| ancestor.to_path_buf()),
            );
        }
        let nested = ancestor.join("tools/deploy/docker");
        if nested.join("compose.yaml").is_file() {
            return Some(nested.canonicalize().unwrap_or(nested));
        }
    }
    None
}
