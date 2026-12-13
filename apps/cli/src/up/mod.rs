//! Local Docker Compose bootstrap (`gamja up`, `gamja down`, `gamja status`).
//!
//! Wraps the canonical `tools/deploy/docker/compose*.yaml` definitions with automatic join-token
//! issuance (`gamja-controller join-token issue`, TTL 900s, single use), idempotent restarts,
//! ownership-bound resource labels, and strict secret redaction.

mod args;
mod bootstrap;
mod compose_yaml;
mod direct_tls;
mod down_status;
mod pki_check;
mod runner;
mod runner_parse;
mod spec;
mod state;
#[cfg(test)]
mod tests;
mod volume_probe;

use crate::output::OutputFormat;
use args::{DOWN_USAGE, STATUS_USAGE, UP_USAGE, parse_down_args, parse_status_args, parse_up_args};
pub use args::{DownArgs, StatusArgs, UpArgs};
use bootstrap::{
    EnrollmentState, check_workload_enrollment, ensure_initialized_targets, index_project_volumes,
};
use contracts::controller::PeerRole;
pub use down_status::{execute_down, execute_status};
use model::{Error, Result};
use pki::cert_pem_sha256_pin;
use runner::{
    ComposeContext, ComposeRunner, ContainerStatus, DEFAULT_CLI_IMAGE, DockerComposeRunner,
    JoinTokenIssueParams, ProjectVolume,
};
use serde::Serialize;
use spec::{
    CONTROLLER_PKI_DIR_IN_CONTAINER, JOIN_TOKEN_MAX_USES, JOIN_TOKEN_TTL_SECS, OptionalService,
    ServiceSpec, StackProfile, compose_project_name, discover_compose_dir, enabled_workloads,
    render_owner_override_yaml, resolve_existing_compose_dir, resolve_service_token_env_keys,
    validate_with_services,
};
use state::{
    EnvFile, OWNER_OVERRIDE_FILE_NAME, StackEndpoints, StackState, default_state_dir,
    derive_endpoints, generate_owner_id, has_local_state_dir, prepare_state_env,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::{Path, PathBuf},
};

/// Verified inventory of Docker volumes belonging to a Compose project.
pub(crate) struct ProjectInventory {
    pub volumes: Vec<ProjectVolume>,
}

/// Output summary printed by `gamja up` (zero tokens or secret passwords).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UpSummary {
    pub profile: String,
    pub project: String,
    pub state_dir: PathBuf,
    pub user_console_url: String,
    pub admin_console_url: String,
    pub s3_endpoint: String,
    pub admin_login_user: String,
    pub admin_password_file: PathBuf,
    pub started_services: Vec<String>,
    pub tokens_issued_count: usize,
    pub all_healthy: bool,
}

/// Output summary printed by `gamja down`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DownSummary {
    pub profile: String,
    pub project: String,
    pub state_dir: PathBuf,
    pub stopped: bool,
    pub volumes_removed: bool,
    pub state_purged: bool,
    pub env_preserved: bool,
}

/// Output summary printed by local `gamja status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LocalStatusSummary {
    pub mode: &'static str,
    pub profile: String,
    pub project: String,
    pub state_dir: PathBuf,
    pub all_healthy: bool,
    pub healthy_count: usize,
    pub expected_count: usize,
    pub user_console_url: String,
    pub admin_console_url: String,
    pub s3_endpoint: String,
    pub admin_password_file: PathBuf,
    pub services: Vec<ServiceHealthRow>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ServiceHealthRow {
    pub service: String,
    pub state: String,
    pub health: String,
    pub status: String,
}

/// Return true if the default local state directory already has a bootstrapped stack.
pub fn has_default_local_state() -> bool {
    has_local_state_dir(&default_state_dir())
}

pub fn run_up(args: &[OsString], format: OutputFormat) -> Result<()> {
    if args.first().and_then(|s| s.to_str()) == Some("--internal-probe") {
        return volume_probe::run_internal_probe(&args[1..]);
    }
    let Some(parsed) = parse_up_args(args)? else {
        println!("{UP_USAGE}");
        return Ok(());
    };
    let runner = DockerComposeRunner::default();
    let summary = execute_up(&runner, &parsed)?;
    format.present(&summary)
}

pub fn run_down(args: &[OsString], format: OutputFormat) -> Result<()> {
    let Some(parsed) = parse_down_args(args)? else {
        println!("{DOWN_USAGE}");
        return Ok(());
    };
    let runner = DockerComposeRunner::default();
    let summary = execute_down(&runner, &parsed)?;
    format.present(&summary)
}

pub fn run_status(args: &[OsString], format: OutputFormat) -> Result<()> {
    let Some(parsed) = parse_status_args(args)? else {
        println!("{STATUS_USAGE}");
        return Ok(());
    };
    let runner = DockerComposeRunner::default();
    let summary = execute_status(&runner, &parsed)?;
    format.present(&summary)
}

/// Verify that every Docker container and volume currently present for `project` is owned by
/// `expected_owner_id` (or that NO resources exist when `expected_owner_id` is `None`).
///
/// Fails closed with `Error::Conflict` before any state write, Docker mutation, or status report
/// if another state directory or Docker context owns the project.
pub(crate) fn verify_project_ownership(
    runner: &dyn ComposeRunner,
    project: &str,
    expected_owner_id: Option<&str>,
    state_dir: &Path,
) -> Result<ProjectInventory> {
    let volumes = runner.list_project_volumes(project)?;
    let containers = runner.list_project_containers(project)?;

    match expected_owner_id {
        None => {
            if !volumes.is_empty() || !containers.is_empty() {
                return Err(Error::Conflict(
                    format!(
                        "Docker Compose project `{project}` already has existing containers or volumes, but state directory `{}` has no `state.json` claiming ownership; pass the owning `--dir`, select a distinct `--project`, or remove the existing project first",
                        state_dir.display(),
                    )
                    .into(),
                ));
            }
        }
        Some(owner_id) => {
            for vol in &volumes {
                if vol.owner_id.as_deref() != Some(owner_id) {
                    return Err(Error::Conflict(
                        format!(
                            "Docker volume `{}` in project `{project}` is not owned by state directory `{}` (expected owner `{owner_id}`, found `{}`); refusing to access or mutate a project owned by another state directory or Docker context",
                            vol.docker_name,
                            state_dir.display(),
                            vol.owner_id.as_deref().unwrap_or("<unlabeled>"),
                        )
                        .into(),
                    ));
                }
            }
            for ctr in &containers {
                if ctr.owner_id.as_deref() != Some(owner_id) {
                    return Err(Error::Conflict(
                        format!(
                            "Docker container `{}` in project `{project}` is not owned by state directory `{}` (expected owner `{owner_id}`, found `{}`); refusing to access or mutate a project owned by another state directory or Docker context",
                            ctr.name,
                            state_dir.display(),
                            ctr.owner_id.as_deref().unwrap_or("<unlabeled>"),
                        )
                        .into(),
                    ));
                }
            }
        }
    }

    Ok(ProjectInventory { volumes })
}

pub fn execute_up(runner: &dyn ComposeRunner, args: &UpArgs) -> Result<UpSummary> {
    // 1. Check Docker Engine and Compose v2.
    runner.check_docker()?;

    let state_dir = args.state_dir.clone().unwrap_or_else(default_state_dir);
    let abs_state_dir = state::canonicalize_best_effort(&state_dir);
    // Canonical lock order: acquire the state-directory lock before reading `state.json` or
    // acquiring the Docker project lock so concurrent first-time `up` calls with different
    // `--project` names cannot race to claim the same empty directory.
    let _state_guard = state::lock_state_dir(&abs_state_dir)?;
    let saved = StackState::load(&abs_state_dir)?;
    let project_guard;

    // Reject incompatible profile/project/compose-dir transitions AND verify live Docker resource
    // ownership BEFORE mutating any state file or Docker resource.
    let (owner_id, profile, compose_dir, project, prior_owned_files, initial_inventory) =
        if let Some(existing) = saved.as_ref() {
            if let Some(requested_profile) = args.profile
                && requested_profile != existing.profile
            {
                return Err(Error::Conflict(
                    format!(
                        "state directory `{}` is already initialized for profile `{}` and cannot be switched to `{}`; use a separate `--dir` or run `gamja down --volumes --purge` first",
                        state_dir.display(),
                        existing.profile.as_str(),
                        requested_profile.as_str(),
                    )
                    .into(),
                ));
            }
            if let Some(requested_project) = args.project.as_deref()
                && requested_project != existing.project
            {
                return Err(Error::Conflict(
                    format!(
                        "state directory `{}` owns Compose project `{}` and cannot target `{}`; pass matching `--project` or use a separate `--dir`",
                        state_dir.display(),
                        existing.project,
                        requested_project,
                    )
                    .into(),
                ));
            }
            let compose_dir = resolve_existing_compose_dir(
                args.compose_dir.as_deref(),
                &existing.compose_dir,
                &state_dir,
            )?;
            project_guard = runner.lock_project(&existing.project)?;
            let inventory = verify_project_ownership(
                runner,
                &existing.project,
                Some(&existing.owner_id),
                &state_dir,
            )?;
            (
                existing.owner_id.clone(),
                existing.profile,
                compose_dir,
                existing.project.clone(),
                existing.owned_files.clone(),
                inventory,
            )
        } else {
            let profile = args.profile.unwrap_or(StackProfile::Default);
            let compose_dir = discover_compose_dir(args.compose_dir.as_deref())?;
            let project = args
                .project
                .clone()
                .unwrap_or_else(|| compose_project_name(&compose_dir));
            project_guard = runner.lock_project(&project)?;
            let inventory = verify_project_ownership(runner, &project, None, &state_dir)?;
            let owner_id = generate_owner_id()?;
            (
                owner_id,
                profile,
                compose_dir,
                project,
                BTreeSet::new(),
                inventory,
            )
        };

    if StackState::load(&abs_state_dir)? != saved {
        return Err(Error::Conflict(
            "local stack state changed during project acquisition".into(),
        ));
    }
    let with = merge_with_services(saved.as_ref().map(|s| s.with.as_slice()), &args.with);
    validate_with_services(&compose_dir, &with)?;

    let workloads = enabled_workloads(profile, &with);

    let owner_override_path = abs_state_dir.join(OWNER_OVERRIDE_FILE_NAME);
    let pending_override_sha = saved
        .as_ref()
        .and_then(|s| s.pending_owner_override_sha256.as_deref());
    state::validate_owner_override_path(
        &owner_override_path,
        &prior_owned_files,
        pending_override_sha,
    )?;

    let mut ctx = ComposeContext {
        compose_dir: compose_dir.clone(),
        env_file: state::compose_env_path(&abs_state_dir, &compose_dir)?,
        project: project.clone(),
        profile,
        with: with.clone(),
        cli_image: DEFAULT_CLI_IMAGE.to_owned(),
        owner_override_file: None,
        project_lock: Some(project_guard.into()),
    };
    // Carry forward recorded identities for existing workloads so later invocations preserve
    // enrolled node IDs even if original interpolation inputs change; resolve only new workloads.
    let mut effective_node_ids = saved
        .as_ref()
        .map(|s| s.node_ids.clone())
        .unwrap_or_default();
    let unresolved_workloads: Vec<ServiceSpec> = workloads
        .iter()
        .copied()
        .filter(|w| !effective_node_ids.contains_key(w.service))
        .collect();
    if !unresolved_workloads.is_empty() {
        effective_node_ids.extend(runner.resolve_node_ids(&ctx, &unresolved_workloads)?);
    }
    let owner_override_yaml =
        render_owner_override_yaml(&compose_dir, profile, &owner_id, &effective_node_ids)?;

    let (pending_direct_tls_files, pending_owner_override_sha256, staging) = match saved {
        Some(state) => (
            state.pending_direct_tls_files,
            state.pending_owner_override_sha256,
            state.staging,
        ),
        None => (BTreeSet::new(), None, None),
    };
    let mut stack_state = StackState {
        owner_id,
        profile,
        with,
        compose_dir,
        project: project.clone(),
        owned_files: prior_owned_files,
        pending_direct_tls_files,
        node_ids: effective_node_ids.clone(),
        pending_owner_override_sha256,
        staging,
    };
    let mut prepared = prepare_state_env(
        &abs_state_dir,
        &mut stack_state,
        &workloads,
        &effective_node_ids,
    )?;
    let owner_override_path =
        state::publish_owner_override(&abs_state_dir, &mut stack_state, &owner_override_yaml)?;

    ctx.env_file = prepared.env_path.clone();
    ctx.cli_image = resolve_cli_image(&prepared.env_file);
    ctx.owner_override_file = Some(owner_override_path);

    let mut started_services = Vec::new();
    let mut tokens_issued_count = 0usize;

    let ps_by_service = index_ps(runner.compose_ps(&ctx)?);
    let mut existing_volumes = index_project_volumes(&initial_inventory.volumes);

    // Verify initialized state across every required init target (including all 3 HA controller
    // volumes), safely recovering genuinely empty/uninitialized targets and refusing to overwrite
    // partial or existing storage.
    ensure_initialized_targets(runner, &ctx, profile, &mut existing_volumes)?;

    // 3. Start controller(s) if not already running and healthy, and wait for health.
    let controllers_to_start: Vec<&str> = profile
        .controller_services()
        .iter()
        .copied()
        .filter(|svc| {
            !ps_by_service
                .get(*svc)
                .is_some_and(ContainerStatus::is_running_healthy)
        })
        .collect();
    if !controllers_to_start.is_empty() {
        runner.compose_up_wait(&ctx, &controllers_to_start, args.timeout_secs)?;
        started_services.extend(controllers_to_start.iter().map(|s| (*s).to_owned()));
    }

    // 4. Identify stopped/missing workloads; issue join tokens ONLY when the service lacks valid
    //    committed PKI bound to the active cluster CA, role, and effective node_id.
    let workloads_to_start: Vec<ServiceSpec> = workloads
        .iter()
        .copied()
        .filter(|svc| {
            !ps_by_service
                .get(svc.service)
                .is_some_and(ContainerStatus::is_running_healthy)
        })
        .collect();

    if !workloads_to_start.is_empty() {
        if profile.has_controller() {
            let controller_svc = profile.controller_exec_service().ok_or_else(|| {
                Error::backend_message("controller profile missing exec service".to_owned())
            })?;
            let seeds = profile.controller_seeds().ok_or_else(|| {
                Error::backend_message("controller profile missing seeds URL".to_owned())
            })?;

            existing_volumes = index_project_volumes(&runner.list_project_volumes(&project)?);
            let controller_ca_pem = runner.read_controller_ca_pem(
                &ctx,
                controller_svc,
                CONTROLLER_PKI_DIR_IN_CONTAINER,
            )?;
            let cluster_ca_pin = cert_pem_sha256_pin(&controller_ca_pem).map_err(|_| {
                Error::backend_message("active controller CA certificate PEM is invalid".to_owned())
            })?;

            let token_keys = resolve_service_token_env_keys(&ctx.compose_dir, profile)?;
            let mut env_dirty = false;
            for svc in &workloads_to_start {
                let effective_node_id = effective_node_ids.get(svc.service).ok_or_else(|| {
                    Error::backend_message(format!(
                        "Compose identity missing for `{}`",
                        svc.service
                    ))
                })?;
                if matches!(
                    check_workload_enrollment(
                        runner,
                        &ctx,
                        svc,
                        effective_node_id,
                        &existing_volumes,
                        &cluster_ca_pin,
                    )?,
                    EnrollmentState::NeedsEnrollment
                ) {
                    let env_key = token_keys.get(svc.service).ok_or_else(|| {
                        Error::backend_message(format!(
                            "compose files missing GAMJA_JOIN_TOKEN env interpolation for `{}`",
                            svc.service
                        ))
                    })?;
                    let token = runner.exec_join_token_issue(
                        &ctx,
                        &JoinTokenIssueParams {
                            controller_service: controller_svc,
                            seeds,
                            pki_dir: CONTROLLER_PKI_DIR_IN_CONTAINER,
                            role: svc.role,
                            node_id: effective_node_id,
                            ttl_secs: JOIN_TOKEN_TTL_SECS,
                            max_uses: JOIN_TOKEN_MAX_USES,
                        },
                    )?;
                    env_dirty |= prepared.env_file.set(env_key, &token);
                    tokens_issued_count += 1;
                }
            }
            if env_dirty {
                prepared.env_file.write_atomic(&prepared.env_path)?;
            }
        }

        // 5. Start only the services that are not already running & healthy, staged by dependency
        //    tier (storage agents -> credential authorities -> stateless gateways/edge) so
        //    read-only gateways never race `_gamja.auth.sessions` initialization during `--wait`.
        for tier in 0..=2u8 {
            let names: Vec<&str> = workloads_to_start
                .iter()
                .filter(|s| workload_startup_tier(s.role) == tier)
                .map(|s| s.service)
                .collect();
            if names.is_empty() {
                continue;
            }
            runner.compose_up_wait(&ctx, &names, args.timeout_secs)?;
            started_services.extend(names.iter().map(|s| (*s).to_owned()));
        }
    }

    // 6. Derive endpoints (file path only for admin password, never the secret) and return summary.
    let endpoints: StackEndpoints = derive_endpoints(&prepared.env_file, &prepared.admin_pw_path);
    Ok(UpSummary {
        profile: profile.as_str().to_owned(),
        project,
        state_dir: abs_state_dir,
        user_console_url: endpoints.user_console_url,
        admin_console_url: endpoints.admin_console_url,
        s3_endpoint: endpoints.s3_endpoint,
        admin_login_user: endpoints.admin_login_user,
        admin_password_file: endpoints.admin_password_file,
        started_services,
        tokens_issued_count,
        all_healthy: true,
    })
}

/// Ordered startup tiers for non-controller workloads so storage agents and writable credential
/// authorities (`gamja-id`, consoles) initialize `_gamja.auth.sessions` before read-only
/// stateless protocol gateways boot via `Authority::open_readonly`.
const fn workload_startup_tier(role: PeerRole) -> u8 {
    match role {
        PeerRole::Agent => 0,
        PeerRole::IdVault | PeerRole::Console => 1,
        _ => 2,
    }
}

pub(crate) fn resolve_cli_image(env_file: &EnvFile) -> String {
    env_file
        .get("GAMJA_CLI_IMAGE")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_CLI_IMAGE.to_owned())
}

pub(crate) fn paths_match(a: &Path, b: &Path) -> bool {
    let ca = a.canonicalize().unwrap_or_else(|_| a.to_path_buf());
    let cb = b.canonicalize().unwrap_or_else(|_| b.to_path_buf());
    ca == cb
}

pub(crate) fn index_ps(items: Vec<ContainerStatus>) -> BTreeMap<String, ContainerStatus> {
    items
        .into_iter()
        .map(|item| (item.service.clone(), item))
        .collect()
}

fn merge_with_services(
    saved: Option<&[OptionalService]>,
    explicit: &[OptionalService],
) -> Vec<OptionalService> {
    let mut set = BTreeSet::new();
    let mut out = Vec::new();
    if let Some(prev) = saved {
        for &s in prev {
            if set.insert(s) {
                out.push(s);
            }
        }
    }
    for &s in explicit {
        if set.insert(s) {
            out.push(s);
        }
    }
    out
}
