//! Local Docker Compose bootstrap (`gamja up`, `gamja down`, `gamja status`).
//!
//! Wraps the canonical `tools/deploy/docker/compose*.yaml` definitions with automatic join-token
//! issuance (`gamja-controller join-token issue`, TTL 900s, single use), idempotent restarts,
//! ownership-bound resource labels, and strict secret redaction.

mod args;
mod bootstrap;
mod compose_yaml;
mod direct_tls;
mod runner;
mod spec;
mod state;
mod volume_probe;

use crate::output::OutputFormat;
use args::{DOWN_USAGE, STATUS_USAGE, UP_USAGE, parse_down_args, parse_status_args, parse_up_args};
pub use args::{DownArgs, StatusArgs, UpArgs};
use bootstrap::{
    EnrollmentState, check_workload_enrollment, ensure_initialized_targets, index_project_volumes,
};
use contracts::controller::PeerRole;
use model::{Error, Result};
use pki::cert_pem_sha256_pin;
use runner::{
    ComposeContext, ContainerStatus, DEFAULT_CLI_IMAGE, DockerComposeRunner, JoinTokenIssueParams,
    ProjectVolume,
};
use serde::Serialize;
use spec::{
    CONTROLLER_PKI_DIR_IN_CONTAINER, JOIN_TOKEN_MAX_USES, JOIN_TOKEN_TTL_SECS, OptionalService,
    ServiceSpec, StackProfile, compose_project_name, compose_yaml_defines_service,
    discover_compose_dir, enabled_workloads, render_owner_override_yaml,
    resolve_existing_compose_dir, resolve_service_token_env_keys, validate_with_services,
};
use state::{
    ENV_FILE_NAME, EnvFile, OWNER_OVERRIDE_FILE_NAME, StackEndpoints, StackState,
    default_state_dir, derive_endpoints, generate_owner_id, has_local_state_dir,
    owned_override_path, prepare_state_env, purge_state_dir, resolve_admin_password_path,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::File,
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
    format.present(&execute_up(&DockerComposeRunner::default(), &parsed)?)
}

pub fn run_down(args: &[OsString], format: OutputFormat) -> Result<()> {
    let Some(parsed) = parse_down_args(args)? else {
        println!("{DOWN_USAGE}");
        return Ok(());
    };
    format.present(&execute_down(&DockerComposeRunner::default(), &parsed)?)
}

pub fn run_status(args: &[OsString], format: OutputFormat) -> Result<()> {
    let Some(parsed) = parse_status_args(args)? else {
        println!("{STATUS_USAGE}");
        return Ok(());
    };
    format.present(&execute_status(&DockerComposeRunner::default(), &parsed)?)
}

/// Verify that every Docker container and volume currently present for `project` is owned by
/// `expected_owner_id` (or that NO resources exist when `expected_owner_id` is `None`).
///
/// Fails closed with `Error::Conflict` before any state write, Docker mutation, or status report
/// if another state directory or Docker context owns the project.
pub(crate) fn verify_project_ownership(
    runner: &DockerComposeRunner,
    project: &str,
    expected_owner_id: Option<&str>,
    state_dir: &Path,
) -> Result<ProjectInventory> {
    let volumes = runner.list_project_volumes(project)?;
    let containers = runner.list_project_containers(project)?;

    match expected_owner_id {
        None if !volumes.is_empty() || !containers.is_empty() => Err(Error::Conflict(
            format!(
                "Docker Compose project `{project}` already has existing containers or volumes, but state directory `{}` has no `state.json` claiming ownership; pass the owning `--dir`, select a distinct `--project`, or remove the existing project first",
                state_dir.display(),
            )
            .into(),
        )),
        None => Ok(ProjectInventory { volumes }),
        Some(owner_id) => {
            let check = |kind: &str, name: &str, actual: Option<&str>| {
                if actual == Some(owner_id) {
                    return Ok(());
                }
                Err(Error::Conflict(
                    format!(
                        "Docker {kind} `{name}` in project `{project}` is not owned by state directory `{}` (expected owner `{owner_id}`, found `{}`); refusing to access or mutate a project owned by another state directory or Docker context",
                        state_dir.display(),
                        actual.unwrap_or("<unlabeled>"),
                    )
                    .into(),
                ))
            };
            for vol in &volumes {
                check("volume", &vol.docker_name, vol.owner_id.as_deref())?;
            }
            for ctr in &containers {
                check("container", &ctr.name, ctr.owner_id.as_deref())?;
            }
            Ok(ProjectInventory { volumes })
        }
    }
}

struct AcquiredProject {
    _state_guard: File,
    project_guard: File,
    abs_state_dir: PathBuf,
    compose_dir: PathBuf,
    project: String,
    profile: StackProfile,
    owner_id: String,
    saved: Option<StackState>,
    inventory: ProjectInventory,
}

/// Resolve state directory, acquire the canonical state -> project lock order, revalidate
/// `state.json` under both locks, and verify live Docker resource ownership once for every
/// `up`, `down`, and `status` operation.
fn acquire_project(
    runner: &DockerComposeRunner,
    state_dir: Option<&Path>,
    requested_profile: Option<StackProfile>,
    requested_project: Option<&str>,
    requested_compose_dir: Option<&Path>,
    missing_state_err: Option<&str>,
) -> Result<AcquiredProject> {
    runner.check_docker()?;

    let state_dir = state_dir.map_or_else(default_state_dir, Path::to_path_buf);
    let abs_state_dir = state::canonicalize_best_effort(&state_dir);
    let state_guard = state::lock_state_dir(&abs_state_dir)?;
    let saved = StackState::load(&abs_state_dir)?;

    let (owner_id, profile, compose_dir, project, expected_owner) = if let Some(existing) =
        saved.as_ref()
    {
        if let Some(req_profile) = requested_profile
            && req_profile != existing.profile
        {
            return Err(Error::Conflict(
                    format!(
                        "state directory `{}` owns profile `{}` and cannot target `{}`; use a separate `--dir` or run `gamja down --volumes --purge` first",
                        abs_state_dir.display(),
                        existing.profile.as_str(),
                        req_profile.as_str(),
                    )
                    .into(),
                ));
        }
        if let Some(req_project) = requested_project
            && req_project != existing.project
        {
            return Err(Error::Conflict(
                    format!(
                        "state directory `{}` owns Compose project `{}` and cannot target `{}`; pass matching `--project` or use a separate `--dir`",
                        abs_state_dir.display(),
                        existing.project,
                        req_project,
                    )
                    .into(),
                ));
        }
        let compose_dir = resolve_existing_compose_dir(
            requested_compose_dir,
            &existing.compose_dir,
            &abs_state_dir,
        )?;
        (
            existing.owner_id.clone(),
            existing.profile,
            compose_dir,
            existing.project.clone(),
            Some(existing.owner_id.clone()),
        )
    } else {
        if let Some(msg) = missing_state_err {
            return Err(Error::InvalidArgument(
                format!(
                    "{msg} in `{}` (missing `state.json`)",
                    abs_state_dir.display()
                )
                .into(),
            ));
        }
        let profile = requested_profile.unwrap_or(StackProfile::Default);
        let compose_dir = discover_compose_dir(requested_compose_dir)?;
        let project = requested_project
            .map(str::to_owned)
            .unwrap_or_else(|| compose_project_name(&compose_dir));
        (generate_owner_id()?, profile, compose_dir, project, None)
    };

    let project_guard = runner.lock_project(&project)?;
    if StackState::load(&abs_state_dir)? != saved {
        return Err(Error::Conflict(
            "local stack state changed during project acquisition".into(),
        ));
    }
    let inventory =
        verify_project_ownership(runner, &project, expected_owner.as_deref(), &abs_state_dir)?;

    Ok(AcquiredProject {
        _state_guard: state_guard,
        project_guard,
        abs_state_dir,
        compose_dir,
        project,
        profile,
        owner_id,
        saved,
        inventory,
    })
}

fn build_existing_context(
    saved: Option<StackState>,
    abs_state_dir: &Path,
    compose_dir: PathBuf,
    project_guard: File,
) -> Result<(StackState, EnvFile, PathBuf, ComposeContext)> {
    let saved = saved
        .ok_or_else(|| Error::backend_message("existing stack state missing after acquisition"))?;
    let env_path = abs_state_dir.join(ENV_FILE_NAME);
    let env_file = EnvFile::load(&env_path)?.unwrap_or_default();
    let ctx = ComposeContext {
        compose_dir: compose_dir.clone(),
        env_file: state::compose_env_path(abs_state_dir, &compose_dir)?,
        project: saved.project.clone(),
        profile: saved.profile,
        with: saved.with.clone(),
        cli_image: resolve_cli_image(&env_file),
        owner_override_file: owned_override_path(abs_state_dir, &saved)?,
        project_lock: Some(project_guard.into()),
    };
    Ok((saved, env_file, env_path, ctx))
}

pub fn execute_up(runner: &DockerComposeRunner, args: &UpArgs) -> Result<UpSummary> {
    let AcquiredProject {
        _state_guard,
        project_guard,
        abs_state_dir,
        compose_dir,
        project,
        profile,
        owner_id,
        saved,
        inventory: initial_inventory,
    } = acquire_project(
        runner,
        args.state_dir.as_deref(),
        args.profile,
        args.project.as_deref(),
        args.compose_dir.as_deref(),
        None,
    )?;
    let prior_owned_files = saved
        .as_ref()
        .map(|s| s.owned_files.clone())
        .unwrap_or_default();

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

    ensure_initialized_targets(runner, &ctx, profile, &mut existing_volumes)?;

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

        // Start non-controller workloads staged by dependency tier (storage agents -> credential
        // authorities -> stateless gateways/edge) so read-only gateways never race session init.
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

pub fn execute_down(runner: &DockerComposeRunner, args: &DownArgs) -> Result<DownSummary> {
    let acquired = acquire_project(
        runner,
        args.state_dir.as_deref(),
        args.profile,
        args.project.as_deref(),
        args.compose_dir.as_deref(),
        Some("no managed Gamja stack found"),
    )?;
    let (saved, _env_file, env_path, ctx) = build_existing_context(
        acquired.saved,
        &acquired.abs_state_dir,
        acquired.compose_dir,
        acquired.project_guard,
    )?;

    // Refuse `down --purge` without `--volumes` whenever ANY persistent volume is retained:
    // deleting `state.json` and `.env` would strand ordinary volumes (breaking future `up`/`down`
    // ownership checks) as well as destroy `GAMJA_ID_VAULT_UNSEAL_KEY` for `id-vault`.
    if args.purge && !args.volumes && !acquired.inventory.volumes.is_empty() {
        let vol_names: Vec<&str> = acquired
            .inventory
            .volumes
            .iter()
            .map(|v| {
                if v.logical.is_empty() {
                    v.docker_name.as_str()
                } else {
                    v.logical.as_str()
                }
            })
            .collect();
        return Err(Error::Conflict(
            format!(
                "refusing `gamja down --purge` without `--volumes` while persistent project volumes [{}] are still retained: purging `state.json` and `.env` would strand those volumes and any recovery credentials (such as `GAMJA_ID_VAULT_UNSEAL_KEY`); omit `--purge` to keep ownership state alongside retained volumes, or pass `--volumes --purge` to remove both",
                vol_names.join(", "),
            )
            .into(),
        ));
    }

    let down_profiles = all_defined_down_profiles(&ctx.compose_dir);
    runner.compose_down(&ctx, &down_profiles, args.volumes)?;

    let state_purged = if args.purge {
        purge_state_dir(&acquired.abs_state_dir, &saved)?;
        true
    } else {
        false
    };

    Ok(DownSummary {
        profile: saved.profile.as_str().to_owned(),
        project: saved.project,
        state_dir: acquired.abs_state_dir,
        stopped: true,
        volumes_removed: args.volumes,
        state_purged,
        env_preserved: env_path.is_file(),
    })
}

pub fn execute_status(
    runner: &DockerComposeRunner,
    args: &StatusArgs,
) -> Result<LocalStatusSummary> {
    let acquired = acquire_project(
        runner,
        args.state_dir.as_deref(),
        None,
        args.project.as_deref(),
        args.compose_dir.as_deref(),
        Some("no local Gamja stack found"),
    )?;
    let (saved, env_file, _env_path, ctx) = build_existing_context(
        acquired.saved,
        &acquired.abs_state_dir,
        acquired.compose_dir,
        acquired.project_guard,
    )?;

    let ps_by_service = index_ps(runner.compose_ps(&ctx)?);
    let mut expected_services: Vec<&str> = saved.profile.controller_services().to_vec();
    for svc in enabled_workloads(saved.profile, &saved.with) {
        expected_services.push(svc.service);
    }

    let mut rows = Vec::with_capacity(expected_services.len());
    let mut healthy_count = 0usize;
    for svc in &expected_services {
        match ps_by_service.get(*svc) {
            Some(st) => {
                if st.is_running_healthy() {
                    healthy_count += 1;
                }
                rows.push(ServiceHealthRow {
                    service: st.service.clone(),
                    state: st.state.clone(),
                    health: st.health.clone(),
                    status: st.status.clone(),
                });
            }
            None => rows.push(ServiceHealthRow {
                service: (*svc).to_owned(),
                state: "not_created".to_owned(),
                health: "none".to_owned(),
                status: "not created".to_owned(),
            }),
        }
    }

    let default_pw_path = acquired.abs_state_dir.join("secrets/admin-password");
    let admin_pw_path = resolve_admin_password_path(&env_file, &ctx.compose_dir, &default_pw_path);
    let endpoints = derive_endpoints(&env_file, &admin_pw_path);
    let expected_count = expected_services.len();

    Ok(LocalStatusSummary {
        mode: "local",
        profile: saved.profile.as_str().to_owned(),
        project: saved.project,
        state_dir: acquired.abs_state_dir,
        all_healthy: expected_count > 0 && healthy_count == expected_count,
        healthy_count,
        expected_count,
        user_console_url: endpoints.user_console_url,
        admin_console_url: endpoints.admin_console_url,
        s3_endpoint: endpoints.s3_endpoint,
        admin_password_file: endpoints.admin_password_file,
        services: rows,
    })
}

fn all_defined_down_profiles(compose_dir: &Path) -> Vec<&'static str> {
    let mut profiles = Vec::with_capacity(1 + OptionalService::CATALOG.len());
    profiles.push("init");
    let compose_raw = model::fs::read_text(
        &compose_dir.join("compose.yaml"),
        contracts::validation::MAX_CONFIG_BYTES,
    )
    .unwrap_or_default();
    for def in OptionalService::CATALOG {
        if compose_yaml_defines_service(&compose_raw, def.spec.service) {
            profiles.push(def.profile);
        }
    }
    profiles
}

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
    let mut seen = 0u16;
    let cap = saved.map_or(0, <[OptionalService]>::len) + explicit.len();
    let mut out = Vec::with_capacity(cap.min(OptionalService::CATALOG.len()));
    for &s in saved.into_iter().flatten().chain(explicit) {
        let bit = 1u16 << (s as usize);
        if seen & bit == 0 {
            seen |= bit;
            out.push(s);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{OptionalService::*, *};
    #[test]
    fn optional_service_catalog_contract() {
        let p = [
            "nfs", "registry", "webdav", "table", "sqs", "function", "rdb", "id-vault", "kvstore",
        ];
        for (d, n) in OptionalService::CATALOG.iter().zip(p) {
            let (o, s) = (d.service, d.service.service_spec());
            if o == IdVault {
                assert_eq!(s.service, "gamja-id");
                assert_eq!(s.node_id, "gamja-id-vault-1");
                assert_eq!(s.pki_volume, "id-vault-pki");
            } else {
                assert_eq!(s.service, format!("gamja-gw-{n}"));
                assert_eq!(s.node_id, format!("gamja-gw-{n}-1"));
                assert_eq!(s.pki_volume, format!("gw-{n}-pki"));
            }
            assert_eq!((o.compose_profile(), s.direct_uses_root_tls), (n, o == Nfs));
            let raw = format!(" {} ", n.to_ascii_uppercase());
            assert_eq!(OptionalService::parse(&raw).unwrap(), o);
            assert_eq!(serde_json::to_string(&o).unwrap(), format!("\"{n}\""));
        }
        assert_eq!(OptionalService::parse(" id ").unwrap(), IdVault);
        assert_eq!(OptionalService::parse("VAULT").unwrap(), IdVault);
        let e = "invalid argument: unknown --with service `foo` (expected one of: nfs, registry, webdav, table, sqs, function, rdb, id-vault, kvstore)";
        assert_eq!(OptionalService::parse(" FOO ").unwrap_err().to_string(), e);
        let m = merge_with_services(Some(&[Rdb, IdVault, Rdb]), &[Nfs, Rdb]);
        assert_eq!(m, [Rdb, IdVault, Nfs]);
        assert!(merge_with_services(None, &[]).is_empty());
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/deploy/docker");
        assert_eq!(all_defined_down_profiles(&dir)[1..], p);
    }
}
