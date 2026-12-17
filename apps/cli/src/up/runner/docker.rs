//! Docker CLI invocation, daemon pinning, and project locking.

use super::{
    BOOTSTRAP_OWNER_LABEL, ComposeContext, ComposeRunner, ContainerStatus, JoinTokenIssueParams,
    ProjectContainer, ProjectVolume, VolumeInitState, is_compose_v2_version,
    parse_compose_node_ids, parse_compose_ps_json, parse_container_ls_output,
    parse_issued_join_token, parse_pki_verification_output, parse_volume_ls_output,
    parse_volume_probe_report, sanitize_docker_env, summarize_failure,
};
use crate::up::{
    bootstrap::PkiVerification,
    spec::{InitTargetKind, ServiceSpec},
    state::absolutize_path,
    volume_probe::{build_internal_probe_args, build_stub_cleanup_args},
};
use contracts::controller::PeerRole;
use model::{Error, Result};
use pki::cert_pem_sha256_pin;
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::OsString,
    fs::{File, OpenOptions, TryLockError},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::OnceLock,
};
use zeroize::Zeroizing;

/// Resolved Docker daemon target pinned once per lifecycle operation so lock acquisition,
/// inventory checks, probes, and Compose mutations/teardown always address the same daemon
/// from the caller's working directory, even during concurrent `docker context use` mutations.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PinnedDockerTarget {
    docker_config: Option<PathBuf>,
    docker_cert_path: Option<PathBuf>,
    docker_host: Option<OsString>,
    docker_context: Option<String>,
}

/// Production runner backed by the local `docker` CLI and Compose v2 plugin.
#[derive(Debug, Default)]
pub struct DockerComposeRunner {
    docker_bin: Option<PathBuf>,
    pinned_target: OnceLock<PinnedDockerTarget>,
}

impl DockerComposeRunner {
    #[cfg(test)]
    pub(crate) fn with_docker_bin(docker_bin: PathBuf) -> Self {
        Self {
            docker_bin: Some(docker_bin),
            pinned_target: OnceLock::new(),
        }
    }

    fn docker_command(&self) -> Command {
        match self.docker_bin.as_deref() {
            Some(bin) => Command::new(bin),
            None => Command::new("docker"),
        }
    }

    fn spawn_docker(&self, mut cmd: Command) -> Result<Output> {
        cmd.output().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                Error::backend_message(
                    "Docker Engine CLI (`docker`) not found on PATH; install Docker Engine with Compose v2",
                )
            } else {
                Error::backend_message(format!("failed to execute docker: {err}"))
            }
        })
    }

    fn resolve_target(&self) -> Result<PinnedDockerTarget> {
        if let Some(existing) = self.pinned_target.get() {
            return Ok(existing.clone());
        }

        let docker_config = env::var_os("DOCKER_CONFIG")
            .filter(|v| !v.is_empty())
            .map(|v| absolutize_path(Path::new(&v)));
        let docker_cert_path = env::var_os("DOCKER_CERT_PATH")
            .filter(|v| !v.is_empty())
            .map(|v| absolutize_path(Path::new(&v)));
        let docker_host = env::var_os("DOCKER_HOST");

        let docker_context = if docker_host.as_ref().is_some_and(|host| !host.is_empty()) {
            None
        } else {
            let mut cmd = self.docker_command();
            sanitize_docker_env(&mut cmd);
            if let Some(cfg) = docker_config.as_ref() {
                cmd.env("DOCKER_CONFIG", cfg);
            }
            if let Some(cert) = docker_cert_path.as_ref() {
                cmd.env("DOCKER_CERT_PATH", cert);
            }
            cmd.args(["context", "show"]);
            let out = self.spawn_docker(cmd)?;
            let context = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if !out.status.success() || context.is_empty() {
                return Err(Error::backend_message(format!(
                    "failed to resolve active Docker context: {}",
                    summarize_failure(&out)
                )));
            }
            Some(context)
        };

        let target = PinnedDockerTarget {
            docker_config,
            docker_cert_path,
            docker_host,
            docker_context,
        };
        let _ = self.pinned_target.set(target.clone());
        Ok(self.pinned_target.get().cloned().unwrap_or(target))
    }

    fn run_docker(&self, args: &[String], ctx: Option<&ComposeContext>) -> Result<Output> {
        let target = self.resolve_target()?;
        let mut cmd = self.docker_command();
        sanitize_docker_env(&mut cmd);
        if let Some(cfg) = target.docker_config.as_ref() {
            cmd.env("DOCKER_CONFIG", cfg);
        }
        if let Some(cert) = target.docker_cert_path.as_ref() {
            cmd.env("DOCKER_CERT_PATH", cert);
        }
        if let Some(host) = target.docker_host.as_ref() {
            cmd.env("DOCKER_HOST", host);
        } else {
            cmd.env_remove("DOCKER_HOST");
        }
        if let Some(context) = target.docker_context.as_ref() {
            cmd.env("DOCKER_CONTEXT", context);
        } else {
            cmd.env_remove("DOCKER_CONTEXT");
        }
        if let Some(ctx) = ctx {
            // Keep the lock alive in Compose if the parent exits while Docker is mutating the project.
            if let Some(lock) = ctx.project_lock.as_ref() {
                cmd.stdin(lock.try_clone()?);
            }
        }
        cmd.args(args);
        self.spawn_docker(cmd)
    }

    pub(crate) fn base_compose_args(ctx: &ComposeContext, extra_profiles: &[&str]) -> Vec<String> {
        let mut args = vec![
            "compose".to_owned(),
            "--project-directory".to_owned(),
            ctx.compose_dir.to_string_lossy().into_owned(),
            "-p".to_owned(),
            ctx.project.clone(),
            "--env-file".to_owned(),
            ctx.env_file.to_string_lossy().into_owned(),
        ];
        for file in ctx.profile.compose_files() {
            args.push("-f".to_owned());
            args.push(ctx.compose_dir.join(file).to_string_lossy().into_owned());
        }
        if let Some(override_file) = ctx.owner_override_file.as_ref() {
            args.push("-f".to_owned());
            args.push(override_file.to_string_lossy().into_owned());
        }
        let mut seen = BTreeSet::new();
        for &opt in &ctx.with {
            let p = opt.compose_profile();
            if seen.insert(p) {
                args.push("--profile".to_owned());
                args.push(p.to_owned());
            }
        }
        for &p in extra_profiles {
            if seen.insert(p) {
                args.push("--profile".to_owned());
                args.push(p.to_owned());
            }
        }
        args
    }
}

pub(crate) fn lock_project_file(directory: &Path, daemon: &str, project: &str) -> Result<File> {
    let key = model::hex::encode(&model::crypto::sha256(
        format!("{daemon}\n{project}").as_bytes(),
    ));
    let path = directory.join(format!("gamja-compose-{key}.lock"));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(Error::Conflict(
            format!("another Gamja lifecycle operation is in progress for project `{project}`")
                .into(),
        )),
        Err(TryLockError::Error(err)) => Err(err.into()),
    }
}

impl ComposeRunner for DockerComposeRunner {
    fn lock_project(&self, project: &str) -> Result<File> {
        let out = self.run_docker(&["info".into(), "--format".into(), "{{.ID}}".into()], None)?;
        let id = String::from_utf8_lossy(&out.stdout);
        let id = id.trim();
        if !out.status.success() || id.is_empty() {
            return Err(Error::backend_message(
                "could not identify the Docker daemon",
            ));
        }
        // The lock pathname must be stable across state directories and TMPDIR overrides.
        // Retain the lock file so all processes continue to lock the same inode.
        #[cfg(unix)]
        let directory = PathBuf::from("/tmp");
        #[cfg(not(unix))]
        let directory = std::env::temp_dir();
        lock_project_file(&directory, id, project)
    }

    fn resolve_node_ids(
        &self,
        ctx: &ComposeContext,
        workloads: &[ServiceSpec],
    ) -> Result<BTreeMap<String, String>> {
        let mut args = Self::base_compose_args(ctx, &[]);
        args.extend(["config".into(), "--format".into(), "json".into()]);
        let out = self.run_docker(&args, Some(ctx))?;
        if !out.status.success() {
            // Compose errors may echo arbitrary interpolated environment values.
            return Err(Error::InvalidArgument(
                "Docker Compose could not resolve the project configuration for enrollment".into(),
            ));
        }
        parse_compose_node_ids(Zeroizing::new(out.stdout), workloads)
    }

    fn check_docker(&self) -> Result<()> {
        let info = self.run_docker(
            &[
                "info".to_owned(),
                "--format".to_owned(),
                "{{.ServerVersion}}".to_owned(),
            ],
            None,
        )?;
        if !info.status.success() {
            let detail = summarize_failure(&info);
            return Err(Error::backend_message(format!(
                "Docker Engine is not reachable (is the Docker daemon running?): {detail}"
            )));
        }

        let compose = self.run_docker(
            &[
                "compose".to_owned(),
                "version".to_owned(),
                "--short".to_owned(),
            ],
            None,
        )?;
        if !compose.status.success() {
            let detail = summarize_failure(&compose);
            return Err(Error::backend_message(format!(
                "Docker Compose v2 (`docker compose`) is not available: {detail}"
            )));
        }
        let version = String::from_utf8_lossy(&compose.stdout);
        if !is_compose_v2_version(&version) {
            return Err(Error::backend_message(format!(
                "Docker Compose v2 is required (got `{}`)",
                version.trim()
            )));
        }
        Ok(())
    }

    fn list_project_volumes(&self, project: &str) -> Result<Vec<ProjectVolume>> {
        let format = format!(
            "{{{{.Label \"com.docker.compose.volume\"}}}}\t{{{{.Name}}}}\t{{{{.Label \"{BOOTSTRAP_OWNER_LABEL}\"}}}}"
        );
        let out = self.run_docker(
            &[
                "volume".to_owned(),
                "ls".to_owned(),
                "--filter".to_owned(),
                format!("label=com.docker.compose.project={project}"),
                "--format".to_owned(),
                format,
            ],
            None,
        )?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "failed to inspect Docker volumes: {}",
                summarize_failure(&out)
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        Ok(parse_volume_ls_output(&stdout))
    }

    fn list_project_containers(&self, project: &str) -> Result<Vec<ProjectContainer>> {
        let format = format!(
            "{{{{.Names}}}}\t{{{{.Label \"com.docker.compose.service\"}}}}\t{{{{.Label \"{BOOTSTRAP_OWNER_LABEL}\"}}}}"
        );
        let out = self.run_docker(
            &[
                "ps".to_owned(),
                "-a".to_owned(),
                "--filter".to_owned(),
                format!("label=com.docker.compose.project={project}"),
                "--format".to_owned(),
                format,
            ],
            None,
        )?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "failed to inspect Docker containers: {}",
                summarize_failure(&out)
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        Ok(parse_container_ls_output(&stdout))
    }

    fn inspect_volume_init(
        &self,
        ctx: &ComposeContext,
        docker_volume: &str,
        kind: InitTargetKind,
    ) -> Result<VolumeInitState> {
        let probe_kind = match kind {
            InitTargetKind::Storage => "storage",
            InitTargetKind::Controller => "controller",
        };
        let args = build_internal_probe_args(&ctx.cli_image, docker_volume, &[probe_kind, "/mnt"]);
        let out = self.run_docker(&args, Some(ctx))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "failed to inspect {probe_kind} volume `{docker_volume}`: {}",
                summarize_failure(&out)
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_volume_probe_report(&stdout)
    }

    fn remove_empty_storage_stub(&self, ctx: &ComposeContext, docker_volume: &str) -> Result<()> {
        let args = build_stub_cleanup_args(&ctx.cli_image, docker_volume);
        let out = self.run_docker(&args, Some(ctx))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "failed to clean zero-byte pool.img stub in `{docker_volume}`: {}",
                summarize_failure(&out)
            )));
        }
        Ok(())
    }

    fn read_controller_ca_pem(
        &self,
        ctx: &ComposeContext,
        controller_service: &str,
        pki_dir: &str,
    ) -> Result<Vec<u8>> {
        let ca_path = format!("{}/ca.crt", pki_dir.trim_end_matches('/'));
        let mut args = Self::base_compose_args(ctx, &[]);
        args.extend([
            "exec".to_owned(),
            "-T".to_owned(),
            controller_service.to_owned(),
            "/bin/cat".to_owned(),
            ca_path,
        ]);
        let out = self.run_docker(&args, Some(ctx))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "failed to read active cluster CA from `{controller_service}`: {}",
                summarize_failure(&out)
            )));
        }
        cert_pem_sha256_pin(&out.stdout).map_err(|_| {
            Error::backend_message(format!(
                "controller `{controller_service}` returned invalid ca.crt PEM"
            ))
        })?;
        Ok(out.stdout)
    }

    fn verify_workload_pki(
        &self,
        ctx: &ComposeContext,
        docker_volume: &str,
        expected_ca_pin: &[u8; 32],
        expected_role: PeerRole,
        expected_node_id: &str,
    ) -> Result<PkiVerification> {
        let pin_hex = model::hex::encode(expected_ca_pin);
        let args = build_internal_probe_args(
            &ctx.cli_image,
            docker_volume,
            &[
                "workload-pki",
                "/mnt",
                &pin_hex,
                expected_role.as_str(),
                expected_node_id,
            ],
        );
        let out = self.run_docker(&args, Some(ctx))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "failed to inspect PKI volume `{docker_volume}`: {}",
                summarize_failure(&out)
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_pki_verification_output(&stdout)
    }

    fn compose_ps(&self, ctx: &ComposeContext) -> Result<Vec<ContainerStatus>> {
        let mut args = Self::base_compose_args(ctx, &[]);
        args.extend([
            "ps".to_owned(),
            "--all".to_owned(),
            "--format".to_owned(),
            "json".to_owned(),
        ]);
        let out = self.run_docker(&args, Some(ctx))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "docker compose ps failed: {}",
                summarize_failure(&out)
            )));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_compose_ps_json(&stdout)
    }

    fn compose_run_init(&self, ctx: &ComposeContext, init_service: &str) -> Result<()> {
        let mut args = Self::base_compose_args(ctx, &["init"]);
        args.extend(["run".to_owned(), "--rm".to_owned(), init_service.to_owned()]);
        let out = self.run_docker(&args, Some(ctx))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "initializer `{init_service}` failed: {}",
                summarize_failure(&out)
            )));
        }
        Ok(())
    }

    fn compose_up_wait(
        &self,
        ctx: &ComposeContext,
        services: &[&str],
        timeout_secs: u64,
    ) -> Result<()> {
        if services.is_empty() {
            return Ok(());
        }
        let mut args = Self::base_compose_args(ctx, &[]);
        args.extend([
            "up".to_owned(),
            "-d".to_owned(),
            "--no-deps".to_owned(),
            "--wait".to_owned(),
            "--wait-timeout".to_owned(),
            timeout_secs.to_string(),
        ]);
        args.extend(services.iter().map(|s| (*s).to_owned()));
        let out = self.run_docker(&args, Some(ctx))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "docker compose up failed for [{}]: {}",
                services.join(", "),
                summarize_failure(&out)
            )));
        }
        Ok(())
    }

    fn exec_join_token_issue(
        &self,
        ctx: &ComposeContext,
        params: &JoinTokenIssueParams<'_>,
    ) -> Result<Zeroizing<String>> {
        let mut args = Self::base_compose_args(ctx, &[]);
        args.extend([
            "exec".to_owned(),
            "-T".to_owned(),
            params.controller_service.to_owned(),
            "/usr/local/bin/gamja-controller".to_owned(),
            "join-token".to_owned(),
            "issue".to_owned(),
            params.seeds.to_owned(),
            params.pki_dir.to_owned(),
            params.role.as_str().to_owned(),
            params.node_id.to_owned(),
            params.ttl_secs.to_string(),
            params.max_uses.to_string(),
        ]);
        let out = self.run_docker(&args, Some(ctx))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "failed to issue join token for `{}` ({}): {}",
                params.node_id,
                params.role.as_str(),
                summarize_failure(&out)
            )));
        }
        let stdout = Zeroizing::new(String::from_utf8_lossy(&out.stdout).into_owned());
        parse_issued_join_token(&stdout)
    }

    fn compose_down(
        &self,
        ctx: &ComposeContext,
        all_profiles: &[&str],
        volumes: bool,
    ) -> Result<()> {
        let mut args = Self::base_compose_args(ctx, all_profiles);
        args.push("down".to_owned());
        if volumes {
            args.push("--volumes".to_owned());
        }
        args.push("--remove-orphans".to_owned());
        let out = self.run_docker(&args, Some(ctx))?;
        if !out.status.success() {
            return Err(Error::backend_message(format!(
                "docker compose down failed: {}",
                summarize_failure(&out)
            )));
        }
        Ok(())
    }
}
