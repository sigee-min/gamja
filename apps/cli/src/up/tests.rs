use super::*;
use bootstrap::{PkiVerification, verify_committed_pki_dir, verify_pki_identity};
use contracts::controller::{IssuedJoinToken, JoinTokenSummary, PeerRole};
use parking_lot::Mutex;
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop};
use runner::{
    ComposeContext, ComposeRunner, ContainerStatus, DockerComposeRunner, ProjectContainer,
    ProjectVolume, VolumeInitState, is_compose_v2_version, is_stripped_docker_env_key,
    parse_compose_ps_json, parse_container_ls_output, parse_issued_join_token,
    parse_pki_verification_output, parse_volume_ls_output, parse_volume_probe_report,
    sanitize_docker_env_keys,
};
use spec::{
    InitTargetKind, OptionalService, StackProfile, compose_yaml_defines_service,
    discover_compose_dir, resolve_service_node_ids, validate_with_services,
};
use state::{EnvFile, StagedWritePhase, redact_join_tokens, redact_sensitive_output};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    sync::OnceLock,
};
use tempfile::TempDir;
use zeroize::Zeroizing;

fn test_ca_pem_and_pin() -> &'static (String, [u8; 32]) {
    static CA: OnceLock<(String, [u8; 32])> = OnceLock::new();
    CA.get_or_init(|| {
        let (mat, auth) =
            CaAuthority::generate("gamja-test-cluster", model::time::now_secs()).unwrap();
        (mat.cert_pem, auth.sha256_pin())
    })
}

fn init_volumes_for_service(init_service: &str) -> &'static [&'static str] {
    match init_service {
        "init-storage" => &["agent-data"],
        "init-controller" => &["controller-state"],
        "init-ha-controllers" => &[
            "controller-state-1",
            "controller-state-2",
            "controller-state-3",
        ],
        "init-ha-storage-1" => &["agent-data-1"],
        "init-ha-storage-2" => &["agent-data-2"],
        "init-ha-storage-3" => &["agent-data-3"],
        _ => &[],
    }
}

fn owner_id_from_override(path: Option<&Path>) -> Option<String> {
    let raw = model::fs::read_text(path?, contracts::validation::MAX_CONFIG_BYTES).ok()?;
    raw.lines().find_map(|line| {
        let val = line
            .split_once("io.gamja.bootstrap.owner:")?
            .1
            .trim()
            .trim_matches(['"', '\'']);
        (!val.is_empty()).then(|| val.to_owned())
    })
}

#[derive(Default)]
struct RunnerLog {
    docker_err: Option<String>,
    /// `(project, logical) -> (owner_id, init_state, pki_result)`
    volumes: BTreeMap<(String, String), (Option<String>, VolumeInitState, PkiVerification)>,
    /// `(project, service) -> (owner_id, status)`
    containers: BTreeMap<(String, String), (Option<String>, ContainerStatus)>,
    init_calls: Vec<String>,
    up_calls: Vec<Vec<String>>,
    issue_calls: Vec<(PeerRole, String, u64, u32)>,
    down_calls: Vec<(bool, Vec<String>)>,
    removed_stubs: Vec<String>,
    next_token_seq: u8,
    fail_enroll: BTreeSet<String>,
    fail_init: BTreeMap<String, VolumeInitState>,
}

/// Minimal `ComposeRunner` test double retaining only the state required to observe runner calls
/// and exercise ownership, initialization, PKI, and failure boundaries.
struct StubRunner {
    compose_config: Option<DockerComposeRunner>,
    log: Mutex<RunnerLog>,
    locks: TempDir,
    lock_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    down_hook: Mutex<Option<UpArgs>>,
}

impl StubRunner {
    fn new() -> Self {
        Self {
            compose_config: None,
            log: Mutex::new(RunnerLog::default()),
            locks: TempDir::new().unwrap(),
            lock_hook: Mutex::new(None),
            down_hook: Mutex::new(None),
        }
    }

    fn failing_docker(msg: &str) -> Self {
        let r = Self::new();
        r.log.lock().docker_err = Some(msg.to_owned());
        r
    }

    fn stop_service(&self, project: &str, service: &str) {
        if let Some((_, st)) = self
            .log
            .lock()
            .containers
            .get_mut(&(project.to_owned(), service.to_owned()))
        {
            st.state = "exited".to_owned();
            st.health.clear();
            st.status = "Exited (0) 2 seconds ago".to_owned();
        }
    }

    fn clear_calls(&self) {
        let mut l = self.log.lock();
        l.init_calls.clear();
        l.up_calls.clear();
        l.issue_calls.clear();
        l.down_calls.clear();
        l.removed_stubs.clear();
    }

    fn clear_project(&self, project: &str) {
        let mut l = self.log.lock();
        l.volumes.retain(|(p, _), _| p != project);
        l.containers.retain(|(p, _), _| p != project);
    }

    fn set_volume_init(&self, project: &str, logical: &str, state: VolumeInitState) {
        let mut l = self.log.lock();
        let owner = l
            .volumes
            .iter()
            .find_map(|((p, _), (o, _, _))| (p == project).then(|| o.clone()).flatten());
        l.volumes.insert(
            (project.to_owned(), logical.to_owned()),
            (owner, state, PkiVerification::Unusable("none".to_owned())),
        );
    }

    fn set_volume_pki(&self, project: &str, logical: &str, pki: PkiVerification) {
        let mut l = self.log.lock();
        let owner = l
            .volumes
            .iter()
            .find_map(|((p, _), (o, _, _))| (p == project).then(|| o.clone()).flatten());
        let entry = l
            .volumes
            .entry((project.to_owned(), logical.to_owned()))
            .or_insert_with(|| {
                (
                    owner,
                    VolumeInitState::Empty,
                    PkiVerification::Unusable("none".to_owned()),
                )
            });
        entry.2 = pki;
    }
}

impl ComposeRunner for StubRunner {
    fn check_docker(&self) -> Result<()> {
        match &self.log.lock().docker_err {
            Some(msg) => Err(Error::backend_message(msg.clone())),
            None => Ok(()),
        }
    }

    fn lock_project(&self, project: &str) -> Result<fs::File> {
        let guard = runner::lock_project_file(self.locks.path(), "stub-daemon", project)?;
        if let Some(hook) = self.lock_hook.lock().take() {
            hook();
        }
        Ok(guard)
    }

    fn resolve_node_ids(
        &self,
        ctx: &ComposeContext,
        workloads: &[ServiceSpec],
    ) -> Result<BTreeMap<String, String>> {
        if let Some(docker) = self.compose_config.as_ref() {
            return docker.resolve_node_ids(ctx, workloads);
        }
        let env = EnvFile::load(&ctx.env_file)?.unwrap_or_default();
        resolve_service_node_ids(&ctx.compose_dir, ctx.profile, workloads, &env)
    }

    fn list_project_volumes(&self, project: &str) -> Result<Vec<ProjectVolume>> {
        Ok(self
            .log
            .lock()
            .volumes
            .iter()
            .filter(|((p, _), _)| p == project)
            .map(|((_, logical), (owner_id, _, _))| ProjectVolume {
                logical: logical.clone(),
                docker_name: format!("{project}_{logical}"),
                owner_id: owner_id.clone(),
            })
            .collect())
    }

    fn list_project_containers(&self, project: &str) -> Result<Vec<ProjectContainer>> {
        Ok(self
            .log
            .lock()
            .containers
            .iter()
            .filter(|((p, _), _)| p == project)
            .map(|((_, svc), (owner_id, _))| ProjectContainer {
                name: format!("{project}-{svc}-1"),
                service: svc.clone(),
                owner_id: owner_id.clone(),
            })
            .collect())
    }

    fn inspect_volume_init(
        &self,
        ctx: &ComposeContext,
        docker_volume: &str,
        _kind: InitTargetKind,
    ) -> Result<VolumeInitState> {
        let logical = docker_volume
            .strip_prefix(&format!("{}_", ctx.project))
            .unwrap_or(docker_volume);
        Ok(self
            .log
            .lock()
            .volumes
            .get(&(ctx.project.clone(), logical.to_owned()))
            .map_or(VolumeInitState::Empty, |(_, s, _)| s.clone()))
    }

    fn remove_empty_storage_stub(&self, ctx: &ComposeContext, docker_volume: &str) -> Result<()> {
        let mut l = self.log.lock();
        l.removed_stubs.push(docker_volume.to_owned());
        let logical = docker_volume
            .strip_prefix(&format!("{}_", ctx.project))
            .unwrap_or(docker_volume)
            .to_owned();
        if let Some((_, st, _)) = l.volumes.get_mut(&(ctx.project.clone(), logical))
            && *st == VolumeInitState::EmptyStorageStub
        {
            *st = VolumeInitState::Empty;
        }
        Ok(())
    }

    fn read_controller_ca_pem(&self, _: &ComposeContext, _: &str, _: &str) -> Result<Vec<u8>> {
        Ok(test_ca_pem_and_pin().0.as_bytes().to_vec())
    }

    fn verify_workload_pki(
        &self,
        ctx: &ComposeContext,
        docker_volume: &str,
        _: &[u8; 32],
        _: PeerRole,
        _: &str,
    ) -> Result<PkiVerification> {
        let logical = docker_volume
            .strip_prefix(&format!("{}_", ctx.project))
            .unwrap_or(docker_volume);
        Ok(self
            .log
            .lock()
            .volumes
            .get(&(ctx.project.clone(), logical.to_owned()))
            .map_or_else(
                || PkiVerification::Unusable("volume not found".to_owned()),
                |(_, _, pki)| pki.clone(),
            ))
    }

    fn compose_ps(&self, ctx: &ComposeContext) -> Result<Vec<ContainerStatus>> {
        Ok(self
            .log
            .lock()
            .containers
            .iter()
            .filter(|((p, _), _)| p == &ctx.project)
            .map(|(_, (_, st))| st.clone())
            .collect())
    }

    fn compose_run_init(&self, ctx: &ComposeContext, init_service: &str) -> Result<()> {
        let mut l = self.log.lock();
        l.init_calls.push(init_service.to_owned());
        let owner = owner_id_from_override(ctx.owner_override_file.as_deref());
        if let Some(partial) = l.fail_init.remove(init_service) {
            for &vol in init_volumes_for_service(init_service) {
                l.volumes.insert(
                    (ctx.project.clone(), vol.to_owned()),
                    (
                        owner.clone(),
                        partial.clone(),
                        PkiVerification::Unusable("init".to_owned()),
                    ),
                );
            }
            return Err(Error::backend_message(format!(
                "simulated `{init_service}` failure"
            )));
        }
        let ca_pin = matches!(init_service, "init-controller" | "init-ha-controllers")
            .then(|| test_ca_pem_and_pin().1);
        for &vol in init_volumes_for_service(init_service) {
            l.volumes.insert(
                (ctx.project.clone(), vol.to_owned()),
                (
                    owner.clone(),
                    VolumeInitState::Initialized { ca_pin },
                    PkiVerification::Unusable("init".to_owned()),
                ),
            );
        }
        Ok(())
    }

    fn compose_up_wait(&self, ctx: &ComposeContext, services: &[&str], _: u64) -> Result<()> {
        let mut l = self.log.lock();
        l.up_calls
            .push(services.iter().map(|s| (*s).to_owned()).collect());
        let workloads = enabled_workloads(ctx.profile, &ctx.with);
        let owner = owner_id_from_override(ctx.owner_override_file.as_deref());
        for &svc in services {
            let failed = l.fail_enroll.contains(svc);
            if let Some(spec) = workloads.iter().find(|w| w.service == svc) {
                if svc == "gamja-id" {
                    l.volumes
                        .entry((ctx.project.clone(), "id-vault-data".to_owned()))
                        .or_insert_with(|| {
                            (
                                owner.clone(),
                                VolumeInitState::Initialized { ca_pin: None },
                                PkiVerification::Unusable("data".to_owned()),
                            )
                        });
                }
                if ctx.profile.has_controller() {
                    let pki_state = if failed {
                        PkiVerification::Unusable("enrollment failed".to_owned())
                    } else {
                        PkiVerification::Valid
                    };
                    l.volumes.insert(
                        (ctx.project.clone(), spec.pki_volume.to_owned()),
                        (
                            owner.clone(),
                            VolumeInitState::Initialized { ca_pin: None },
                            pki_state,
                        ),
                    );
                }
            }
            l.containers.insert(
                (ctx.project.clone(), svc.to_owned()),
                (
                    owner.clone(),
                    ContainerStatus {
                        service: svc.to_owned(),
                        state: if failed { "exited" } else { "running" }.to_owned(),
                        health: if failed { "unhealthy" } else { "healthy" }.to_owned(),
                        status: if failed {
                            "Exited (1)"
                        } else {
                            "Up 3s (healthy)"
                        }
                        .to_owned(),
                    },
                ),
            );
        }
        Ok(())
    }

    fn exec_join_token_issue(
        &self,
        _: &ComposeContext,
        params: &JoinTokenIssueParams<'_>,
    ) -> Result<Zeroizing<String>> {
        let mut l = self.log.lock();
        l.next_token_seq = l.next_token_seq.wrapping_add(1).max(1);
        let seq = l.next_token_seq;
        l.issue_calls.push((
            params.role,
            params.node_id.to_owned(),
            params.ttl_secs,
            params.max_uses,
        ));
        Ok(pki::JoinToken {
            token_id: [seq; 16],
            secret: [seq.wrapping_add(0x10); 16],
            ca_sha256_pin: test_ca_pem_and_pin().1,
        }
        .encode())
    }

    fn compose_down(
        &self,
        ctx: &ComposeContext,
        all_profiles: &[&str],
        volumes: bool,
    ) -> Result<()> {
        if let Some(replacement) = self.down_hook.lock().take() {
            let err = execute_up(self, &replacement).unwrap_err();
            assert!(matches!(err, Error::Conflict(ref why) if why.contains("lifecycle operation")));
        }
        let mut l = self.log.lock();
        l.down_calls.push((
            volumes,
            all_profiles.iter().map(|s| (*s).to_owned()).collect(),
        ));
        l.containers.retain(|(p, _), _| p != &ctx.project);
        if volumes {
            l.volumes.retain(|(p, _), _| p != &ctx.project);
        }
        Ok(())
    }
}

fn repo_docker_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/deploy/docker")
        .canonicalize()
        .unwrap()
}

fn default_up_args(state_dir: &Path, compose_dir: &Path) -> UpArgs {
    UpArgs {
        profile: None,
        state_dir: Some(state_dir.to_path_buf()),
        with: Vec::new(),
        compose_dir: Some(compose_dir.to_path_buf()),
        project: Some("gamja-test".to_owned()),
        timeout_secs: 60,
    }
}

fn down_args(up: &UpArgs, volumes: bool, purge: bool) -> DownArgs {
    DownArgs {
        profile: up.profile,
        project: up.project.clone(),
        state_dir: up.state_dir.clone(),
        compose_dir: up.compose_dir.clone(),
        volumes,
        purge,
    }
}

#[test]
fn up_bootstrap_idempotency_tiering_and_secret_redaction() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join(".git")).unwrap();
    let state_dir = tmp.path().join("state");
    let runner = StubRunner::new();
    let mut args = default_up_args(&state_dir, &repo_docker_dir());
    args.with = vec![
        OptionalService::IdVault,
        OptionalService::Function,
        OptionalService::Rdb,
    ];

    let summary = execute_up(&runner, &args).unwrap();
    assert!(summary.all_healthy);
    assert_eq!(summary.profile, "default");
    assert_eq!(summary.s3_endpoint, "https://localhost");
    assert_eq!(summary.user_console_url, "https://localhost/console/");
    assert_eq!(
        summary.admin_console_url,
        "https://admin.localhost:8445/console/"
    );
    assert_eq!(summary.admin_login_user, "admin");
    assert!(summary.admin_password_file.is_file());
    assert_eq!(summary.tokens_issued_count, 9);

    // Permissions (0600 .env, 0700 secrets/) and .gitignore without duplication inside git worktree.
    let env_path = state_dir.join(".env");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&env_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(state_dir.join("secrets"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }
    let gi = model::fs::read_text(&state_dir.join(".gitignore"), 4096).unwrap();
    assert!(gi.lines().any(|l| l.trim() == ".env") && gi.lines().any(|l| l.trim() == "secrets/"));

    // Tiered startup (controller -> agent -> credential authorities -> stateless gateways) & 900s single-use tokens.
    {
        let l = runner.log.lock();
        assert_eq!(l.init_calls, vec!["init-storage", "init-controller"]);
        assert_eq!(
            l.up_calls,
            vec![
                vec!["gamja-controller"],
                vec!["gamja-agent"],
                vec!["gamja-console-user", "gamja-console-admin", "gamja-id"],
                vec![
                    "gamja-gw-s3",
                    "gamja-edge-data",
                    "gamja-edge-control",
                    "gamja-gw-function",
                    "gamja-gw-rdb"
                ],
            ]
        );
        assert!(
            l.issue_calls
                .iter()
                .all(|&(_, _, ttl, max)| ttl == 900 && max == 1)
        );
    }

    // Secret redaction across JSON, YAML, and Table outputs.
    let admin_pw = model::fs::read_text(&summary.admin_password_file, 4096).unwrap();
    let val = serde_json::to_value(&summary).unwrap();
    for fmt in [OutputFormat::Json, OutputFormat::Yaml, OutputFormat::Table] {
        let rendered = crate::output::render_value(fmt, &val).unwrap();
        assert!(!rendered.contains("gjt1.") && !rendered.contains(admin_pw.trim()));
    }

    // Second `up` is a complete no-op and does not duplicate .gitignore or rotate credentials.
    let env_before = model::fs::read_text(&env_path, 256 * 1024).unwrap();
    runner.clear_calls();
    let second = execute_up(&runner, &args).unwrap();
    assert!(second.started_services.is_empty() && second.tokens_issued_count == 0);
    assert_eq!(
        model::fs::read_text(&env_path, 256 * 1024).unwrap(),
        env_before
    );
    assert_eq!(
        model::fs::read_text(&state_dir.join(".gitignore"), 4096)
            .unwrap()
            .lines()
            .filter(|l| l.trim() == ".env")
            .count(),
        1
    );
    {
        let l = runner.log.lock();
        assert!(l.init_calls.is_empty() && l.up_calls.is_empty() && l.issue_calls.is_empty());
    }

    // Stopping one enrolled service restarts ONLY that service with zero new tokens.
    runner.stop_service("gamja-test", "gamja-gw-s3");
    runner.clear_calls();
    let third = execute_up(&runner, &args).unwrap();
    assert_eq!(third.started_services, vec!["gamja-gw-s3"]);
    assert_eq!(third.tokens_issued_count, 0);
    assert_eq!(
        runner.log.lock().up_calls,
        vec![vec!["gamja-gw-s3".to_owned()]]
    );

    // Outside a git worktree, no .gitignore is written; all profiles define distinct join-token keys.
    let outside = TempDir::new().unwrap();
    let outside_state = outside.path().join("state");
    execute_up(
        &StubRunner::new(),
        &default_up_args(&outside_state, &repo_docker_dir()),
    )
    .unwrap();
    assert!(!outside_state.join(".gitignore").exists());

    for profile in [
        StackProfile::Default,
        StackProfile::Ha,
        StackProfile::Autopilot,
    ] {
        let keys = resolve_service_token_env_keys(&repo_docker_dir(), profile).unwrap();
        let mut seen = BTreeSet::new();
        for w in enabled_workloads(profile, OptionalService::ALL) {
            let k = keys.get(w.service).unwrap();
            assert!(k.starts_with("GAMJA_") && k.ends_with("_JOIN_TOKEN") && seen.insert(k));
        }
    }
}

#[test]
fn up_enrollment_recovery_and_foreign_ca_rejection() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = StubRunner::new();
    runner
        .log
        .lock()
        .fail_enroll
        .insert("gamja-gw-s3".to_owned());
    let args = default_up_args(&state_dir, &repo_docker_dir());
    execute_up(&runner, &args).unwrap();

    // Retry reissues a fresh token ONLY for the unenrolled service.
    runner.log.lock().fail_enroll.clear();
    runner.clear_calls();
    let retry = execute_up(&runner, &args).unwrap();
    assert_eq!(retry.started_services, vec!["gamja-gw-s3"]);
    assert_eq!(retry.tokens_issued_count, 1);
    assert_eq!(runner.log.lock().issue_calls[0].0, PeerRole::GatewayS3);

    // Adding `--with rdb` enrolls and starts ONLY gamja-gw-rdb.
    runner.clear_calls();
    let mut with_rdb = args.clone();
    with_rdb.with = vec![OptionalService::Rdb];
    let added = execute_up(&runner, &with_rdb).unwrap();
    assert_eq!(added.started_services, vec!["gamja-gw-rdb"]);
    assert_eq!(added.tokens_issued_count, 1);
    assert_eq!(runner.log.lock().issue_calls[0].0, PeerRole::GatewayRdb);

    // Foreign-CA committed PKI on a stopped workload fails closed with Conflict and zero tokens.
    runner.set_volume_pki(
        "gamja-test",
        "gw-s3-pki",
        PkiVerification::Mismatched("foreign CA".to_owned()),
    );
    runner.stop_service("gamja-test", "gamja-gw-s3");
    runner.clear_calls();
    assert!(matches!(
        execute_up(&runner, &args),
        Err(Error::Conflict(_))
    ));
    assert!(runner.log.lock().issue_calls.is_empty());
}

#[test]
fn down_volume_retention_purge_guard_and_reup() {
    for with_vault in [false, true] {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let runner = StubRunner::new();
        let mut up_args = default_up_args(&state_dir, &repo_docker_dir());
        if with_vault {
            up_args.with = vec![OptionalService::IdVault];
        }
        let first = execute_up(&runner, &up_args).unwrap();
        let env_path = state_dir.join(".env");
        let mut env = EnvFile::load(&env_path).unwrap().unwrap();
        let unseal_before = env.get("GAMJA_ID_VAULT_UNSEAL_KEY");
        if with_vault {
            assert_eq!(unseal_before.as_deref().map(str::len), Some(64));
        }
        env.set("GAMJA_HTTPS_PORT", "18443");
        env.write_atomic(&env_path).unwrap();

        // `down --purge` without `--volumes` MUST fail closed while persistent volumes exist.
        runner.clear_calls();
        let err = execute_down(&runner, &down_args(&up_args, false, true)).unwrap_err();
        assert!(matches!(err, Error::Conflict(_)));
        if with_vault {
            assert!(err.to_string().contains("GAMJA_ID_VAULT_UNSEAL_KEY"));
        }
        assert!(runner.log.lock().down_calls.is_empty() && env_path.is_file());

        // `down` without `--volumes` preserves volumes, .env, and unseal key.
        let stopped = execute_down(&runner, &down_args(&up_args, false, false)).unwrap();
        assert!(stopped.stopped && !stopped.volumes_removed && stopped.env_preserved);
        execute_up(&runner, &up_args).unwrap();
        assert_eq!(
            EnvFile::load(&env_path)
                .unwrap()
                .unwrap()
                .get("GAMJA_ID_VAULT_UNSEAL_KEY"),
            unseal_before
        );

        // `down --volumes` removes volumes while keeping .env; re-up reuses custom port & password.
        let removed_vols = execute_down(&runner, &down_args(&up_args, true, false)).unwrap();
        assert!(
            removed_vols.volumes_removed
                && !removed_vols.state_purged
                && removed_vols.env_preserved
        );
        runner.clear_calls();
        let reup = execute_up(&runner, &up_args).unwrap();
        assert_eq!(reup.s3_endpoint, "https://localhost:18443");
        assert_eq!(
            model::fs::read_text(&reup.admin_password_file, 4096).unwrap(),
            model::fs::read_text(&first.admin_password_file, 4096).unwrap()
        );
        assert_eq!(
            runner.log.lock().init_calls,
            vec!["init-storage", "init-controller"]
        );

        // `down --volumes --purge` removes .env, secrets, and state.json.
        let purged = execute_down(&runner, &down_args(&up_args, true, true)).unwrap();
        assert!(purged.volumes_removed && purged.state_purged && !purged.env_preserved);
        assert!(
            !env_path.exists()
                && !state_dir.join("state.json").exists()
                && !state_dir.join("secrets").exists()
        );
    }
}

#[test]
fn profiles_and_optional_services_lifecycle_and_transition_rejection() {
    let cases = [
        (
            StackProfile::Ha,
            vec![],
            8usize,
            vec![
                "init-ha-controllers",
                "init-ha-storage-1",
                "init-ha-storage-2",
                "init-ha-storage-3",
            ],
        ),
        (
            StackProfile::Autopilot,
            vec![],
            7,
            vec!["init-storage", "init-controller"],
        ),
        (StackProfile::Direct, vec![], 0, vec!["init-storage"]),
        (
            StackProfile::Default,
            vec![OptionalService::Kvstore],
            7,
            vec!["init-storage", "init-controller"],
        ),
    ];
    for (profile, with, expected_tokens, expected_inits) in cases {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let runner = StubRunner::new();
        let mut args = default_up_args(&state_dir, &repo_docker_dir());
        args.profile = Some(profile);
        args.with = with;
        let summary = execute_up(&runner, &args).unwrap();
        assert_eq!(summary.profile, profile.as_str());
        assert_eq!(summary.tokens_issued_count, expected_tokens);
        assert_eq!(runner.log.lock().init_calls, expected_inits);
        if profile == StackProfile::Direct {
            assert!(state_dir.join("secrets/direct-tls/ca.crt").is_file());
            assert!(
                state_dir
                    .join("secrets/direct-tls/gamja-gw-s3/tls.crt")
                    .is_file()
            );
        }
    }

    // Missing optional service in custom compose.yaml is rejected fail-closed.
    let tmp = TempDir::new().unwrap();
    let custom_dir = tmp.path().join("custom");
    fs::create_dir_all(&custom_dir).unwrap();
    model::fs::atomic_write(
        &custom_dir.join("compose.yaml"),
        b"services:\n  gamja-gw-s3:\n    image: x\n",
        None,
    )
    .unwrap();
    assert!(matches!(
        validate_with_services(&custom_dir, &[OptionalService::Kvstore]),
        Err(Error::InvalidArgument(_))
    ));
    assert!(compose_yaml_defines_service(
        &model::fs::read_text(
            &repo_docker_dir().join("compose.yaml"),
            contracts::validation::MAX_CONFIG_BYTES
        )
        .unwrap(),
        "gamja-gw-kvstore"
    ));

    // Profile transitions against an existing stack are rejected before mutating state or Docker.
    let state_dir = tmp.path().join("state");
    let runner = StubRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());
    execute_up(&runner, &args).unwrap();
    let state_before = StackState::load(&state_dir).unwrap().unwrap();
    runner.clear_calls();
    for target_profile in [
        StackProfile::Direct,
        StackProfile::Autopilot,
        StackProfile::Ha,
    ] {
        let mut switched = args.clone();
        switched.profile = Some(target_profile);
        assert!(matches!(
            execute_up(&runner, &switched),
            Err(Error::Conflict(_))
        ));
        assert_eq!(StackState::load(&state_dir).unwrap().unwrap(), state_before);
        assert!(runner.log.lock().init_calls.is_empty() && runner.log.lock().up_calls.is_empty());
    }
}

#[test]
fn local_status_health_and_cli_parser_redaction_boundaries() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = StubRunner::new();
    execute_up(&runner, &default_up_args(&state_dir, &repo_docker_dir())).unwrap();

    let status_args = StatusArgs {
        state_dir: Some(state_dir.clone()),
        compose_dir: Some(repo_docker_dir()),
        project: Some("gamja-test".to_owned()),
    };
    let ok = execute_status(&runner, &status_args).unwrap();
    assert!(ok.all_healthy && ok.healthy_count == 7 && ok.expected_count == 7);

    runner.stop_service("gamja-test", "gamja-gw-s3");
    let degraded = execute_status(&runner, &status_args).unwrap();
    assert!(!degraded.all_healthy && degraded.healthy_count == 6);

    // Docker unavailable fails before touching state dir.
    let fail_dir = tmp.path().join("fail-state");
    assert!(
        execute_up(
            &StubRunner::failing_docker("Cannot connect to the Docker daemon"),
            &default_up_args(&fail_dir, &repo_docker_dir())
        )
        .is_err()
    );
    assert!(!fail_dir.exists());

    // Compose ps NDJSON + array + empty, token/key redaction, probe args, Compose version, CLI args.
    let nd = parse_compose_ps_json("{\"Service\":\"a\",\"State\":\"running\",\"Health\":\"healthy\",\"Status\":\"Up\"}\n{\"Service\":\"b\",\"State\":\"exited\",\"Health\":\"\",\"Status\":\"Ex\"}\n").unwrap();
    assert!(nd.len() == 2 && nd[0].is_running_healthy() && !nd[1].is_running_healthy());
    assert_eq!(
        parse_compose_ps_json(
            "[{\"Service\":\"a\",\"State\":\"running\",\"Health\":\"healthy\",\"Status\":\"Up\"}]"
        )
        .unwrap()
        .len(),
        1
    );
    assert!(parse_compose_ps_json(" \n ").unwrap().is_empty());

    let tok = pki::JoinToken::generate([0x55; 32]).unwrap().encode();
    let issued = IssuedJoinToken {
        token: (*tok).clone(),
        summary: JoinTokenSummary {
            token_id: [1; 16],
            role: PeerRole::GatewayS3,
            node_hint: Some("n1".to_owned()),
            created_by: "b".to_owned(),
            created_at_ms: 1,
            expires_at_ms: 2,
            max_uses: 1,
            used_count: 0,
            revoked: false,
        },
    };
    assert_eq!(
        &*parse_issued_join_token(&serde_json::to_string(&issued).unwrap()).unwrap(),
        &*tok
    );
    assert!(
        !parse_issued_join_token(&format!("bad {}", *tok))
            .unwrap_err()
            .to_string()
            .contains("gjt1.")
    );

    let leaked = format!(
        "tok={} \n-----BEGIN PRIVATE KEY-----\nSECRETKEY==\n-----END PRIVATE KEY-----\ntail",
        *tok
    );
    let redacted = redact_sensitive_output(&leaked);
    assert!(
        !redacted.contains("gjt1.") && !redacted.contains("SECRETKEY") && redacted.contains("tail")
    );
    assert!(!redact_sensitive_output("-----BEGIN EC PRIVATE KEY-----\nTRUNC").contains("TRUNC"));
    assert!(!redact_join_tokens(&format!("x {}", *tok)).contains("gjt1."));

    let probe_args = volume_probe::build_internal_probe_args(
        "gamja-cli:local",
        "p_v",
        &["workload-pki", "/mnt"],
    );
    assert!(probe_args.windows(2).any(|w| w == ["--log-driver", "none"]));
    assert!(
        probe_args
            .windows(2)
            .any(|w| w == ["--entrypoint", "/usr/local/bin/gamja"])
    );
    assert!(
        !probe_args
            .iter()
            .any(|a| a.contains("tls.key") || a.contains("cat "))
    );

    assert!(
        is_compose_v2_version("2.29.7\n")
            && is_compose_v2_version("v2.24.0")
            && !is_compose_v2_version("1.29.2")
    );
    let os = |xs: &[&str]| xs.iter().map(OsString::from).collect::<Vec<_>>();
    assert!(parse_up_args(&os(&["--profile", "bogus"])).is_err());
    assert!(parse_up_args(&os(&["--with", "unknown"])).is_err());
    assert!(parse_up_args(&os(&["--timeout", "0"])).is_err());
    assert!(parse_down_args(&os(&["--bogus"])).is_err());
    assert!(parse_status_args(&os(&["--bogus"])).is_err());
    assert!(discover_compose_dir(Some(tmp.path())).is_err());
}

#[test]
fn initializer_recovery_ha_volumes_and_refuse_corrupt_overwrite() {
    // Empty volume and zero-byte pool.img stub recover cleanly; partial/corrupt refuses overwrite.
    for (partial_state, expect_stub_removal) in [
        (VolumeInitState::Empty, false),
        (VolumeInitState::EmptyStorageStub, true),
    ] {
        let tmp = TempDir::new().unwrap();
        let runner = StubRunner::new();
        runner
            .log
            .lock()
            .fail_init
            .insert("init-storage".to_owned(), partial_state);
        let args = default_up_args(&tmp.path().join("state"), &repo_docker_dir());
        assert!(execute_up(&runner, &args).is_err());
        runner.clear_calls();
        assert!(execute_up(&runner, &args).unwrap().all_healthy);
        assert_eq!(
            !runner.log.lock().removed_stubs.is_empty(),
            expect_stub_removal
        );
        assert_eq!(
            runner.log.lock().init_calls,
            vec!["init-storage", "init-controller"]
        );
    }

    let tmp = TempDir::new().unwrap();
    let runner = StubRunner::new();
    let args = default_up_args(&tmp.path().join("state"), &repo_docker_dir());
    execute_up(&runner, &args).unwrap();
    runner.set_volume_init(
        "gamja-test",
        "agent-data",
        VolumeInitState::PartialOrCorrupt("bad superblock".to_owned()),
    );
    runner.clear_calls();
    assert!(matches!(
        execute_up(&runner, &args),
        Err(Error::Conflict(_))
    ));
    assert!(runner.log.lock().init_calls.is_empty());

    // HA checks all 3 controller volumes: recovers from empty, refuses partial missing peer volume.
    let tmp_ha = TempDir::new().unwrap();
    let runner_ha = StubRunner::new();
    let mut ha_args = default_up_args(&tmp_ha.path().join("state"), &repo_docker_dir());
    ha_args.profile = Some(StackProfile::Ha);
    runner_ha
        .log
        .lock()
        .fail_init
        .insert("init-ha-controllers".to_owned(), VolumeInitState::Empty);
    assert!(execute_up(&runner_ha, &ha_args).is_err());
    runner_ha.clear_calls();
    assert!(execute_up(&runner_ha, &ha_args).unwrap().all_healthy);

    runner_ha
        .log
        .lock()
        .volumes
        .remove(&("gamja-test".to_owned(), "controller-state-2".to_owned()));
    runner_ha.clear_calls();
    let err = execute_up(&runner_ha, &ha_args).unwrap_err();
    assert!(matches!(err, Error::Conflict(_)) && err.to_string().contains("controller-state-2"));
    assert!(runner_ha.log.lock().init_calls.is_empty());
}

#[test]
fn project_ownership_rejects_foreign_stale_and_concurrent_claims() {
    use std::sync::{Arc, mpsc};
    let tmp = TempDir::new().unwrap();
    let dir_a = tmp.path().join("state-a");
    let dir_b = tmp.path().join("state-b");
    let runner = StubRunner::new();
    let mut up_a = default_up_args(&dir_a, &repo_docker_dir());
    up_a.project = Some("shared-proj".to_owned());
    execute_up(&runner, &up_a).unwrap();

    // Foreign state dir cannot adopt or down an owned project; mismatched --project fails closed.
    let mut up_b = default_up_args(&dir_b, &repo_docker_dir());
    up_b.project = Some("shared-proj".to_owned());
    assert!(matches!(
        execute_up(&runner, &up_b),
        Err(Error::Conflict(_))
    ));
    assert!(!dir_b.join("state.json").exists());
    assert!(execute_down(&runner, &down_args(&up_b, true, true)).is_err());
    let mut bad_proj = down_args(&up_a, true, false);
    bad_proj.project = Some("other-proj".to_owned());
    assert!(matches!(
        execute_down(&runner, &bad_proj),
        Err(Error::Conflict(_))
    ));

    // Reused project after A releases volumes: stale A is rejected by status, down, and up.
    execute_down(&runner, &down_args(&up_a, true, false)).unwrap();
    execute_up(&runner, &up_b).unwrap();
    runner.clear_calls();
    assert!(matches!(
        execute_status(
            &runner,
            &StatusArgs {
                state_dir: Some(dir_a.clone()),
                compose_dir: None,
                project: None
            }
        ),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        execute_down(&runner, &down_args(&up_a, true, false)),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        execute_up(&runner, &up_a),
        Err(Error::Conflict(_))
    ));
    assert!(runner.log.lock().down_calls.is_empty() && runner.log.lock().up_calls.is_empty());
    assert!(
        execute_status(
            &runner,
            &StatusArgs {
                state_dir: Some(dir_b.clone()),
                compose_dir: None,
                project: None
            }
        )
        .unwrap()
        .all_healthy
    );

    // Teardown holds project lock until daemon op finishes; concurrent `up` fails with Conflict.
    runner.clear_project("shared-proj");
    let replacement = default_up_args(&tmp.path().join("replacement"), &repo_docker_dir());
    let mut repl = replacement.clone();
    repl.project = Some("shared-proj".to_owned());
    *runner.down_hook.lock() = Some(repl.clone());
    assert!(
        execute_down(&runner, &down_args(&up_b, true, true))
            .unwrap()
            .state_purged
    );
    assert!(runner.down_hook.lock().is_none() && !repl.state_dir.as_ref().unwrap().exists());

    // Initial `up` preserves a preexisting unowned compose.owner.yaml.
    let pre_dir = tmp.path().join("preexisting");
    fs::create_dir(&pre_dir).unwrap();
    let ov = pre_dir.join(OWNER_OVERRIDE_FILE_NAME);
    model::fs::atomic_write(&ov, b"# user\n", None).unwrap();
    assert!(
        matches!(execute_up(&StubRunner::new(), &default_up_args(&pre_dir, &repo_docker_dir())), Err(Error::Conflict(ref why)) if why.contains("unowned"))
    );
    assert_eq!(model::fs::read_bounded(&ov, 64).unwrap(), b"# user\n");

    // First-time ownership serializes across distinct `--project` names on the same empty state dir.
    let shared_empty = tmp.path().join("shared-empty");
    let (tx_in, rx_in) = mpsc::channel();
    let (tx_go, rx_go) = mpsc::channel();
    let runner_first = Arc::new(StubRunner::new());
    *runner_first.lock_hook.lock() = Some(Box::new(move || {
        let _ = tx_in.send(());
        let _ = rx_go.recv();
    }));
    let mut alpha = default_up_args(&shared_empty, &repo_docker_dir());
    alpha.project = Some("proj-alpha".to_owned());
    let bg_runner = Arc::clone(&runner_first);
    let handle = std::thread::spawn(move || execute_up(bg_runner.as_ref(), &alpha));
    rx_in.recv().unwrap();

    let mut beta = default_up_args(&shared_empty, &repo_docker_dir());
    beta.project = Some("proj-beta".to_owned());
    assert!(matches!(
        execute_up(&StubRunner::new(), &beta),
        Err(Error::Conflict(_))
    ));
    tx_go.send(()).unwrap();
    assert_eq!(handle.join().unwrap().unwrap().project, "proj-alpha");
    assert!(matches!(
        execute_up(&StubRunner::new(), &beta),
        Err(Error::Conflict(_))
    ));
}

#[test]
fn purge_preserves_user_files_and_rejects_symlinks_and_malformed_state() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let secrets = state_dir.join("secrets");
    let user_tls = secrets.join("direct-tls");
    fs::create_dir_all(&user_tls).unwrap();
    model::fs::atomic_write(&secrets.join("admin-password"), b"user-pw", None).unwrap();
    model::fs::atomic_write(&user_tls.join("ca.crt"), b"USER-CA", None).unwrap();

    let runner = StubRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());
    execute_up(&runner, &args).unwrap();
    execute_down(&runner, &down_args(&args, true, true)).unwrap();
    assert!(!state_dir.join("state.json").exists() && !state_dir.join(".env").exists());
    assert_eq!(
        model::fs::read_text(&secrets.join("admin-password"), 64).unwrap(),
        "user-pw"
    );
    assert_eq!(
        model::fs::read_text(&user_tls.join("ca.crt"), 64).unwrap(),
        "USER-CA"
    );

    // Symlink indirection safety: purge must never follow symlinked directories.
    #[cfg(unix)]
    {
        let ext = tmp.path().join("ext");
        fs::create_dir_all(&ext).unwrap();
        let ext_file = ext.join("admin-password");
        model::fs::atomic_write(&ext_file, b"keep", None).unwrap();
        let sym_state = tmp.path().join("sym");
        fs::create_dir_all(&sym_state).unwrap();
        std::os::unix::fs::symlink(&ext, sym_state.join("secrets")).unwrap();
        let saved = StackState {
            owner_id: "0123456789abcdef0123456789abcdef".to_owned(),
            profile: StackProfile::Default,
            with: vec![],
            compose_dir: repo_docker_dir(),
            project: "sym".to_owned(),
            owned_files: BTreeSet::from(["secrets/admin-password".to_owned()]),
            pending_direct_tls_files: BTreeSet::new(),
            node_ids: BTreeMap::new(),
            pending_owner_override_sha256: None,
            staging: None,
        };
        saved.save(&sym_state).unwrap();
        state::purge_state_dir(&sym_state, &saved).unwrap();
        assert!(ext_file.is_file());
    }

    // Malformed state.json fails before purge; manifest binding rejects mismatch/ambient/missing.
    let mal_dir = tmp.path().join("malformed");
    fs::create_dir_all(&mal_dir).unwrap();
    let empty_state = StackState {
        owner_id: "0123456789abcdef0123456789abcdef".into(),
        profile: StackProfile::Default,
        with: vec![],
        compose_dir: repo_docker_dir(),
        project: "empty".into(),
        owned_files: BTreeSet::new(),
        pending_direct_tls_files: BTreeSet::new(),
        node_ids: BTreeMap::new(),
        pending_owner_override_sha256: None,
        staging: None,
    };
    contracts::test_support::assert_required_keys(
        &empty_state,
        &[
            "owner_id",
            "profile",
            "with",
            "compose_dir",
            "project",
            "owned_files",
        ],
        &[],
    );
    let env_path = mal_dir.join(state::ENV_FILE_NAME);
    model::fs::atomic_write(&env_path, b"GAMJA_PUBLIC_HOST=localhost\n", None).unwrap();
    for missing in ["with", "owned_files"] {
        let mut v = serde_json::to_value(&empty_state).unwrap();
        v.as_object_mut().unwrap().remove(missing);
        model::fs::atomic_write(
            &mal_dir.join(state::STATE_FILE_NAME),
            serde_json::to_string(&v).unwrap().as_bytes(),
            None,
        )
        .unwrap();
        assert!(matches!(
            execute_down(
                &runner,
                &DownArgs {
                    state_dir: Some(mal_dir.clone()),
                    compose_dir: None,
                    project: None,
                    profile: None,
                    volumes: true,
                    purge: true
                }
            ),
            Err(Error::InvalidArgument(_))
        ));
        assert!(env_path.is_file());
    }

    let saved_c = tmp.path().join("saved-c");
    let other_c = tmp.path().join("other-c");
    fs::create_dir_all(&saved_c).unwrap();
    fs::create_dir_all(&other_c).unwrap();
    model::fs::atomic_write(
        &saved_c.join("compose.yaml"),
        b"name: a\nservices: {}\n",
        None,
    )
    .unwrap();
    model::fs::atomic_write(
        &other_c.join("compose.yaml"),
        b"name: b\nservices: {}\n",
        None,
    )
    .unwrap();
    assert!(
        compose_yaml::resolve_existing_compose_dir_with_env(
            Some(&saved_c),
            None,
            &saved_c,
            &mal_dir
        )
        .is_ok()
    );
    assert!(matches!(
        compose_yaml::resolve_existing_compose_dir_with_env(
            Some(&other_c),
            None,
            &saved_c,
            &mal_dir
        ),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        compose_yaml::resolve_existing_compose_dir_with_env(
            None,
            Some(&other_c),
            &saved_c,
            &mal_dir
        ),
        Err(Error::Conflict(_))
    ));
    fs::remove_file(saved_c.join("compose.yaml")).unwrap();
    assert!(matches!(
        compose_yaml::resolve_existing_compose_dir_with_env(None, None, &saved_c, &mal_dir),
        Err(Error::Conflict(_))
    ));
}

#[test]
fn customized_env_node_id_preservation_and_docker_env_isolation() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    model::fs::atomic_write(
        &state_dir.join(".env"),
        b"NODE_PREFIX=stage\nexport GAMJA_AGENT_NODE_ID=\"${NODE_PREFIX}-agent-99\" # c\nGAMJA_GW_S3_NODE_ID='custom-s3-77'\nGAMJA_PUBLIC_HOST=demo.local\nGAMJA_HTTPS_PORT=19443\nGAMJA_PUBLIC_ORIGIN=https://demo.local:19443\nGAMJA_ADMIN_HOST=admin.demo.local\nGAMJA_EDGE_CONTROL_HTTPS_PORT=19445\n",
        None,
    )
    .unwrap();
    assert!(
        EnvFile::parse("BAD=\"unterminated\n")
            .resolve_all()
            .is_err()
    );

    let runner = StubRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());
    let summary = execute_up(&runner, &args).unwrap();
    assert_eq!(summary.s3_endpoint, "https://demo.local:19443");
    assert_eq!(
        summary.admin_console_url,
        "https://admin.demo.local:19445/console/"
    );
    {
        let l = runner.log.lock();
        assert!(
            l.issue_calls
                .iter()
                .any(|(r, id, _, _)| *r == PeerRole::Agent && id == "stage-agent-99")
        );
        assert!(
            l.issue_calls
                .iter()
                .any(|(r, id, _, _)| *r == PeerRole::GatewayS3 && id == "custom-s3-77")
        );
    }

    // Mutating .env after enrollment keeps recorded node_id on restart; new `--with table` resolves fresh.
    model::fs::atomic_write(
        &state_dir.join(".env"),
        b"GAMJA_AGENT_NODE_ID=drifted-99\nGAMJA_GW_TABLE_NODE_ID=fresh-table-02\n",
        None,
    )
    .unwrap();
    runner.stop_service("gamja-test", "gamja-agent");
    runner.clear_calls();
    let mut second_args = args;
    second_args.with = vec![OptionalService::Table];
    let second = execute_up(&runner, &second_args).unwrap();
    assert_eq!(second.tokens_issued_count, 1);
    assert!(
        runner
            .log
            .lock()
            .issue_calls
            .iter()
            .any(|(r, id, _, _)| *r == PeerRole::GatewayTable && id == "fresh-table-02")
    );
    let saved = StackState::load(&state_dir).unwrap().unwrap();
    assert_eq!(
        saved.node_ids.get("gamja-agent").map(String::as_str),
        Some("stage-agent-99")
    );
    assert_eq!(
        saved.node_ids.get("gamja-gw-table").map(String::as_str),
        Some("fresh-table-02")
    );

    // Docker env sanitization strips GAMJA_*/COMPOSE_* and preserves DOCKER_*/PATH; ls/probe parsers work.
    let mut cmd = std::process::Command::new("docker");
    sanitize_docker_env_keys(
        &mut cmd,
        ["GAMJA_HTTPS_PORT", "COMPOSE_FILE", "DOCKER_HOST", "PATH"],
    );
    let removed: BTreeSet<String> = cmd
        .get_envs()
        .filter(|&(_, v)| v.is_none())
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    assert!(
        is_stripped_docker_env_key("GAMJA_HTTPS_PORT")
            && removed.contains("GAMJA_HTTPS_PORT")
            && removed.contains("COMPOSE_FILE")
    );
    assert!(
        !is_stripped_docker_env_key("DOCKER_HOST")
            && !removed.contains("DOCKER_HOST")
            && !removed.contains("PATH")
    );

    let vols = parse_volume_ls_output("agent-data\tp_a\towner-1\nc\tp_c\t\n");
    assert_eq!(vols.len(), 2);
    assert_eq!(
        (vols[0].owner_id.as_deref(), vols[1].owner_id.as_deref()),
        (Some("owner-1"), None)
    );
    let ctrs = parse_container_ls_output("c1\ts1\towner-1\nc2\ts2\t<no value>\n");
    assert_eq!(
        (ctrs[0].owner_id.as_deref(), ctrs[1].owner_id.as_deref()),
        (Some("owner-1"), None)
    );
    assert_eq!(
        parse_volume_probe_report(r#"{"status":"initialized","ca_pin_hex":"0101010101010101010101010101010101010101010101010101010101010101"}"#).unwrap(),
        VolumeInitState::Initialized { ca_pin: Some([0x01; 32]) }
    );
    assert_eq!(
        parse_pki_verification_output(r#"{"status":"valid"}"#).unwrap(),
        PkiVerification::Valid
    );
}

#[test]
fn direct_tls_reconcile_crash_recovery_and_ca_key_mismatch() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let compose_dir = repo_docker_dir();
    let runner = StubRunner::new();
    let mut args = default_up_args(&state_dir, &compose_dir);
    args.profile = Some(StackProfile::Direct);
    execute_up(&runner, &args).unwrap();

    let tls_root = state_dir.join("secrets/direct-tls");
    let root_ca_pin =
        cert_pem_sha256_pin(&model::fs::read_bounded(&tls_root.join("ca.crt"), 65536).unwrap())
            .unwrap();
    let s3_before = model::fs::read_bounded(&tls_root.join("gamja-gw-s3/tls.crt"), 65536).unwrap();

    // Incremental addition of two services interrupted after leaf 1: retry preserves leaf 1 and never reuses serial.
    let env_file = EnvFile::load(&state_dir.join(".env")).unwrap().unwrap();
    let mut state = StackState::load(&state_dir).unwrap().unwrap();
    let extra = [OptionalService::Table, OptionalService::Sqs];
    let expanded = enabled_workloads(StackProfile::Direct, &extra);
    let expanded_ids =
        resolve_service_node_ids(&compose_dir, StackProfile::Direct, &expanded, &env_file).unwrap();
    let mut tripped = false;
    assert!(
        direct_tls::reconcile_direct_tls_with_hook(
            &state_dir,
            &mut state,
            &env_file,
            &expanded,
            &expanded_ids,
            &mut |_| {
                if !tripped {
                    tripped = true;
                    return Err(Error::backend_message("crash after leaf 1"));
                }
                Ok(())
            }
        )
        .is_err()
            && tripped
    );

    let leaf_one = tls_root.join("gamja-gw-table/tls.crt");
    let cert1_before =
        model::fs::read_bounded(&leaf_one, contracts::validation::MAX_PEM_BYTES).unwrap();
    args.with = extra.to_vec();
    execute_up(&runner, &args).unwrap();
    let cert1 = model::fs::read_bounded(&leaf_one, contracts::validation::MAX_PEM_BYTES).unwrap();
    let cert2 = model::fs::read_bounded(
        &tls_root.join("gamja-gw-sqs/tls.crt"),
        contracts::validation::MAX_PEM_BYTES,
    )
    .unwrap();
    assert_eq!(cert1, cert1_before);
    assert_ne!(
        extract_x509_serial_bytes(&cert1),
        extract_x509_serial_bytes(&cert2)
    );
    assert_eq!(
        cert_pem_sha256_pin(
            &model::fs::read_bounded(&tls_root.join("gamja-gw-table/ca.crt"), 65536).unwrap()
        )
        .unwrap(),
        root_ca_pin
    );
    assert_eq!(
        model::fs::read_bounded(&tls_root.join("gamja-gw-s3/tls.crt"), 65536).unwrap(),
        s3_before
    );

    // Mismatched CA private key in direct-ca-seed.json fails closed before creating new leaf dir.
    let (other_ca, _) = CaAuthority::generate("other-ca", model::time::now_secs()).unwrap();
    let seed_path = state_dir.join("secrets/direct-ca-seed.json");
    let mut seed_json: serde_json::Value = serde_json::from_str(
        &model::fs::read_text(&seed_path, contracts::validation::MAX_CONFIG_BYTES).unwrap(),
    )
    .unwrap();
    seed_json["key_pkcs8_hex"] =
        serde_json::Value::String(model::hex::encode(&other_ca.key_pkcs8_der));
    model::fs::atomic_write(
        &seed_path,
        serde_json::to_string(&seed_json).unwrap().as_bytes(),
        None,
    )
    .unwrap();
    let mut with_rdb = args.clone();
    with_rdb.with = vec![OptionalService::Rdb];
    assert!(matches!(
        execute_up(&runner, &with_rdb),
        Err(Error::Conflict(_))
    ));
    assert!(!tls_root.join("gamja-gw-rdb").exists());

    // Removing a required private key fails before mutating state.json.
    fs::remove_file(tls_root.join("gamja-gw-s3/tls.key")).unwrap();
    let state_before = StackState::load(&state_dir).unwrap().unwrap();
    assert!(
        execute_up(&runner, &with_rdb)
            .unwrap_err()
            .to_string()
            .contains("gamja-gw-s3")
    );
    assert_eq!(StackState::load(&state_dir).unwrap().unwrap(), state_before);

    // Purge cleans all generated direct-tls files; fresh up recreates them.
    execute_down(&runner, &down_args(&args, true, true)).unwrap();
    assert!(!tls_root.exists() && !seed_path.exists());
    execute_up(&runner, &args).unwrap();
    assert!(leaf_one.is_file());

    // Staged direct-tls write interrupted before rename stays in same-device staging dir and recovers on retry.
    let stage_dir = tmp.path().join("staged-direct");
    let workloads = enabled_workloads(StackProfile::Direct, &[]);
    let ids: BTreeMap<_, _> = workloads
        .iter()
        .map(|w| (w.service.to_owned(), w.node_id.to_owned()))
        .collect();
    let mut st = StackState {
        owner_id: "fedcba9876543210fedcba9876543210".to_owned(),
        profile: StackProfile::Direct,
        with: vec![],
        compose_dir,
        project: "direct-staged".to_owned(),
        owned_files: BTreeSet::new(),
        pending_direct_tls_files: BTreeSet::new(),
        node_ids: ids.clone(),
        pending_owner_override_sha256: None,
        staging: None,
    };
    let mut seen_staged = None;
    assert!(
        direct_tls::reconcile_direct_tls_with_hooks(
            &stage_dir,
            &mut st,
            &EnvFile::default(),
            &workloads,
            &ids,
            &mut |_| Ok(()),
            &mut |phase, staged, target| {
                if phase == StagedWritePhase::BeforeRename
                    && target.file_name().and_then(|n| n.to_str()) == Some("tls.key")
                {
                    seen_staged = Some(staged.to_path_buf());
                    return Err(Error::backend_message("kill before rename"));
                }
                Ok(())
            },
        )
        .is_err()
    );
    let staged_path = seen_staged.unwrap();
    assert!(
        staged_path.is_file()
            && staged_path.parent().and_then(Path::parent)
                == Some(stage_dir.join("secrets/direct-tls").as_path())
    );
    let mut retry_st = StackState::load(&stage_dir).unwrap().unwrap();
    direct_tls::reconcile_direct_tls_material(
        &stage_dir,
        &mut retry_st,
        &EnvFile::default(),
        &workloads,
        &ids,
    )
    .unwrap();
    assert!(
        !staged_path.exists()
            && StackState::load(&stage_dir)
                .unwrap()
                .unwrap()
                .staging
                .is_none()
    );
}

fn extract_x509_serial_bytes(cert_pem: &[u8]) -> Vec<u8> {
    let certs = pki::parse_cert_chain(cert_pem).unwrap();
    fn tlv(input: &[u8]) -> (u8, &[u8], &[u8]) {
        let (tag, len_b) = (input[0], input[1]);
        let (len, rest) = if len_b & 0x80 == 0 {
            (usize::from(len_b), &input[2..])
        } else {
            let n = usize::from(len_b & 0x7f);
            let len = input[2..2 + n]
                .iter()
                .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
            (len, &input[2 + n..])
        };
        (tag, &rest[..len], &rest[len..])
    }
    let (_, cert_body, _) = tlv(certs[0].as_ref());
    let (_, tbs_body, _) = tlv(cert_body);
    let (tag, val, rest) = tlv(tbs_body);
    if tag == 0xa0 {
        let (stag, sval, _) = tlv(rest);
        assert_eq!(stag, 0x02);
        sval.to_vec()
    } else {
        assert_eq!(tag, 0x02);
        val.to_vec()
    }
}

#[test]
fn storage_probe_distinguishes_interrupted_init_witnessed_root_and_concurrent_commits() {
    use std::io::{Read, Seek, SeekFrom, Write};
    use volume::{
        PAGE_BYTES,
        block_container::{BlockContainer, BlockContainerFormat, BlockSuperblock, compute_layout},
        device::Group,
        format::{DATA_START, DeviceHeader, ROOT_OFFSETS, Root, WITNESS_BANKS},
    };

    let capacity = 16 << 20;
    // 1. Valid pool -> Initialized.
    let ok_dir = TempDir::new().unwrap();
    let ok_img = ok_dir.path().join("pool.img");
    drop(pool::Pool::create_image(&ok_img, capacity, volume::Limits::default()).unwrap());
    assert_eq!(
        volume_probe::inspect_storage_dir(ok_dir.path()).unwrap(),
        VolumeInitState::Initialized { ca_pin: None }
    );

    // 2. Superblock-only & truncated images -> PartialOrCorrupt.
    let layout = compute_layout(capacity, None).unwrap();
    let encoded_sb = BlockSuperblock {
        generation: 1,
        pool_id: [0x11; 16],
        replica_id: [0x22; 16],
        disk_id: "disk-00".into(),
        capacity: layout.capacity,
        slab_slot_bytes: layout.slab_slot_bytes,
        wal_region: layout.wal_region,
        btree_region: layout.btree_region,
        slab_region: layout.slab_region,
        slab_index_region: layout.slab_index_region,
    }
    .encode()
    .unwrap();
    for (len, expect_substr) in [
        (capacity, ""),
        (64 * 1024, "smaller than declared capacity"),
    ] {
        let d = TempDir::new().unwrap();
        let mut f = fs::File::create(d.path().join("pool.img")).unwrap();
        f.set_len(len).unwrap();
        f.write_all(&encoded_sb).unwrap();
        f.sync_all().unwrap();
        assert!(
            matches!(volume_probe::inspect_storage_dir(d.path()).unwrap(), VolumeInitState::PartialOrCorrupt(ref m) if m.contains(expect_substr))
        );
    }

    // 3. Container-only & interrupted binding commit -> PartialOrCorrupt.
    let c_dir = TempDir::new().unwrap();
    drop(
        BlockContainer::format_file(
            c_dir.path().join("pool.img"),
            capacity,
            BlockContainerFormat {
                pool_id: [0x33; 16],
                replica_id: [0x44; 16],
                disk_id: "disk-00".into(),
                slab_slot_bytes: None,
            },
        )
        .unwrap(),
    );
    assert!(matches!(
        volume_probe::inspect_storage_dir(c_dir.path()).unwrap(),
        VolumeInitState::PartialOrCorrupt(_)
    ));

    let int_dir = TempDir::new().unwrap();
    let pool = pool::Pool::initialize_store_with_slab(
        Group::create_image(int_dir.path().join("pool.img"), capacity).unwrap(),
        volume::Limits::default(),
        None,
    )
    .unwrap();
    let store = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
    let container = store.block_container().clone();
    assert!(
        volume::journal::Shard::create_embedded_pair_with_binding(
            &container,
            store.clone(),
            [0, 1],
            |_, _| Err(Error::backend_message("abort"))
        )
        .is_err()
    );
    drop((container, store, pool));
    assert!(
        matches!(volume_probe::inspect_storage_dir(int_dir.path()).unwrap(), VolumeInitState::PartialOrCorrupt(ref m) if m.contains("no committed shared approval binding"))
    );

    // 4. Witnessed root selection vs unwitnessed candidate.
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&ok_img)
        .unwrap();
    let mut page = [0; PAGE_BYTES];
    file.read_exact(&mut page).unwrap();
    let base = BlockSuperblock::decode(&page)
        .unwrap()
        .layout()
        .unwrap()
        .btree_region
        .offset;
    file.seek(SeekFrom::Start(base)).unwrap();
    file.read_exact(&mut page).unwrap();
    let header = DeviceHeader::decode(&page).unwrap();
    let committed = Group::inspect_committed_root_buffered(&mut file, base, &header).unwrap();
    let committed_slot = ROOT_OFFSETS
        .iter()
        .position(|off| {
            file.seek(SeekFrom::Start(base + off)).unwrap();
            file.read_exact(&mut page).unwrap();
            Root::decode(&page).is_ok_and(|r| r == committed)
        })
        .unwrap();
    let cand_off = base + ROOT_OFFSETS[1 - committed_slot];
    file.seek(SeekFrom::Start(cand_off)).unwrap();
    file.read_exact(&mut page).unwrap();
    let prior = Root::decode(&page).unwrap();
    let mut cand = committed.clone();
    cand.generation += 1;
    cand.app_root = None;
    file.seek(SeekFrom::Start(cand_off)).unwrap();
    file.write_all(&cand.encode().unwrap()).unwrap();
    file.sync_all().unwrap();
    assert_eq!(
        volume_probe::inspect_storage_dir(ok_dir.path()).unwrap(),
        VolumeInitState::Initialized { ca_pin: None }
    );

    file.seek(SeekFrom::Start(cand_off)).unwrap();
    file.write_all(&prior.encode().unwrap()).unwrap();
    for off in WITNESS_BANKS[committed_slot] {
        file.seek(SeekFrom::Start(base + off)).unwrap();
        file.write_all(&[0; PAGE_BYTES]).unwrap();
    }
    file.sync_all().unwrap();
    drop(file);
    assert!(
        matches!(volume_probe::inspect_storage_dir(ok_dir.path()).unwrap(), VolumeInitState::PartialOrCorrupt(ref m) if m.contains("no committed shared approval binding"))
    );

    // 5. Concurrent checkpoint retry during root/witness read and B-tree page read.
    let live_dir = TempDir::new().unwrap();
    let live_img = live_dir.path().join("pool.img");
    let live_pool =
        pool::Pool::create_image(&live_img, capacity, volume::Limits::default()).unwrap();
    let mut setup = fs::File::open(&live_img).unwrap();
    setup.read_exact(&mut page).unwrap();
    let l_layout = BlockSuperblock::decode(&page).unwrap().layout().unwrap();
    setup
        .seek(SeekFrom::Start(l_layout.btree_region.offset))
        .unwrap();
    setup.read_exact(&mut page).unwrap();
    let l_header = DeviceHeader::decode(&page).unwrap();

    struct RaceReader<'a> {
        file: fs::File,
        pos: u64,
        base: u64,
        root_reads: usize,
        on_data: bool,
        fired: bool,
        on_fire: Option<Box<dyn FnOnce() + 'a>>,
    }
    impl Seek for RaceReader<'_> {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.pos = self.file.seek(pos)?;
            Ok(self.pos)
        }
    }
    impl Read for RaceReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let rel = self.pos.saturating_sub(self.base);
            let trigger = if self.on_data {
                rel >= DATA_START
            } else {
                self.root_reads == ROOT_OFFSETS.len()
                    && WITNESS_BANKS.iter().flatten().any(|&o| o == rel)
            };
            if !self.fired && trigger {
                self.fired = true;
                if let Some(f) = self.on_fire.take() {
                    f();
                }
                if self.on_data {
                    buf.fill(0xAA);
                    self.pos += buf.len() as u64;
                    return Ok(buf.len());
                }
            }
            if ROOT_OFFSETS.contains(&rel) {
                self.root_reads += 1;
            }
            let n = self.file.read(buf)?;
            self.pos += n as u64;
            Ok(n)
        }
    }
    for on_data in [false, true] {
        let mut r = RaceReader {
            file: fs::File::open(&live_img).unwrap(),
            pos: 0,
            base: l_layout.btree_region.offset,
            root_reads: 0,
            on_data,
            fired: false,
            on_fire: Some(Box::new(|| {
                live_pool.checkpoint().unwrap();
            })),
        };
        assert_eq!(
            volume_probe::inspect_storage_btree_snapshot(
                &mut r,
                l_layout.btree_region.offset,
                l_layout.btree_region.len,
                &l_header
            )
            .unwrap(),
            VolumeInitState::Initialized { ca_pin: None }
        );
        assert!(r.fired);
    }
}

#[test]
fn pki_check_aligns_with_runtime_loader_and_validates_signature_chain() {
    let now = model::time::now_secs();
    let (ca_mat, ca_auth) = CaAuthority::generate("gamja-pki-r2", now).unwrap();
    let ca_pin = ca_auth.sha256_pin();
    let kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();

    // Parseable identity without SPIFFE principal must fail closed as Mismatched, not Unusable.
    assert!(matches!(
        verify_pki_identity(
            ca_mat.cert_pem.as_bytes(),
            ca_mat.cert_pem.as_bytes(),
            ca_mat.key_pem.as_bytes(),
            &ca_pin,
            PeerRole::GatewayS3,
            "gamja-gw-s3-1"
        ),
        PkiVerification::Mismatched(_)
    ));

    let valid_leaf = ca_auth
        .sign_leaf(&LeafCertSpec {
            serial: 5,
            role: PeerRole::GatewayS3,
            node_id: "gamja-gw-s3-1",
            dns_names: &["gamja-gw-s3".to_owned()],
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })
        .unwrap();
    let mut tampered = valid_leaf.cert_der.clone();
    *tampered.last_mut().unwrap() ^= 0xff;
    use base64::Engine as _;
    let tampered_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(&tampered)
    );
    assert!(matches!(
        verify_pki_identity(
            ca_mat.cert_pem.as_bytes(),
            tampered_pem.as_bytes(),
            kp.key_pem.as_bytes(),
            &ca_pin,
            PeerRole::GatewayS3,
            "gamja-gw-s3-1"
        ),
        PkiVerification::Mismatched(_)
    ));

    // Multi-root bundle: wrong pinned first root fails closed; matching pinned first root succeeds.
    let (other_ca, _) = CaAuthority::generate("other-root", now).unwrap();
    let other_pin = cert_pem_sha256_pin(other_ca.cert_pem.as_bytes()).unwrap();
    let committed = TempDir::new().unwrap();
    transport::bootstrap::write_pki_files_atomic(
        committed.path(),
        format!("{}{}", other_ca.cert_pem, ca_mat.cert_pem).as_bytes(),
        valid_leaf.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )
    .unwrap();
    assert!(
        matches!(verify_committed_pki_dir(committed.path(), &other_pin, PeerRole::GatewayS3, "gamja-gw-s3-1").unwrap(), PkiVerification::Mismatched(ref r) if r.contains("chain"))
    );
    assert_eq!(
        verify_pki_identity(
            format!("{}{}", ca_mat.cert_pem, other_ca.cert_pem).as_bytes(),
            valid_leaf.cert_pem.as_bytes(),
            kp.key_pem.as_bytes(),
            &ca_pin,
            PeerRole::GatewayS3,
            "gamja-gw-s3-1"
        ),
        PkiVerification::Valid
    );
}

#[test]
fn compose_adapter_resolves_inherited_interpolation_and_colon_assignments() {
    const CHILD_CASE: &str = "GAMJA_TEST_COMPOSE_CHILD";
    if std::env::var_os(CHILD_CASE).is_none() {
        use std::process::Command;
        if !Command::new("docker")
            .args(["compose", "version", "--short"])
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return;
        }
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "up::tests::compose_adapter_resolves_inherited_interpolation_and_colon_assignments",
            ])
            .env(CHILD_CASE, "1")
            .env("NODE_PREFIX", "inherited")
            .env("GAMJA_AGENT_NODE_ID", "must-be-stripped")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        return;
    }

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("enrolled-state");
    fs::create_dir_all(&state_dir).unwrap();
    model::fs::atomic_write(
        &state_dir.join(".env"),
        b"NODE_PREFIX=file\nGAMJA_AGENT_NODE_ID: \"${NODE_PREFIX}-agent\"\n",
        None,
    )
    .unwrap();
    let runner = StubRunner {
        compose_config: Some(DockerComposeRunner::default()),
        ..StubRunner::new()
    };
    let args = default_up_args(&state_dir, &repo_docker_dir());
    assert!(execute_up(&runner, &args).unwrap().tokens_issued_count > 0);
    assert_eq!(
        StackState::load(&state_dir)
            .unwrap()
            .unwrap()
            .node_ids
            .get("gamja-agent")
            .map(String::as_str),
        Some("inherited-agent")
    );

    model::fs::atomic_write(
        &state_dir.join(".env"),
        b"GAMJA_AGENT_NODE_ID=different-agent\n",
        None,
    )
    .unwrap();
    runner.stop_service("gamja-test", "gamja-agent");
    runner.clear_calls();
    assert_eq!(execute_up(&runner, &args).unwrap().tokens_issued_count, 0);
    let override_raw = model::fs::read_text(
        &state_dir.join(OWNER_OVERRIDE_FILE_NAME),
        contracts::validation::MAX_CONFIG_BYTES,
    )
    .unwrap();
    assert!(override_raw.contains("GAMJA_NODE_ID: \"inherited-agent\""));
}

#[cfg(unix)]
#[test]
fn docker_runner_pins_single_target_for_lock_inventory_and_teardown() {
    use std::os::unix::{
        fs::PermissionsExt,
        net::{SocketAddr, UnixListener, UnixStream},
    };
    fn socket_addr(host: &str) -> SocketAddr {
        let path = host.strip_prefix("unix://").unwrap();
        #[cfg(target_os = "linux")]
        if let Some(name) = path.strip_prefix('@') {
            use std::os::linux::net::SocketAddrExt;
            return SocketAddr::from_abstract_name(name).unwrap();
        }
        SocketAddr::from_pathname(path).unwrap()
    }
    const TEST_NAME: &str =
        "up::tests::docker_runner_pins_single_target_for_lock_inventory_and_teardown";
    const CHILD_CASE: &str = "GAMJA_TEST_DOCKER_TARGET_CHILD";
    if std::env::var_os("GAMJA_TEST_DOCKER_SOCKET_PROBE").is_some() {
        UnixStream::connect_addr(&socket_addr(&std::env::var("DOCKER_HOST").unwrap())).unwrap();
        return;
    }
    if std::env::var_os(CHILD_CASE).is_none() {
        let tmp = TempDir::new_in("/tmp").unwrap();
        let caller_cwd = tmp.path().join("caller".repeat(20));
        let caller_cfg = caller_cwd.join("rel-docker-cfg");
        fs::create_dir_all(&caller_cfg).unwrap();
        let abs_host = format!("unix://{}", tmp.path().join("docker.sock").display());
        let hosts = [None, Some("unix://docker.sock"), Some(abs_host.as_str())];
        for host in hosts {
            model::fs::atomic_write(&caller_cfg.join("active-context"), b"ctx-a\n", None).unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .args(["--exact", TEST_NAME])
                .current_dir(&caller_cwd)
                .env(CHILD_CASE, tmp.path())
                .env("DOCKER_CONFIG", "rel-docker-cfg")
                .env_remove("DOCKER_HOST")
                .env_remove("DOCKER_CONTEXT");
            if let Some(h) = host {
                child.env("DOCKER_HOST", h);
            }
            let out = child.output().unwrap();
            assert!(
                out.status.success(),
                "host={host:?}\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        return;
    }
    let root = PathBuf::from(std::env::var_os(CHILD_CASE).unwrap());
    let caller_cfg = Path::new("rel-docker-cfg").canonicalize().unwrap();
    let expected_host = std::env::var("DOCKER_HOST").unwrap_or_default();
    let _listener = (!expected_host.is_empty())
        .then(|| UnixListener::bind_addr(&socket_addr(&expected_host)).unwrap());
    let compose_dir = root.join("compose-project");
    fs::create_dir_all(compose_dir.join("rel-docker-cfg")).unwrap();
    model::fs::atomic_write(&compose_dir.join("compose.yaml"), b"services: {}\n", None).unwrap();
    let log_file = root.join("docker.log");
    model::fs::atomic_write(&log_file, b"", None).unwrap();
    let fake_docker = root.join("fake-docker.sh");
    let script = format!(
        "#!/bin/sh\nset -eu\nif [ -n \"${{DOCKER_HOST:-}}\" ]; then GAMJA_TEST_DOCKER_SOCKET_PROBE=1 \"{}\" --exact \"{TEST_NAME}\" >&2; fi\nprintf '%s|%s|%s|%s\\n' \"${{DOCKER_CONFIG:-}}\" \"${{DOCKER_CONTEXT:-}}\" \"${{DOCKER_HOST:-}}\" \"$*\" >> \"{}\"\ncase \"$1\" in\n  context) [ \"${{2:-}}\" = show ] && cat \"${{DOCKER_CONFIG}}/active-context\" ;;\n  info) [ \"${{3:-}}\" = \"{{{{.ID}}}}\" ] && echo daemon-id-a || echo 27.0.0 ;;\n  ps) printf 'ctx-b\\n' > \"${{DOCKER_CONFIG}}/active-context\" ;;\n  compose) [ \"${{2:-}}\" = version ] && echo 2.27.0 || true ;;\nesac\n",
        std::env::current_exe().unwrap().display(),
        log_file.display()
    );
    model::fs::atomic_write(&fake_docker, script.as_bytes(), Some(0o755)).unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let state_dir = state_dir.canonicalize().unwrap();
    model::fs::atomic_write(&state_dir.join(".env"), b"", None).unwrap();
    model::fs::atomic_write(
        &state_dir.join(OWNER_OVERRIDE_FILE_NAME),
        b"services: {}\n",
        None,
    )
    .unwrap();
    let compose_dir = compose_dir.canonicalize().unwrap();
    StackState {
        owner_id: "0123456789abcdef0123456789abcdef".to_owned(),
        profile: StackProfile::Default,
        with: vec![],
        compose_dir: compose_dir.clone(),
        project: "pin-target-proj".to_owned(),
        owned_files: BTreeSet::from([OWNER_OVERRIDE_FILE_NAME.to_owned()]),
        pending_direct_tls_files: BTreeSet::new(),
        node_ids: BTreeMap::new(),
        pending_owner_override_sha256: None,
        staging: None,
    }
    .save(&state_dir)
    .unwrap();

    execute_down(
        &DockerComposeRunner::with_docker_bin(fake_docker),
        &DownArgs {
            profile: None,
            compose_dir: None,
            state_dir: Some(state_dir),
            project: None,
            volumes: true,
            purge: false,
        },
    )
    .unwrap();

    let log = model::fs::read_text(&log_file, contracts::validation::MAX_CONFIG_BYTES).unwrap();
    let expected_cfg = caller_cfg.to_string_lossy();
    let expected_ctx = if expected_host.is_empty() {
        "ctx-a"
    } else {
        ""
    };
    let mut saw_down = false;
    for line in log.lines() {
        let mut p = line.splitn(4, '|');
        let (cfg, ctx, host, cmd) = (
            p.next().unwrap(),
            p.next().unwrap(),
            p.next().unwrap(),
            p.next().unwrap(),
        );
        assert_eq!(cfg, expected_cfg);
        if cmd == "context show" {
            continue;
        }
        assert_eq!((ctx, host), (expected_ctx, expected_host.as_str()));
        if cmd.starts_with("compose ") && cmd.contains(" down --volumes ") {
            saw_down = true;
        }
    }
    assert!(saw_down, "{log}");
}
