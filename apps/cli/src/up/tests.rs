use super::*;
use contracts::controller::{IssuedJoinToken, JoinTokenSummary, PeerRole};
use parking_lot::Mutex;
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop};
use pki_check::{PkiVerification, verify_pki_identity};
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
};
use tempfile::TempDir;
use zeroize::Zeroizing;

#[derive(Clone, Debug)]
struct MockPkiBundle {
    ca_pem: Vec<u8>,
    cert_pem: Vec<u8>,
    key_pem: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Debug)]
struct MockVolume {
    docker_name: String,
    owner_id: Option<String>,
    init_state: VolumeInitState,
    committed_pki: Option<MockPkiBundle>,
}

#[derive(Clone, Debug)]
struct MockContainer {
    status: ContainerStatus,
    owner_id: Option<String>,
}

struct MockProjectState {
    volumes: BTreeMap<String, MockVolume>,
    containers: BTreeMap<String, MockContainer>,
    tokens: Vec<JoinTokenSummary>,
    ca_auth: Option<CaAuthority>,
    ca_cert_pem: Option<String>,
    next_cert_serial: u64,
}

impl Default for MockProjectState {
    fn default() -> Self {
        Self {
            volumes: BTreeMap::new(),
            containers: BTreeMap::new(),
            tokens: Vec::new(),
            ca_auth: None,
            ca_cert_pem: None,
            next_cert_serial: 2,
        }
    }
}

impl MockProjectState {
    fn ensure_ca(&mut self) -> ([u8; 32], String) {
        if let (Some(auth), Some(pem)) = (&self.ca_auth, &self.ca_cert_pem) {
            return (auth.sha256_pin(), pem.clone());
        }
        let now = model::time::now_secs();
        let (mat, auth) = CaAuthority::generate("gamja-test-cluster", now).unwrap();
        let pin = auth.sha256_pin();
        let pem = mat.cert_pem;
        self.ca_auth = Some(auth);
        self.ca_cert_pem = Some(pem.clone());
        (pin, pem)
    }

    fn sign_workload_bundle(&mut self, role: PeerRole, node_id: &str) -> MockPkiBundle {
        let (_, ca_pem) = self.ensure_ca();
        let serial = self.next_cert_serial;
        self.next_cert_serial += 1;
        let auth = self.ca_auth.as_ref().unwrap();
        let kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
        let leaf = auth
            .sign_leaf(&LeafCertSpec {
                serial,
                role,
                node_id,
                dns_names: &[node_id.to_owned(), "localhost".to_owned()],
                ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                pubkey_sec1: &kp.pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: model::time::now_secs(),
            })
            .unwrap();
        MockPkiBundle {
            ca_pem: ca_pem.into_bytes(),
            cert_pem: leaf.cert_pem.into_bytes(),
            key_pem: Zeroizing::new(kp.key_pem.as_bytes().to_vec()),
        }
    }
}

#[derive(Default)]
struct MockDockerState {
    docker_ok: bool,
    docker_err: Option<String>,
    issue_err: Option<String>,
    projects: BTreeMap<String, MockProjectState>,
    init_calls: Vec<String>,
    up_calls: Vec<Vec<String>>,
    issue_calls: Vec<(PeerRole, String, u64, u32)>,
    down_calls: Vec<(bool, Vec<String>)>,
    removed_stubs: Vec<String>,
    next_token_seq: u8,
    fail_enroll_for: BTreeSet<String>,
    /// Consume the join token and create the PKI volume, but skip committing PKI (simulates crash
    /// between controller token consumption and atomic `current` symlink switch).
    fail_persist_pki_for: BTreeSet<String>,
    /// Create empty volume(s) for an init service and then fail the init container.
    fail_init_after_volume_create: BTreeMap<String, VolumeInitState>,
}

impl MockDockerState {
    fn project_mut(&mut self, project: &str) -> &mut MockProjectState {
        self.projects.entry(project.to_owned()).or_default()
    }
}

struct FakeComposeRunner {
    compose_config: Option<DockerComposeRunner>,
    state: Mutex<MockDockerState>,
    locks: TempDir,
    up_during_down: Mutex<Option<UpArgs>>,
}

impl FakeComposeRunner {
    fn new() -> Self {
        Self {
            compose_config: None,
            state: Mutex::new(MockDockerState {
                docker_ok: true,
                ..MockDockerState::default()
            }),
            locks: TempDir::new().unwrap(),
            up_during_down: Mutex::new(None),
        }
    }

    fn failing_docker(msg: &str) -> Self {
        Self {
            compose_config: None,
            state: Mutex::new(MockDockerState {
                docker_ok: false,
                docker_err: Some(msg.to_owned()),
                ..MockDockerState::default()
            }),
            locks: TempDir::new().unwrap(),
            up_during_down: Mutex::new(None),
        }
    }

    fn stop_service(&self, project: &str, service: &str) {
        let mut st = self.state.lock();
        if let Some(proj) = st.projects.get_mut(project)
            && let Some(c) = proj.containers.get_mut(service)
        {
            c.status.state = "exited".to_owned();
            c.status.health = String::new();
            c.status.status = "Exited (0) 2 seconds ago".to_owned();
        }
    }

    fn clear_join_token_records(&self, project: &str) {
        let mut st = self.state.lock();
        if let Some(proj) = st.projects.get_mut(project) {
            proj.tokens.clear();
        }
    }

    fn set_volume_pki(&self, project: &str, logical_vol: &str, bundle: Option<MockPkiBundle>) {
        let mut st = self.state.lock();
        let proj = st.project_mut(project);
        let owner_id = proj.volumes.values().find_map(|v| v.owner_id.clone());
        let entry = proj
            .volumes
            .entry(logical_vol.to_owned())
            .or_insert_with(|| MockVolume {
                docker_name: format!("{project}_{logical_vol}"),
                owner_id,
                init_state: VolumeInitState::Empty,
                committed_pki: None,
            });
        entry.committed_pki = bundle;
    }

    fn set_volume_init_state(&self, project: &str, logical_vol: &str, init_state: VolumeInitState) {
        let mut st = self.state.lock();
        let proj = st.project_mut(project);
        let existing_owner = proj
            .volumes
            .get(logical_vol)
            .and_then(|v| v.owner_id.clone())
            .or_else(|| proj.volumes.values().find_map(|v| v.owner_id.clone()));
        proj.volumes.insert(
            logical_vol.to_owned(),
            MockVolume {
                docker_name: format!("{project}_{logical_vol}"),
                owner_id: existing_owner,
                init_state,
                committed_pki: None,
            },
        );
    }

    fn clear_call_logs(&self) {
        let mut st = self.state.lock();
        st.init_calls.clear();
        st.up_calls.clear();
        st.issue_calls.clear();
        st.down_calls.clear();
        st.removed_stubs.clear();
    }
}

impl ComposeRunner for FakeComposeRunner {
    fn lock_project(&self, project: &str) -> Result<fs::File> {
        runner::lock_project_file(self.locks.path(), "fake-daemon", project)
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

    fn check_docker(&self) -> Result<()> {
        let st = self.state.lock();
        if st.docker_ok {
            Ok(())
        } else {
            Err(Error::backend_message(
                st.docker_err
                    .clone()
                    .unwrap_or_else(|| "docker unavailable".to_owned()),
            ))
        }
    }

    fn list_project_volumes(&self, project: &str) -> Result<Vec<ProjectVolume>> {
        let st = self.state.lock();
        let Some(proj) = st.projects.get(project) else {
            return Ok(Vec::new());
        };
        Ok(proj
            .volumes
            .iter()
            .map(|(logical, v)| ProjectVolume {
                logical: logical.clone(),
                docker_name: v.docker_name.clone(),
                owner_id: v.owner_id.clone(),
            })
            .collect())
    }

    fn list_project_containers(&self, project: &str) -> Result<Vec<ProjectContainer>> {
        let st = self.state.lock();
        let Some(proj) = st.projects.get(project) else {
            return Ok(Vec::new());
        };
        Ok(proj
            .containers
            .iter()
            .map(|(svc, c)| ProjectContainer {
                name: format!("{project}-{svc}-1"),
                service: svc.clone(),
                owner_id: c.owner_id.clone(),
            })
            .collect())
    }

    fn inspect_volume_init(
        &self,
        ctx: &ComposeContext,
        docker_volume: &str,
        _kind: InitTargetKind,
    ) -> Result<VolumeInitState> {
        let st = self.state.lock();
        let Some(proj) = st.projects.get(&ctx.project) else {
            return Ok(VolumeInitState::Empty);
        };
        for vol in proj.volumes.values() {
            if vol.docker_name == docker_volume {
                return Ok(vol.init_state.clone());
            }
        }
        Ok(VolumeInitState::Empty)
    }

    fn remove_empty_storage_stub(&self, ctx: &ComposeContext, docker_volume: &str) -> Result<()> {
        let mut st = self.state.lock();
        st.removed_stubs.push(docker_volume.to_owned());
        if let Some(proj) = st.projects.get_mut(&ctx.project) {
            for vol in proj.volumes.values_mut() {
                if vol.docker_name == docker_volume
                    && vol.init_state == VolumeInitState::EmptyStorageStub
                {
                    vol.init_state = VolumeInitState::Empty;
                }
            }
        }
        Ok(())
    }

    fn read_controller_ca_pem(
        &self,
        ctx: &ComposeContext,
        _controller_service: &str,
        _pki_dir: &str,
    ) -> Result<Vec<u8>> {
        let mut st = self.state.lock();
        let proj = st.project_mut(&ctx.project);
        let (_, pem) = proj.ensure_ca();
        Ok(pem.into_bytes())
    }

    fn verify_workload_pki(
        &self,
        ctx: &ComposeContext,
        docker_volume: &str,
        expected_ca_pin: &[u8; 32],
        expected_role: PeerRole,
        expected_node_id: &str,
    ) -> Result<PkiVerification> {
        let st = self.state.lock();
        let Some(proj) = st.projects.get(&ctx.project) else {
            return Ok(PkiVerification::Unusable("no project".to_owned()));
        };
        for vol in proj.volumes.values() {
            if vol.docker_name == docker_volume {
                return Ok(match vol.committed_pki.as_ref() {
                    Some(bundle) => verify_pki_identity(
                        &bundle.ca_pem,
                        &bundle.cert_pem,
                        &bundle.key_pem,
                        expected_ca_pin,
                        expected_role,
                        expected_node_id,
                    ),
                    None => PkiVerification::Unusable("no committed PKI".to_owned()),
                });
            }
        }
        Ok(PkiVerification::Unusable("volume not found".to_owned()))
    }

    fn compose_ps(&self, ctx: &ComposeContext) -> Result<Vec<ContainerStatus>> {
        let st = self.state.lock();
        let Some(proj) = st.projects.get(&ctx.project) else {
            return Ok(Vec::new());
        };
        Ok(proj.containers.values().map(|c| c.status.clone()).collect())
    }

    fn compose_run_init(&self, ctx: &ComposeContext, init_service: &str) -> Result<()> {
        let mut st = self.state.lock();
        st.init_calls.push(init_service.to_owned());
        let project = ctx.project.clone();
        let owner_id = extract_owner_id_from_override(ctx.owner_override_file.as_deref());

        if let Some(partial_state) = st.fail_init_after_volume_create.remove(init_service) {
            let proj = st.project_mut(&project);
            for vol in init_volumes_for_service(init_service) {
                proj.volumes.insert(
                    (*vol).to_owned(),
                    MockVolume {
                        docker_name: format!("{project}_{vol}"),
                        owner_id: owner_id.clone(),
                        init_state: partial_state.clone(),
                        committed_pki: None,
                    },
                );
            }
            return Err(Error::backend_message(format!(
                "simulated `{init_service}` failure after creating volumes"
            )));
        }

        let proj = st.project_mut(&project);
        let is_controller = matches!(init_service, "init-controller" | "init-ha-controllers");
        let ca_pin = if is_controller {
            Some(proj.ensure_ca().0)
        } else {
            None
        };
        for vol in init_volumes_for_service(init_service) {
            proj.volumes.insert(
                (*vol).to_owned(),
                MockVolume {
                    docker_name: format!("{project}_{vol}"),
                    owner_id: owner_id.clone(),
                    init_state: VolumeInitState::Initialized { ca_pin },
                    committed_pki: None,
                },
            );
        }
        Ok(())
    }

    fn compose_up_wait(
        &self,
        ctx: &ComposeContext,
        services: &[&str],
        _timeout_secs: u64,
    ) -> Result<()> {
        let mut st = self.state.lock();
        st.up_calls
            .push(services.iter().map(|s| (*s).to_owned()).collect());
        let workloads = enabled_workloads(ctx.profile, &ctx.with);
        let node_ids = self.resolve_node_ids(ctx, &workloads)?;
        let fail_enroll = st.fail_enroll_for.clone();
        let fail_persist = st.fail_persist_pki_for.clone();
        let project = ctx.project.clone();
        let owner_id = extract_owner_id_from_override(ctx.owner_override_file.as_deref());
        let proj = st.project_mut(&project);

        for &svc_name in services {
            let mut healthy = true;
            if let Some(spec) = workloads.iter().find(|s| s.service == svc_name) {
                let effective_node_id = node_ids
                    .get(spec.service)
                    .map(String::as_str)
                    .unwrap_or(spec.node_id);
                if spec.service == "gamja-id" {
                    proj.volumes
                        .entry("id-vault-data".to_owned())
                        .or_insert_with(|| MockVolume {
                            docker_name: format!("{project}_id-vault-data"),
                            owner_id: owner_id.clone(),
                            init_state: VolumeInitState::Initialized { ca_pin: None },
                            committed_pki: None,
                        });
                }
                if fail_enroll.contains(svc_name) {
                    healthy = false;
                } else if fail_persist.contains(svc_name) {
                    // Consume the matching join token AND create the PKI volume, but do NOT
                    // persist committed PKI (simulates crash after token consumption).
                    if let Some(tok) = proj.tokens.iter_mut().rev().find(|t| {
                        t.role == spec.role
                            && t.node_hint.as_deref() == Some(effective_node_id)
                            && t.used_count == 0
                    }) {
                        tok.used_count = 1;
                    }
                    proj.volumes
                        .entry(spec.pki_volume.to_owned())
                        .or_insert_with(|| MockVolume {
                            docker_name: format!("{project}_{}", spec.pki_volume),
                            owner_id: owner_id.clone(),
                            init_state: VolumeInitState::Empty,
                            committed_pki: None,
                        });
                    healthy = false;
                } else if ctx.profile.has_controller() {
                    let already_committed = proj
                        .volumes
                        .get(spec.pki_volume)
                        .and_then(|v| v.committed_pki.as_ref())
                        .is_some();
                    if !already_committed {
                        // Require a matching unused join token for the effective node_id.
                        let tok = proj.tokens.iter_mut().rev().find(|t| {
                            t.role == spec.role
                                && t.node_hint.as_deref() == Some(effective_node_id)
                                && t.used_count == 0
                        });
                        if let Some(tok) = tok {
                            tok.used_count = 1;
                            let bundle = proj.sign_workload_bundle(spec.role, effective_node_id);
                            proj.volumes.insert(
                                spec.pki_volume.to_owned(),
                                MockVolume {
                                    docker_name: format!("{project}_{}", spec.pki_volume),
                                    owner_id: owner_id.clone(),
                                    init_state: VolumeInitState::Initialized { ca_pin: None },
                                    committed_pki: Some(bundle),
                                },
                            );
                        } else {
                            return Err(Error::backend_message(format!(
                                "workload `{svc_name}` (node_id `{effective_node_id}`) had neither committed PKI nor a matching unused join token"
                            )));
                        }
                    }
                }
            }
            proj.containers.insert(
                svc_name.to_owned(),
                MockContainer {
                    status: ContainerStatus {
                        service: svc_name.to_owned(),
                        state: if healthy { "running" } else { "exited" }.to_owned(),
                        health: if healthy { "healthy" } else { "unhealthy" }.to_owned(),
                        status: if healthy {
                            "Up 3 seconds (healthy)"
                        } else {
                            "Exited (1) 1 second ago"
                        }
                        .to_owned(),
                    },
                    owner_id: owner_id.clone(),
                },
            );
        }
        Ok(())
    }

    fn exec_join_token_issue(
        &self,
        ctx: &ComposeContext,
        params: &JoinTokenIssueParams<'_>,
    ) -> Result<Zeroizing<String>> {
        let mut st = self.state.lock();
        if let Some(err) = &st.issue_err {
            return Err(Error::backend_message(redact_join_tokens(err)));
        }
        st.next_token_seq = st.next_token_seq.wrapping_add(1).max(1);
        let seq = st.next_token_seq;
        st.issue_calls.push((
            params.role,
            params.node_id.to_owned(),
            params.ttl_secs,
            params.max_uses,
        ));
        let project = ctx.project.clone();
        let proj = st.project_mut(&project);
        let (pin, _) = proj.ensure_ca();
        let token_id = [seq; 16];
        let secret = [seq.wrapping_add(0x10); 16];
        let tok = pki::JoinToken {
            token_id,
            secret,
            ca_sha256_pin: pin,
        };
        proj.tokens.push(JoinTokenSummary {
            token_id,
            role: params.role,
            node_hint: Some(params.node_id.to_owned()),
            created_by: "bootstrap-admin".to_owned(),
            created_at_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_000_900_000,
            max_uses: params.max_uses,
            used_count: 0,
            revoked: false,
        });
        Ok(tok.encode())
    }

    fn compose_down(
        &self,
        ctx: &ComposeContext,
        all_profiles: &[&str],
        volumes: bool,
    ) -> Result<()> {
        if let Some(replacement) = self.up_during_down.lock().take() {
            let err = execute_up(self, &replacement).unwrap_err();
            assert!(matches!(err, Error::Conflict(ref why) if why.contains("lifecycle operation")));
        }
        let mut st = self.state.lock();
        st.down_calls.push((
            volumes,
            all_profiles.iter().map(|s| (*s).to_owned()).collect(),
        ));
        if let Some(proj) = st.projects.get_mut(&ctx.project) {
            proj.containers.clear();
            if volumes {
                proj.volumes.clear();
                proj.tokens.clear();
                proj.ca_auth = None;
                proj.ca_cert_pem = None;
            }
        }
        Ok(())
    }
}

fn extract_owner_id_from_override(path: Option<&Path>) -> Option<String> {
    let raw = model::fs::read_text(path?, contracts::validation::MAX_CONFIG_BYTES).ok()?;
    for line in raw.lines() {
        if let Some((_, val)) = line.split_once("io.gamja.bootstrap.owner:") {
            let id = val.trim().trim_matches('"').trim_matches('\'');
            if !id.is_empty() {
                return Some(id.to_owned());
            }
        }
    }
    None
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

fn purge_args(args: &UpArgs) -> DownArgs {
    DownArgs {
        profile: args.profile,
        project: args.project.clone(),
        state_dir: args.state_dir.clone(),
        compose_dir: args.compose_dir.clone(),
        volumes: true,
        purge: true,
    }
}

#[test]
fn first_up_initializes_env_issues_900s_single_use_tokens_and_never_leaks_secrets() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());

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
    assert_eq!(summary.tokens_issued_count, 6);

    // Check .env permissions (0600) and token persistence.
    let env_path = state_dir.join(".env");
    assert!(env_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&env_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, ".env must have mode 0600");
        let secrets_mode = fs::metadata(state_dir.join("secrets"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(secrets_mode, 0o700, "secrets dir must have mode 0700");
    }

    let env_raw = model::fs::read_text(&env_path, 256 * 1024).unwrap();
    let parsed_env = EnvFile::parse(&env_raw);
    let token_keys =
        resolve_service_token_env_keys(&repo_docker_dir(), StackProfile::Default).unwrap();
    for svc in StackProfile::Default.base_workloads() {
        let key = token_keys.get(svc.service).unwrap();
        let tok = parsed_env.get(key).unwrap();
        assert!(tok.starts_with("gjt1."), "{key} must hold a gjt1 token");
    }

    // Verify every issued token used TTL 900s and max_uses 1, and startup is staged by tier.
    let st = runner.state.lock();
    assert_eq!(st.init_calls, vec!["init-storage", "init-controller"]);
    assert_eq!(
        st.up_calls,
        vec![
            vec!["gamja-controller"],
            vec!["gamja-agent"],
            vec!["gamja-console-user", "gamja-console-admin"],
            vec!["gamja-gw-s3", "gamja-edge-data", "gamja-edge-control"],
        ]
    );
    assert_eq!(st.issue_calls.len(), 6);
    for &(_, _, ttl, max_uses) in &st.issue_calls {
        assert_eq!(ttl, 900);
        assert_eq!(max_uses, 1);
    }
    drop(st);

    // AC #4: output in JSON, YAML, and Table formats must never contain `gjt1.` or admin password.
    let admin_pw = model::fs::read_text(&summary.admin_password_file, 4096).unwrap();
    let val = serde_json::to_value(&summary).unwrap();
    for fmt in [OutputFormat::Json, OutputFormat::Yaml, OutputFormat::Table] {
        let rendered = crate::output::render_value(fmt, &val).unwrap();
        assert!(
            !rendered.contains("gjt1."),
            "{fmt:?} output leaked a join token: {rendered}"
        );
        assert!(
            !rendered.contains(admin_pw.trim()),
            "{fmt:?} output leaked admin password"
        );
    }
}

#[test]
fn second_up_is_noop_and_stopped_service_restarts_only_that_service() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());

    let first = execute_up(&runner, &args).unwrap();
    let env_before = model::fs::read_text(&state_dir.join(".env"), 256 * 1024).unwrap();
    let pw_before = model::fs::read_text(&first.admin_password_file, 4096).unwrap();
    runner.clear_call_logs();

    // AC #2 part 1: second `gamja up` on healthy stack is a complete no-op.
    let second = execute_up(&runner, &args).unwrap();
    assert!(second.all_healthy);
    assert!(second.started_services.is_empty());
    assert_eq!(second.tokens_issued_count, 0);
    {
        let st = runner.state.lock();
        assert!(st.init_calls.is_empty());
        assert!(st.up_calls.is_empty());
        assert!(st.issue_calls.is_empty());
    }
    assert_eq!(
        model::fs::read_text(&state_dir.join(".env"), 256 * 1024).unwrap(),
        env_before
    );
    assert_eq!(
        model::fs::read_text(&second.admin_password_file, 4096).unwrap(),
        pw_before
    );

    // AC #2 part 2: stop gamja-gw-s3 -> `gamja up` restarts ONLY gamja-gw-s3 with zero new tokens.
    runner.stop_service("gamja-test", "gamja-gw-s3");
    runner.clear_call_logs();

    let third = execute_up(&runner, &args).unwrap();
    assert!(third.all_healthy);
    assert_eq!(third.started_services, vec!["gamja-gw-s3"]);
    assert_eq!(third.tokens_issued_count, 0);
    {
        let st = runner.state.lock();
        assert!(st.init_calls.is_empty());
        assert!(st.issue_calls.is_empty());
        assert_eq!(st.up_calls, vec![vec!["gamja-gw-s3".to_owned()]]);
    }
}

#[test]
fn unenrolled_service_reissues_token_only_for_that_service_and_with_rdb_adds_only_rdb() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    runner
        .state
        .lock()
        .fail_enroll_for
        .insert("gamja-gw-s3".to_owned());

    let args = default_up_args(&state_dir, &repo_docker_dir());
    let _ = execute_up(&runner, &args).unwrap();

    // Allow gamja-gw-s3 to enroll now and re-run `up`: only gamja-gw-s3 should get a fresh token.
    runner.state.lock().fail_enroll_for.clear();
    runner.clear_call_logs();

    let retry = execute_up(&runner, &args).unwrap();
    assert_eq!(retry.started_services, vec!["gamja-gw-s3"]);
    assert_eq!(retry.tokens_issued_count, 1);
    {
        let st = runner.state.lock();
        assert_eq!(st.issue_calls.len(), 1);
        assert_eq!(st.issue_calls[0].0, PeerRole::GatewayS3);
        assert_eq!(st.up_calls, vec![vec!["gamja-gw-s3".to_owned()]]);
    }

    // Adding `--with rdb` starts and enrolls ONLY gamja-gw-rdb.
    runner.clear_call_logs();
    let mut with_rdb = args;
    with_rdb.with = vec![OptionalService::Rdb];
    let added = execute_up(&runner, &with_rdb).unwrap();
    assert_eq!(added.started_services, vec!["gamja-gw-rdb"]);
    assert_eq!(added.tokens_issued_count, 1);
    {
        let st = runner.state.lock();
        assert_eq!(st.issue_calls.len(), 1);
        assert_eq!(st.issue_calls[0].0, PeerRole::GatewayRdb);
        assert_eq!(st.up_calls, vec![vec!["gamja-gw-rdb".to_owned()]]);
    }
}

#[test]
fn down_volumes_keeps_env_until_purge_and_reup_reinitializes_volumes() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let up_args = default_up_args(&state_dir, &repo_docker_dir());

    let first = execute_up(&runner, &up_args).unwrap();
    let pw_before = model::fs::read_text(&first.admin_password_file, 4096).unwrap();

    // Customize a port in .env to prove `down --volumes` preserves user .env settings.
    let env_path = state_dir.join(".env");
    let mut env_file = EnvFile::load(&env_path).unwrap().unwrap();
    env_file.set("GAMJA_HTTPS_PORT", "18443");
    env_file.write_atomic(&env_path).unwrap();

    // AC #3 part 1: `gamja down --volumes` removes containers + volumes, keeps .env.
    let down_args = DownArgs {
        volumes: true,
        purge: false,
        state_dir: Some(state_dir.clone()),
        profile: None,
        compose_dir: Some(repo_docker_dir()),
        project: Some("gamja-test".to_owned()),
    };
    let down = execute_down(&runner, &down_args).unwrap();
    assert!(down.stopped);
    assert!(down.volumes_removed);
    assert!(!down.state_purged);
    assert!(down.env_preserved);
    assert!(env_path.is_file());
    {
        let st = runner.state.lock();
        let proj = st.projects.get("gamja-test").unwrap();
        assert!(proj.volumes.is_empty());
        assert!(proj.containers.is_empty());
    }

    // Re-running `gamja up` reuses .env (and custom port + admin password), re-runs init, and re-issues tokens.
    runner.clear_call_logs();
    let second = execute_up(&runner, &up_args).unwrap();
    assert_eq!(second.s3_endpoint, "https://localhost:18443");
    assert_eq!(second.tokens_issued_count, 6);
    assert_eq!(
        model::fs::read_text(&second.admin_password_file, 4096).unwrap(),
        pw_before
    );
    assert_eq!(
        runner.state.lock().init_calls,
        vec!["init-storage", "init-controller"]
    );

    // AC #3 part 2: `gamja down --volumes --purge` removes .env and secrets.
    let purge_args = DownArgs {
        purge: true,
        ..down_args
    };
    let purged = execute_down(&runner, &purge_args).unwrap();
    assert!(purged.volumes_removed);
    assert!(purged.state_purged);
    assert!(!purged.env_preserved);
    assert!(!env_path.exists());
    assert!(!state_dir.join("secrets").exists());
    assert!(!state_dir.join("state.json").exists());
}

#[test]
fn git_worktree_state_dir_lists_env_in_gitignore_without_duplication() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join(".git")).unwrap();
    let state_dir = tmp.path().join("local-bootstrap");
    let runner = FakeComposeRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());

    execute_up(&runner, &args).unwrap();
    let gi_path = state_dir.join(".gitignore");
    assert!(gi_path.is_file());
    let gi = model::fs::read_text(&gi_path, 4096).unwrap();
    assert!(gi.lines().any(|l| l.trim() == ".env"));
    assert!(gi.lines().any(|l| l.trim() == "secrets/"));

    // Second run must not duplicate entries.
    execute_up(&runner, &args).unwrap();
    let gi2 = model::fs::read_text(&gi_path, 4096).unwrap();
    assert_eq!(gi2.lines().filter(|l| l.trim() == ".env").count(), 1);

    // Outside a git work tree, no .gitignore is written.
    let outside = TempDir::new().unwrap();
    let outside_state = outside.path().join("state");
    let outside_args = default_up_args(&outside_state, &repo_docker_dir());
    execute_up(&FakeComposeRunner::new(), &outside_args).unwrap();
    assert!(!outside_state.join(".gitignore").exists());
}

#[test]
fn with_kvstore_rejects_missing_service_and_starts_from_repository_compose() {
    let tmp = TempDir::new().unwrap();
    let custom_compose_dir = tmp.path().join("custom");
    fs::create_dir_all(&custom_compose_dir).unwrap();
    let custom_compose_path = custom_compose_dir.join("compose.yaml");
    model::fs::atomic_write(
        &custom_compose_path,
        b"services:\n  gamja-gw-s3:\n    image: gamja-gw-s3:local\n",
        None,
    )
    .unwrap();
    let err = validate_with_services(&custom_compose_dir, &[OptionalService::Kvstore]).unwrap_err();
    assert!(matches!(
        err,
        Error::InvalidArgument(message)
            if message == format!(
                "optional service `kvstore` (gamja-gw-kvstore) is not defined in {}",
                custom_compose_path.display()
            )
    ));

    let compose_dir = repo_docker_dir();
    let compose_yaml = model::fs::read_text(
        &compose_dir.join("compose.yaml"),
        contracts::validation::MAX_CONFIG_BYTES,
    )
    .unwrap();
    assert!(compose_yaml_defines_service(
        &compose_yaml,
        "gamja-gw-kvstore"
    ));
    validate_with_services(&compose_dir, &[OptionalService::Kvstore]).unwrap();

    let state_dir = tmp.path().join("state");
    let mut args = default_up_args(&state_dir, &compose_dir);
    args.with = vec![OptionalService::Kvstore];
    let runner = FakeComposeRunner::new();
    let summary = execute_up(&runner, &args).unwrap();
    assert_eq!(summary.tokens_issued_count, 7);
    assert!(
        summary
            .started_services
            .contains(&"gamja-gw-kvstore".to_owned())
    );
}

#[test]
fn profiles_ha_autopilot_and_direct_wire_expected_services_and_materials() {
    // HA profile: 3 controllers + 3 agents + 5 default stateless services = 8 join tokens.
    let tmp_ha = TempDir::new().unwrap();
    let runner_ha = FakeComposeRunner::new();
    let mut ha_args = default_up_args(&tmp_ha.path().join("state"), &repo_docker_dir());
    ha_args.profile = Some(StackProfile::Ha);
    let ha = execute_up(&runner_ha, &ha_args).unwrap();
    assert_eq!(ha.profile, "ha");
    assert_eq!(ha.tokens_issued_count, 8);
    {
        let st = runner_ha.state.lock();
        assert_eq!(
            st.init_calls,
            vec![
                "init-ha-controllers",
                "init-ha-storage-1",
                "init-ha-storage-2",
                "init-ha-storage-3"
            ]
        );
        assert_eq!(
            st.up_calls[0],
            vec![
                "gamja-controller-1",
                "gamja-controller-2",
                "gamja-controller-3"
            ]
        );
    }

    // Autopilot profile: adds gamja-autopilot (7 join tokens).
    let tmp_ap = TempDir::new().unwrap();
    let runner_ap = FakeComposeRunner::new();
    let mut ap_args = default_up_args(&tmp_ap.path().join("state"), &repo_docker_dir());
    ap_args.profile = Some(StackProfile::Autopilot);
    let ap = execute_up(&runner_ap, &ap_args).unwrap();
    assert_eq!(ap.profile, "autopilot");
    assert_eq!(ap.tokens_issued_count, 7);
    assert!(ap.started_services.contains(&"gamja-autopilot".to_owned()));

    // Direct profile: zero controllers, zero join tokens, generates static direct-tls certs.
    let tmp_dir = TempDir::new().unwrap();
    let state_dir = tmp_dir.path().join("state");
    let runner_dir = FakeComposeRunner::new();
    let mut dir_args = default_up_args(&state_dir, &repo_docker_dir());
    dir_args.profile = Some(StackProfile::Direct);
    let direct = execute_up(&runner_dir, &dir_args).unwrap();
    assert_eq!(direct.profile, "direct");
    assert_eq!(direct.tokens_issued_count, 0);
    assert!(state_dir.join("secrets/direct-tls/ca.crt").is_file());
    assert!(
        state_dir
            .join("secrets/direct-tls/gamja-gw-s3/tls.crt")
            .is_file()
    );
    assert!(
        state_dir
            .join("secrets/direct-tls/gamja-edge-data/tls.crt")
            .is_file()
    );
    assert_eq!(runner_dir.state.lock().init_calls, vec!["init-storage"]);
    assert!(runner_dir.state.lock().issue_calls.is_empty());
}

#[test]
fn local_status_reports_health_and_parsers_handle_ndjson_and_array() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let up_args = default_up_args(&state_dir, &repo_docker_dir());
    execute_up(&runner, &up_args).unwrap();

    let status_args = StatusArgs {
        state_dir: Some(state_dir.clone()),
        compose_dir: Some(repo_docker_dir()),
        project: Some("gamja-test".to_owned()),
    };
    let ok = execute_status(&runner, &status_args).unwrap();
    assert!(ok.all_healthy);
    assert_eq!(ok.healthy_count, 7);
    assert_eq!(ok.expected_count, 7);

    runner.stop_service("gamja-test", "gamja-gw-s3");
    let degraded = execute_status(&runner, &status_args).unwrap();
    assert!(!degraded.all_healthy);
    assert_eq!(degraded.healthy_count, 6);

    // NDJSON format (Compose v2.21+)
    let ndjson = "{\"Service\":\"gamja-controller\",\"State\":\"running\",\"Health\":\"healthy\",\"Status\":\"Up 1m\"}\n{\"Service\":\"gamja-gw-s3\",\"State\":\"exited\",\"Health\":\"\",\"Status\":\"Exited (0)\"}\n";
    let parsed_nd = parse_compose_ps_json(ndjson).unwrap();
    assert_eq!(parsed_nd.len(), 2);
    assert!(parsed_nd[0].is_running_healthy());
    assert!(!parsed_nd[1].is_running_healthy());

    // JSON array format (older Compose v2)
    let arr = "[{\"Service\":\"gamja-agent\",\"State\":\"running\",\"Health\":\"healthy\",\"Status\":\"Up 5s\"}]";
    let parsed_arr = parse_compose_ps_json(arr).unwrap();
    assert_eq!(parsed_arr.len(), 1);
    assert!(parsed_arr[0].is_running_healthy());

    // Empty output
    assert!(parse_compose_ps_json("   \n").unwrap().is_empty());
}

#[test]
fn failure_paths_and_token_redaction_fail_closed() {
    // Docker unavailable fails at step 1 before touching state dir.
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let failing = FakeComposeRunner::failing_docker("Cannot connect to the Docker daemon");
    let args = default_up_args(&state_dir, &repo_docker_dir());
    let err = execute_up(&failing, &args).unwrap_err();
    assert!(err.to_string().contains("Docker daemon"));
    assert!(!state_dir.exists());

    // Token redaction scrubs gjt1.* tokens from error messages and arbitrary strings.
    let secret_tok = pki::JoinToken::generate([0x55; 32]).unwrap().encode();
    let scrubbed = redact_join_tokens(&format!(
        "exec failed with token {} and trailing",
        *secret_tok
    ));
    assert!(!scrubbed.contains("gjt1."));
    assert!(scrubbed.contains("<redacted-join-token>"));
    assert!(scrubbed.ends_with(" and trailing"));

    // Valid & malformed issued token JSON parsing never leaks gjt1.*.
    let issued = IssuedJoinToken {
        token: (*secret_tok).clone(),
        summary: JoinTokenSummary {
            token_id: [1; 16],
            role: PeerRole::GatewayS3,
            node_hint: Some("gamja-gw-s3-1".to_owned()),
            created_by: "bootstrap-admin".to_owned(),
            created_at_ms: 1,
            expires_at_ms: 2,
            max_uses: 1,
            used_count: 0,
            revoked: false,
        },
    };
    let parsed = parse_issued_join_token(&serde_json::to_string(&issued).unwrap()).unwrap();
    assert_eq!(&*parsed, &*secret_tok);

    let bad_err = parse_issued_join_token(&format!("not json {}", *secret_tok)).unwrap_err();
    assert!(!bad_err.to_string().contains("gjt1."));

    // Compose version check rejects v1 and accepts v2+.
    assert!(is_compose_v2_version("2.29.7\n"));
    assert!(is_compose_v2_version("v2.24.0"));
    assert!(is_compose_v2_version("3.0.0"));
    assert!(!is_compose_v2_version("1.29.2"));
    assert!(!is_compose_v2_version(""));

    // Argument parsing rejects unknown flags/profiles/services.
    let os = |xs: &[&str]| xs.iter().map(OsString::from).collect::<Vec<_>>();
    assert!(parse_up_args(&os(&["--profile", "bogus"])).is_err());
    assert!(parse_up_args(&os(&["--with", "unknown-svc"])).is_err());
    assert!(parse_up_args(&os(&["--timeout", "0"])).is_err());
    assert!(parse_down_args(&os(&["--bogus"])).is_err());
    assert!(parse_status_args(&os(&["--bogus"])).is_err());
    assert!(discover_compose_dir(Some(tmp.path())).is_err());
}

#[test]
fn finding1_interrupted_pki_persistence_after_token_consumption_reissues_fresh_token() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    runner
        .state
        .lock()
        .fail_persist_pki_for
        .insert("gamja-gw-s3".to_owned());

    let args = default_up_args(&state_dir, &repo_docker_dir());
    let _ = execute_up(&runner, &args).unwrap();

    // Confirm token WAS consumed (used_count == 1) and volume exists, while PKI was NOT committed.
    {
        let st = runner.state.lock();
        let proj = st.projects.get("gamja-test").unwrap();
        assert!(proj.volumes.contains_key("gw-s3-pki"));
        assert!(proj.volumes["gw-s3-pki"].committed_pki.is_none());
        assert!(proj.tokens.iter().any(|t| {
            t.role == PeerRole::GatewayS3
                && t.node_hint.as_deref() == Some("gamja-gw-s3-1")
                && t.used_count == 1
        }));
    }

    // Retry with PKI persistence restored: must issue a fresh join token ONLY for gamja-gw-s3.
    runner.state.lock().fail_persist_pki_for.clear();
    runner.clear_call_logs();

    let retry = execute_up(&runner, &args).unwrap();
    assert_eq!(retry.started_services, vec!["gamja-gw-s3"]);
    assert_eq!(retry.tokens_issued_count, 1);
    {
        let st = runner.state.lock();
        assert_eq!(st.issue_calls.len(), 1);
        assert_eq!(st.issue_calls[0].0, PeerRole::GatewayS3);
        assert_eq!(st.issue_calls[0].1, "gamja-gw-s3-1");
        let proj = st.projects.get("gamja-test").unwrap();
        assert!(proj.volumes["gw-s3-pki"].committed_pki.is_some());
    }
}

#[test]
fn finding1_gc_removed_tokens_with_valid_committed_pki_and_foreign_ca_rejection() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());
    execute_up(&runner, &args).unwrap();

    // Simulate controller GC removing all historical join token records while committed PKI stays valid.
    runner.clear_join_token_records("gamja-test");
    runner.stop_service("gamja-test", "gamja-gw-s3");
    runner.clear_call_logs();

    let restart = execute_up(&runner, &args).unwrap();
    assert_eq!(restart.started_services, vec!["gamja-gw-s3"]);
    assert_eq!(
        restart.tokens_issued_count, 0,
        "valid committed PKI bound to current CA must not re-issue tokens after token GC"
    );

    // Replace committed PKI in gw-s3-pki with a valid cert signed by a DIFFERENT CA -> fail closed.
    let now = model::time::now_secs();
    let (foreign_ca_mat, foreign_ca) = CaAuthority::generate("foreign-cluster", now).unwrap();
    let kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
    let foreign_leaf = foreign_ca
        .sign_leaf(&LeafCertSpec {
            serial: 2,
            role: PeerRole::GatewayS3,
            node_id: "gamja-gw-s3-1",
            dns_names: &["gamja-gw-s3".to_owned()],
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })
        .unwrap();
    runner.set_volume_pki(
        "gamja-test",
        "gw-s3-pki",
        Some(MockPkiBundle {
            ca_pem: foreign_ca_mat.cert_pem.into_bytes(),
            cert_pem: foreign_leaf.cert_pem.into_bytes(),
            key_pem: Zeroizing::new(kp.key_pem.as_bytes().to_vec()),
        }),
    );
    runner.stop_service("gamja-test", "gamja-gw-s3");
    runner.clear_call_logs();

    let err = execute_up(&runner, &args).unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected Conflict for foreign-CA committed PKI, got {err:?}"
    );
    assert!(runner.state.lock().issue_calls.is_empty());
}

#[test]
fn finding2_initializer_failure_after_volume_create_recovers_and_never_overwrites_existing_storage()
{
    // 1. Storage initializer fails after creating an empty `agent-data` volume -> retry recovers.
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    runner
        .state
        .lock()
        .fail_init_after_volume_create
        .insert("init-storage".to_owned(), VolumeInitState::Empty);
    let args = default_up_args(&state_dir, &repo_docker_dir());

    assert!(execute_up(&runner, &args).is_err());
    runner.clear_call_logs();

    let recovered = execute_up(&runner, &args).unwrap();
    assert!(recovered.all_healthy);
    assert_eq!(
        runner.state.lock().init_calls,
        vec!["init-storage", "init-controller"]
    );

    // 2. Zero-byte `pool.img` stub from interrupted create-image is safely cleaned and recovered.
    let tmp_stub = TempDir::new().unwrap();
    let state_stub = tmp_stub.path().join("state");
    let runner_stub = FakeComposeRunner::new();
    runner_stub
        .state
        .lock()
        .fail_init_after_volume_create
        .insert("init-storage".to_owned(), VolumeInitState::EmptyStorageStub);
    let stub_args = default_up_args(&state_stub, &repo_docker_dir());
    assert!(execute_up(&runner_stub, &stub_args).is_err());
    runner_stub.clear_call_logs();

    let recovered_stub = execute_up(&runner_stub, &stub_args).unwrap();
    assert!(recovered_stub.all_healthy);
    assert_eq!(
        runner_stub.state.lock().removed_stubs,
        vec!["gamja-test_agent-data"]
    );
    assert_eq!(
        runner_stub.state.lock().init_calls,
        vec!["init-storage", "init-controller"]
    );

    // 3. Non-empty corrupt/existing storage volume MUST fail closed without running init-storage.
    let tmp_corrupt = TempDir::new().unwrap();
    let state_corrupt = tmp_corrupt.path().join("state");
    let runner_corrupt = FakeComposeRunner::new();
    let corrupt_args = default_up_args(&state_corrupt, &repo_docker_dir());
    execute_up(&runner_corrupt, &corrupt_args).unwrap();
    runner_corrupt.set_volume_init_state(
        "gamja-test",
        "agent-data",
        VolumeInitState::PartialOrCorrupt("invalid pool.img superblock".to_owned()),
    );
    runner_corrupt.clear_call_logs();

    let err = execute_up(&runner_corrupt, &corrupt_args).unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected Conflict refusing to overwrite non-empty storage, got {err:?}"
    );
    assert!(runner_corrupt.state.lock().init_calls.is_empty());
}

#[test]
fn finding2_ha_checks_all_three_controller_volumes_and_refuses_partial_overwrite() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let mut ha_args = default_up_args(&state_dir, &repo_docker_dir());
    ha_args.profile = Some(StackProfile::Ha);

    // Fail `init-ha-controllers` after creating all 3 empty volumes -> retry succeeds cleanly.
    runner
        .state
        .lock()
        .fail_init_after_volume_create
        .insert("init-ha-controllers".to_owned(), VolumeInitState::Empty);
    assert!(execute_up(&runner, &ha_args).is_err());
    runner.clear_call_logs();

    let ok = execute_up(&runner, &ha_args).unwrap();
    assert!(ok.all_healthy);
    assert_eq!(
        runner.state.lock().init_calls,
        vec![
            "init-ha-controllers",
            "init-ha-storage-1",
            "init-ha-storage-2",
            "init-ha-storage-3"
        ]
    );

    // Now remove controller-state-2 while controller-state-1 & 3 remain initialized:
    // must NOT silently skip init and must NOT overwrite controller-state-1/3.
    {
        let mut st = runner.state.lock();
        let proj = st.projects.get_mut("gamja-test").unwrap();
        proj.volumes.remove("controller-state-2");
    }
    runner.clear_call_logs();
    let err = execute_up(&runner, &ha_args).unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected Conflict when controller-state-2 is missing while controller-state-1 exists, got {err:?}"
    );
    assert!(
        err.to_string().contains("controller-state-2"),
        "error should name missing HA controller volume: {err}"
    );
    assert!(runner.state.lock().init_calls.is_empty());
}

#[test]
fn finding3_direct_mode_reconciles_added_optional_service_and_rejects_incomplete_cert_tree() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let mut args = default_up_args(&state_dir, &repo_docker_dir());
    args.profile = Some(StackProfile::Direct);

    execute_up(&runner, &args).unwrap();
    let root_ca_pem =
        model::fs::read_bounded(&state_dir.join("secrets/direct-tls/ca.crt"), 65536).unwrap();
    let root_ca_pin = cert_pem_sha256_pin(&root_ca_pem).unwrap();
    let s3_cert_before = model::fs::read_bounded(
        &state_dir.join("secrets/direct-tls/gamja-gw-s3/tls.crt"),
        65536,
    )
    .unwrap();

    // Add `--with webdav` to existing direct stack -> mints webdav leaf under the SAME CA without
    // modifying existing gamja-gw-s3 certs.
    let mut with_webdav = args.clone();
    with_webdav.with = vec![OptionalService::Webdav];
    execute_up(&runner, &with_webdav).unwrap();

    let webdav_dir = state_dir.join("secrets/direct-tls/gamja-gw-webdav");
    assert!(webdav_dir.join("ca.crt").is_file());
    assert!(webdav_dir.join("tls.crt").is_file());
    assert!(webdav_dir.join("tls.key").is_file());
    let webdav_ca_pin =
        cert_pem_sha256_pin(&model::fs::read_bounded(&webdav_dir.join("ca.crt"), 65536).unwrap())
            .unwrap();
    assert_eq!(
        webdav_ca_pin, root_ca_pin,
        "added service must share the same CA"
    );
    assert_eq!(
        model::fs::read_bounded(
            &state_dir.join("secrets/direct-tls/gamja-gw-s3/tls.crt"),
            65536
        )
        .unwrap(),
        s3_cert_before,
        "existing service certificates must remain untouched"
    );

    // Corrupt/break direct-tls tree by removing a required private key, then attempt adding rdb:
    // MUST fail explicitly BEFORE mutating state.json!
    fs::remove_file(state_dir.join("secrets/direct-tls/gamja-gw-s3/tls.key")).unwrap();
    let state_before = StackState::load(&state_dir).unwrap().unwrap();
    let mut with_rdb = args;
    with_rdb.with = vec![OptionalService::Rdb];
    let err = execute_up(&runner, &with_rdb).unwrap_err();
    assert!(
        err.to_string().contains("gamja-gw-s3"),
        "expected error naming incomplete service cert dir, got: {err}"
    );
    let state_after = StackState::load(&state_dir).unwrap().unwrap();
    assert_eq!(
        state_after, state_before,
        "state.json must not be mutated when direct-tls validation fails"
    );
}

#[test]
fn finding4_profile_transitions_against_existing_stack_are_rejected_before_mutating_state() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());

    execute_up(&runner, &args).unwrap();
    let state_before = StackState::load(&state_dir).unwrap().unwrap();
    let env_before = model::fs::read_text(&state_dir.join(".env"), 256 * 1024).unwrap();
    runner.clear_call_logs();

    for target_profile in [
        StackProfile::Direct,
        StackProfile::Autopilot,
        StackProfile::Ha,
    ] {
        let mut switched = args.clone();
        switched.profile = Some(target_profile);
        let err = execute_up(&runner, &switched).unwrap_err();
        assert!(
            matches!(err, Error::Conflict(_)),
            "switching default -> {} must fail with Conflict, got {err:?}",
            target_profile.as_str()
        );
        assert_eq!(
            StackState::load(&state_dir).unwrap().unwrap(),
            state_before,
            "state.json must remain unchanged on rejected profile transition"
        );
        assert_eq!(
            model::fs::read_text(&state_dir.join(".env"), 256 * 1024).unwrap(),
            env_before,
            ".env must remain unchanged on rejected profile transition"
        );
        assert!(runner.state.lock().init_calls.is_empty());
        assert!(runner.state.lock().up_calls.is_empty());
    }
}

#[test]
fn finding5_project_ownership_rejects_foreign_adoption_invalid_down_and_preserves_user_secrets() {
    let tmp = TempDir::new().unwrap();
    let dir_a = tmp.path().join("stack-a");
    let dir_b = tmp.path().join("stack-b");
    let runner = FakeComposeRunner::new();

    // Bootstrap stack in dir_a owning project `gamja-owned`.
    let mut args_a = default_up_args(&dir_a, &repo_docker_dir());
    args_a.project = Some("gamja-owned".to_owned());
    execute_up(&runner, &args_a).unwrap();

    // Distinct state directory dir_b targeting the same project MUST be refused before creating state.
    let mut args_b = default_up_args(&dir_b, &repo_docker_dir());
    args_b.project = Some("gamja-owned".to_owned());
    let adopt_err = execute_up(&runner, &args_b).unwrap_err();
    assert!(
        matches!(adopt_err, Error::Conflict(_)),
        "expected Conflict refusing foreign project adoption, got {adopt_err:?}"
    );
    assert!(!dir_b.join("state.json").exists());
    assert!(!dir_b.join(".env").exists());

    // `down --volumes --purge` against missing/unowned state dir MUST fail without touching stack-a.
    let invalid_down = DownArgs {
        volumes: true,
        purge: true,
        state_dir: Some(dir_b.clone()),
        profile: None,
        compose_dir: Some(repo_docker_dir()),
        project: Some("gamja-owned".to_owned()),
    };
    assert!(execute_down(&runner, &invalid_down).is_err());
    assert!(
        !runner
            .state
            .lock()
            .projects
            .get("gamja-owned")
            .unwrap()
            .containers
            .is_empty(),
        "invalid down must not stop existing stack-a containers"
    );

    // `down` with mismatched `--project` against dir_a MUST fail without stopping stack-a.
    let mismatch_down = DownArgs {
        volumes: true,
        purge: false,
        state_dir: Some(dir_a.clone()),
        profile: None,
        compose_dir: Some(repo_docker_dir()),
        project: Some("wrong-project".to_owned()),
    };
    assert!(matches!(
        execute_down(&runner, &mismatch_down),
        Err(Error::Conflict(_))
    ));

    // Purge on a direct-mode stack removes only bootstrap-owned files and preserves user files in secrets/.
    let dir_direct = tmp.path().join("stack-direct");
    let mut direct_up = default_up_args(&dir_direct, &repo_docker_dir());
    direct_up.profile = Some(StackProfile::Direct);
    direct_up.project = Some("gamja-direct-purge".to_owned());
    execute_up(&runner, &direct_up).unwrap();

    let user_secret = dir_direct.join("secrets/user-custom-secret.txt");
    let user_tls_note = dir_direct.join("secrets/direct-tls/user-note.txt");
    model::fs::atomic_write(&user_secret, b"keep-me", Some(0o600)).unwrap();
    model::fs::atomic_write(&user_tls_note, b"keep-me-too", Some(0o600)).unwrap();

    let purge_direct = DownArgs {
        volumes: true,
        purge: true,
        state_dir: Some(dir_direct.clone()),
        profile: None,
        compose_dir: Some(repo_docker_dir()),
        project: Some("gamja-direct-purge".to_owned()),
    };
    execute_down(&runner, &purge_direct).unwrap();

    assert!(!dir_direct.join(".env").exists());
    assert!(!dir_direct.join("state.json").exists());
    assert!(!dir_direct.join("secrets/admin-password").exists());
    assert!(!dir_direct.join("secrets/direct-ca-seed.json").exists());
    assert!(!dir_direct.join("secrets/direct-tls/ca.crt").exists());
    assert!(!dir_direct.join("secrets/direct-tls/gamja-gw-s3").exists());
    assert!(
        user_secret.is_file(),
        "user secret file must survive --purge"
    );
    assert!(
        user_tls_note.is_file(),
        "user file inside direct-tls must survive --purge"
    );
}

#[test]
fn finding6_id_vault_down_purge_without_volumes_is_refused_and_retained_volume_keeps_unseal_key() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let mut up_args = default_up_args(&state_dir, &repo_docker_dir());
    up_args.with = vec![OptionalService::IdVault];

    execute_up(&runner, &up_args).unwrap();
    let env_path = state_dir.join(".env");
    let unseal_key_before = EnvFile::load(&env_path)
        .unwrap()
        .unwrap()
        .get("GAMJA_ID_VAULT_UNSEAL_KEY")
        .unwrap()
        .to_owned();
    assert_eq!(unseal_key_before.len(), 64);

    // Refused: `down --purge` without `--volumes` would orphan retained id-vault-data.
    runner.clear_call_logs();
    let unsafe_purge = DownArgs {
        volumes: false,
        purge: true,
        state_dir: Some(state_dir.clone()),
        profile: None,
        compose_dir: Some(repo_docker_dir()),
        project: Some("gamja-test".to_owned()),
    };
    let err = execute_down(&runner, &unsafe_purge).unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected Conflict refusing purge without --volumes for id-vault, got {err:?}"
    );
    assert!(err.to_string().contains("GAMJA_ID_VAULT_UNSEAL_KEY"));
    assert!(runner.state.lock().down_calls.is_empty());
    assert!(env_path.is_file());

    // Allowed: `down` without `--volumes` or `--purge` retains volume AND `.env` unseal key.
    let stop_only = DownArgs {
        volumes: false,
        purge: false,
        ..unsafe_purge.clone()
    };
    let stopped = execute_down(&runner, &stop_only).unwrap();
    assert!(stopped.env_preserved);
    assert!(!stopped.volumes_removed);

    // Re-running `up` reuses the exact same unseal key for the retained vault volume.
    execute_up(&runner, &up_args).unwrap();
    let unseal_key_after = EnvFile::load(&env_path)
        .unwrap()
        .unwrap()
        .get("GAMJA_ID_VAULT_UNSEAL_KEY")
        .unwrap()
        .to_owned();
    assert_eq!(unseal_key_after, unseal_key_before);

    // Allowed: `down --volumes --purge` removes both the vault volume and `.env`.
    let full_purge = DownArgs {
        volumes: true,
        purge: true,
        ..unsafe_purge
    };
    let purged = execute_down(&runner, &full_purge).unwrap();
    assert!(purged.volumes_removed);
    assert!(purged.state_purged);
    assert!(!env_path.exists());
}

#[test]
fn finding8_customized_env_node_ids_endpoints_and_docker_env_isolation() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // Pre-populate customized .env settings (custom node IDs + custom public/admin ports & origins).
    let mut custom_env = EnvFile::parse(
        &model::fs::read_text(&repo_docker_dir().join(".env.example"), 256 * 1024).unwrap(),
    );
    custom_env.set("GAMJA_GW_S3_NODE_ID", "custom-s3-node");
    custom_env.set("GAMJA_AGENT_NODE_ID", "custom-agent-node");
    custom_env.set("GAMJA_PUBLIC_HOST", "demo.local");
    custom_env.set("GAMJA_HTTPS_PORT", "19443");
    custom_env.set("GAMJA_PUBLIC_ORIGIN", "https://demo.local:19443");
    custom_env.set("GAMJA_ADMIN_HOST", "admin.demo.local");
    custom_env.set("GAMJA_EDGE_CONTROL_HTTPS_PORT", "19445");
    custom_env.write_atomic(&state_dir.join(".env")).unwrap();

    let runner = FakeComposeRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());
    let summary = execute_up(&runner, &args).unwrap();

    assert_eq!(summary.s3_endpoint, "https://demo.local:19443");
    assert_eq!(
        summary.user_console_url,
        "https://demo.local:19443/console/"
    );
    assert_eq!(
        summary.admin_console_url,
        "https://admin.demo.local:19445/console/"
    );

    // Join tokens MUST have been issued for the customized effective Compose node IDs.
    {
        let st = runner.state.lock();
        assert!(
            st.issue_calls
                .iter()
                .any(|(role, id, _, _)| *role == PeerRole::GatewayS3 && id == "custom-s3-node"),
            "expected join token issued for custom-s3-node, got {:?}",
            st.issue_calls
        );
        assert!(
            st.issue_calls
                .iter()
                .any(|(role, id, _, _)| *role == PeerRole::Agent && id == "custom-agent-node"),
            "expected join token issued for custom-agent-node, got {:?}",
            st.issue_calls
        );
    }

    // Inherited parent GAMJA_* and COMPOSE_* env vars are stripped before spawning `docker`,
    // while Docker daemon connection variables are preserved.
    let mut cmd = std::process::Command::new("docker");
    sanitize_docker_env_keys(
        &mut cmd,
        [
            "GAMJA_GW_S3_NODE_ID",
            "GAMJA_GW_S3_JOIN_TOKEN",
            "GAMJA_HTTPS_PORT",
            "COMPOSE_FILE",
            "COMPOSE_PROJECT_NAME",
            "DOCKER_HOST",
            "DOCKER_CONTEXT",
            "PATH",
        ],
    );
    let removed: BTreeSet<String> = cmd
        .get_envs()
        .filter(|&(_, v)| v.is_none())
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    for key in [
        "GAMJA_GW_S3_NODE_ID",
        "GAMJA_GW_S3_JOIN_TOKEN",
        "GAMJA_HTTPS_PORT",
        "COMPOSE_FILE",
        "COMPOSE_PROJECT_NAME",
    ] {
        assert!(is_stripped_docker_env_key(key));
        assert!(
            removed.contains(key),
            "{key} must be removed from docker cmd"
        );
    }
    for kept in ["DOCKER_HOST", "DOCKER_CONTEXT", "PATH"] {
        assert!(!is_stripped_docker_env_key(kept));
        assert!(
            !removed.contains(kept),
            "{kept} must NOT be removed from docker cmd"
        );
    }

    // Verify volume ls, container ls, and non-secret JSON probe parsers.
    let vols = parse_volume_ls_output(
        "agent-data\tproj_agent-data\towner-abc\ncontroller-state\tproj_controller-state\t\n",
    );
    assert_eq!(vols.len(), 2);
    assert_eq!(vols[0].logical, "agent-data");
    assert_eq!(vols[0].docker_name, "proj_agent-data");
    assert_eq!(vols[0].owner_id.as_deref(), Some("owner-abc"));
    assert_eq!(vols[1].logical, "controller-state");
    assert_eq!(vols[1].owner_id, None);

    let ctrs = parse_container_ls_output(
        "proj-gamja-agent-1\tgamja-agent\towner-abc\nproj-other-1\tother\t<no value>\n",
    );
    assert_eq!(ctrs.len(), 2);
    assert_eq!(ctrs[0].owner_id.as_deref(), Some("owner-abc"));
    assert_eq!(ctrs[1].owner_id, None);

    let probe_json = r#"{"status":"initialized","ca_pin_hex":"0101010101010101010101010101010101010101010101010101010101010101"}"#;
    assert_eq!(
        parse_volume_probe_report(probe_json).unwrap(),
        VolumeInitState::Initialized {
            ca_pin: Some([0x01; 32])
        }
    );
    assert_eq!(
        parse_pki_verification_output(r#"{"status":"valid"}"#).unwrap(),
        PkiVerification::Valid
    );
    assert!(matches!(
        parse_pki_verification_output(r#"{"status":"mismatched","detail":"expired"}"#).unwrap(),
        PkiVerification::Mismatched(_)
    ));
}

// ---------------------------------------------------------------------------
// Round 2 Review-Fix Regression Tests (Findings 1 through 9)
// ---------------------------------------------------------------------------

#[test]
fn round2_finding1_storage_probe_distinguishes_interrupted_init_from_usable_pool() {
    use volume::block_container::{
        BlockContainer, BlockContainerFormat, BlockSuperblock, compute_layout,
    };

    // 1. Real fully initialized pool -> Initialized.
    let ok_dir = TempDir::new().unwrap();
    let ok_img = ok_dir.path().join("pool.img");
    let pool = pool::Pool::create_image(&ok_img, 16 << 20, volume::Limits::default()).unwrap();
    drop(pool);
    assert_eq!(
        volume_probe::inspect_storage_dir(ok_dir.path()).unwrap(),
        VolumeInitState::Initialized { ca_pin: None }
    );

    // 2. Interrupted right after superblock sync (valid superblock, full capacity, zero WAL/slab/btree).
    let sb_only_dir = TempDir::new().unwrap();
    let sb_only_img = sb_only_dir.path().join("pool.img");
    let capacity = 16 << 20;
    let layout = compute_layout(capacity, None).unwrap();
    let sb = BlockSuperblock {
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
    };
    let encoded_sb = sb.encode().unwrap();
    {
        use std::io::Write;
        let mut f = fs::File::create(&sb_only_img).unwrap();
        f.set_len(capacity).unwrap();
        f.write_all(&encoded_sb).unwrap();
        f.sync_all().unwrap();
    }
    let state = volume_probe::inspect_storage_dir(sb_only_dir.path()).unwrap();
    assert!(
        matches!(state, VolumeInitState::PartialOrCorrupt(_)),
        "superblock-only interrupted image must be PartialOrCorrupt, got {state:?}"
    );

    // 3. BlockContainer formatted (superblock + WAL + slab), but no Pool initialized yet.
    let container_only_dir = TempDir::new().unwrap();
    let container_only_img = container_only_dir.path().join("pool.img");
    let container = BlockContainer::format_file(
        &container_only_img,
        capacity,
        BlockContainerFormat {
            pool_id: [0x33; 16],
            replica_id: [0x44; 16],
            disk_id: "disk-00".into(),
            slab_slot_bytes: None,
        },
    )
    .unwrap();
    drop(container);
    let state = volume_probe::inspect_storage_dir(container_only_dir.path()).unwrap();
    assert!(
        matches!(state, VolumeInitState::PartialOrCorrupt(_)),
        "container-only image without Pool format/binding must be PartialOrCorrupt, got {state:?}"
    );

    // 4. The Pool root and both synced journal headers are present, but the binding transaction
    // aborts at its publication callback.
    let interrupted_dir = TempDir::new().unwrap();
    let interrupted_img = interrupted_dir.path().join("pool.img");
    let pool = pool::Pool::initialize_store_with_slab(
        volume::device::Group::create_image(&interrupted_img, capacity).unwrap(),
        volume::Limits::default(),
        None,
    )
    .unwrap();
    let store = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
    let container = store.block_container().clone();
    let result = volume::journal::Shard::create_embedded_pair_with_binding(
        &container,
        store.clone(),
        [0, 1],
        |_, _| {
            Err(Error::backend_message(
                "interrupt before shared binding commit",
            ))
        },
    );
    assert!(
        matches!(result, Err(err) if err.to_string().contains("interrupt before shared binding commit"))
    );
    drop((container, store, pool));
    let state = volume_probe::inspect_storage_dir(interrupted_dir.path()).unwrap();
    assert!(
        matches!(state, VolumeInitState::PartialOrCorrupt(ref msg) if msg.contains("no committed shared approval binding")),
        "both journal headers must pass, then the missing binding must fail the probe: {state:?}"
    );

    // 5. Truncated image (observed length < declared superblock capacity).
    let trunc_dir = TempDir::new().unwrap();
    let trunc_img = trunc_dir.path().join("pool.img");
    {
        use std::io::Write;
        let mut f = fs::File::create(&trunc_img).unwrap();
        f.set_len(64 * 1024).unwrap();
        f.write_all(&encoded_sb).unwrap();
        f.sync_all().unwrap();
    }
    let state = volume_probe::inspect_storage_dir(trunc_dir.path()).unwrap();
    assert!(
        matches!(state, VolumeInitState::PartialOrCorrupt(ref msg) if msg.contains("smaller than declared capacity")),
        "truncated image must report capacity mismatch, got {state:?}"
    );
}

#[test]
fn storage_probe_uses_the_witnessed_binding_when_a_newer_root_was_only_prepared() {
    use std::io::{Read, Seek, SeekFrom, Write};
    use volume::{
        PAGE_BYTES,
        block_container::BlockSuperblock,
        device::Group,
        format::{DeviceHeader, ROOT_OFFSETS, Root, WITNESS_BANKS},
    };

    let dir = TempDir::new().unwrap();
    let path = dir.path().join("pool.img");
    drop(pool::Pool::create_image(&path, 16 << 20, volume::Limits::default()).unwrap());

    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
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
    assert!(committed.app_root.is_some());

    let committed_slot = ROOT_OFFSETS
        .iter()
        .position(|offset| {
            file.seek(SeekFrom::Start(base + offset)).unwrap();
            file.read_exact(&mut page).unwrap();
            Root::decode(&page).is_ok_and(|root| root == committed)
        })
        .unwrap();
    let candidate_offset = base + ROOT_OFFSETS[1 - committed_slot];
    file.seek(SeekFrom::Start(candidate_offset)).unwrap();
    file.read_exact(&mut page).unwrap();
    let prior = Root::decode(&page).unwrap();

    let mut candidate = committed.clone();
    candidate.generation += 1;
    candidate.app_root = None;
    file.seek(SeekFrom::Start(candidate_offset)).unwrap();
    file.write_all(&candidate.encode().unwrap()).unwrap();
    file.sync_all().unwrap();
    file.seek(SeekFrom::Start(candidate_offset)).unwrap();
    file.read_exact(&mut page).unwrap();
    assert_eq!(Root::decode(&page).unwrap(), candidate);
    drop(file);

    assert_eq!(
        volume_probe::inspect_storage_dir(dir.path()).unwrap(),
        VolumeInitState::Initialized { ca_pin: None },
        "the witness must select the older committed root containing the binding"
    );

    // Restore the root immediately before binding, then remove the binding root's witnesses.
    // This leaves the binding in a valid newer candidate that recovery must never publish.
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(dir.path().join("pool.img"))
        .unwrap();
    file.seek(SeekFrom::Start(candidate_offset)).unwrap();
    file.write_all(&prior.encode().unwrap()).unwrap();
    for offset in WITNESS_BANKS[committed_slot] {
        file.seek(SeekFrom::Start(base + offset)).unwrap();
        file.write_all(&[0; PAGE_BYTES]).unwrap();
    }
    file.sync_all().unwrap();
    drop(file);
    assert!(
        matches!(volume_probe::inspect_storage_dir(dir.path()).unwrap(),
            VolumeInitState::PartialOrCorrupt(ref why) if why.contains("no committed shared approval binding")),
        "binding bytes in an unwitnessed candidate must not mark storage initialized"
    );
}

#[test]
fn round2_finding2_stale_state_cannot_status_up_or_down_reused_project() {
    let tmp = TempDir::new().unwrap();
    let dir_a = tmp.path().join("state-a");
    let dir_b = tmp.path().join("state-b");
    let runner = FakeComposeRunner::new();

    // 1. State dir A initializes project `shared-proj`.
    let mut up_a = default_up_args(&dir_a, &repo_docker_dir());
    up_a.project = Some("shared-proj".to_owned());
    execute_up(&runner, &up_a).unwrap();

    // 2. State dir A runs `down --volumes` (retaining A's state.json, releasing Docker resources).
    execute_down(
        &runner,
        &DownArgs {
            volumes: true,
            purge: false,
            state_dir: Some(dir_a.clone()),
            profile: None,
            compose_dir: None,
            project: None,
        },
    )
    .unwrap();
    assert!(dir_a.join("state.json").is_file());

    // 3. State dir B initializes the exact same project name `shared-proj`.
    let mut up_b = default_up_args(&dir_b, &repo_docker_dir());
    up_b.project = Some("shared-proj".to_owned());
    execute_up(&runner, &up_b).unwrap();

    let state_a = StackState::load(&dir_a).unwrap().unwrap();
    let state_b = StackState::load(&dir_b).unwrap().unwrap();
    assert_ne!(state_a.owner_id, state_b.owner_id);

    // 4. Stale state dir A MUST be rejected by status, down, and up BEFORE mutating B's stack.
    runner.clear_call_logs();
    let err_status = execute_status(
        &runner,
        &StatusArgs {
            state_dir: Some(dir_a.clone()),
            compose_dir: None,
            project: None,
        },
    )
    .unwrap_err();
    assert!(
        matches!(err_status, Error::Conflict(_)),
        "stale state status must fail with Conflict, got {err_status:?}"
    );

    let err_down = execute_down(
        &runner,
        &DownArgs {
            volumes: true,
            purge: false,
            state_dir: Some(dir_a.clone()),
            profile: None,
            compose_dir: None,
            project: None,
        },
    )
    .unwrap_err();
    assert!(
        matches!(err_down, Error::Conflict(_)),
        "stale state down must fail with Conflict, got {err_down:?}"
    );
    assert!(
        runner.state.lock().down_calls.is_empty(),
        "stale state down must not invoke docker compose down on B's project"
    );

    let err_up = execute_up(&runner, &up_a).unwrap_err();
    assert!(
        matches!(err_up, Error::Conflict(_)),
        "stale state up must fail with Conflict, got {err_up:?}"
    );
    assert!(
        runner.state.lock().up_calls.is_empty(),
        "stale state up must not mutate B's project"
    );

    // 5. Confirm B's stack and volumes remain completely intact and manageable by B.
    let status_b = execute_status(
        &runner,
        &StatusArgs {
            state_dir: Some(dir_b),
            compose_dir: None,
            project: None,
        },
    )
    .unwrap();
    assert!(status_b.all_healthy);
}

#[test]
fn round2_finding3_manifest_binding_enforced_for_explicit_ambient_and_missing_saved() {
    let tmp = TempDir::new().unwrap();
    let saved_dir = tmp.path().join("saved-compose");
    let other_dir = tmp.path().join("other-compose");
    fs::create_dir_all(&saved_dir).unwrap();
    fs::create_dir_all(&other_dir).unwrap();
    model::fs::atomic_write(
        &saved_dir.join("compose.yaml"),
        b"name: a\nservices: {}\n",
        None,
    )
    .unwrap();
    model::fs::atomic_write(
        &other_dir.join("compose.yaml"),
        b"name: b\nservices: {}\n",
        None,
    )
    .unwrap();
    let state_dir = tmp.path().join("state");

    // Matching explicit or ambient dir succeeds.
    assert!(
        compose_yaml::resolve_existing_compose_dir_with_env(
            Some(&saved_dir),
            None,
            &saved_dir,
            &state_dir,
        )
        .is_ok()
    );
    assert!(
        compose_yaml::resolve_existing_compose_dir_with_env(
            None,
            Some(&saved_dir),
            &saved_dir,
            &state_dir,
        )
        .is_ok()
    );

    // Mismatching explicit `--compose-dir` fails closed with Conflict.
    let err_explicit = compose_yaml::resolve_existing_compose_dir_with_env(
        Some(&other_dir),
        None,
        &saved_dir,
        &state_dir,
    )
    .unwrap_err();
    assert!(matches!(err_explicit, Error::Conflict(_)));

    // Mismatching ambient `GAMJA_COMPOSE_DIR` ALSO fails closed with Conflict.
    let err_ambient = compose_yaml::resolve_existing_compose_dir_with_env(
        None,
        Some(&other_dir),
        &saved_dir,
        &state_dir,
    )
    .unwrap_err();
    assert!(
        matches!(err_ambient, Error::Conflict(_)),
        "ambient GAMJA_COMPOSE_DIR mismatch must fail closed, got {err_ambient:?}"
    );

    // Missing saved compose.yaml must fail closed instead of silently falling back to cwd/exe.
    fs::remove_file(saved_dir.join("compose.yaml")).unwrap();
    let err_missing =
        compose_yaml::resolve_existing_compose_dir_with_env(None, None, &saved_dir, &state_dir)
            .unwrap_err();
    assert!(matches!(err_missing, Error::Conflict(_)));
}

#[test]
fn round2_finding4_default_stack_refuses_purge_while_ordinary_volumes_are_retained() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());
    execute_up(&runner, &args).unwrap();

    // Normal default stack (no id-vault): `down --purge` without `--volumes` MUST fail closed so
    // ordinary volumes are not stranded without `state.json`.
    runner.clear_call_logs();
    let err = execute_down(
        &runner,
        &DownArgs {
            volumes: false,
            purge: true,
            state_dir: Some(state_dir.clone()),
            profile: None,
            compose_dir: None,
            project: None,
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "down --purge without --volumes on default stack must fail with Conflict, got {err:?}"
    );
    assert!(state_dir.join("state.json").is_file());
    assert!(state_dir.join(".env").is_file());
    assert!(runner.state.lock().down_calls.is_empty());

    // After `down --volumes` removes the persistent volumes, a subsequent `down --purge` succeeds.
    execute_down(
        &runner,
        &DownArgs {
            volumes: true,
            purge: false,
            state_dir: Some(state_dir.clone()),
            profile: None,
            compose_dir: None,
            project: None,
        },
    )
    .unwrap();
    assert!(state_dir.join("state.json").is_file());

    let purged = execute_down(
        &runner,
        &DownArgs {
            volumes: false,
            purge: true,
            state_dir: Some(state_dir.clone()),
            profile: None,
            compose_dir: None,
            project: None,
        },
    )
    .unwrap();
    assert!(purged.state_purged);
    assert!(!state_dir.join("state.json").is_file());
}

#[test]
fn round2_finding5_purge_preserves_user_managed_credentials_and_never_follows_symlinks() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let secrets = state_dir.join("secrets");
    let user_tls_dir = secrets.join("direct-tls");
    fs::create_dir_all(&user_tls_dir).unwrap();

    // User pre-places their own admin-password and direct-tls credential files on a default stack.
    model::fs::atomic_write(
        &secrets.join("admin-password"),
        b"user-managed-password",
        None,
    )
    .unwrap();
    model::fs::atomic_write(&user_tls_dir.join("ca.crt"), b"USER-CA", None).unwrap();
    model::fs::atomic_write(&user_tls_dir.join("tls.crt"), b"USER-CERT", None).unwrap();
    model::fs::atomic_write(&user_tls_dir.join("tls.key"), b"USER-KEY", None).unwrap();

    let runner = FakeComposeRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());
    execute_up(&runner, &args).unwrap();

    execute_down(
        &runner,
        &DownArgs {
            volumes: true,
            purge: true,
            state_dir: Some(state_dir.clone()),
            profile: None,
            compose_dir: None,
            project: None,
        },
    )
    .unwrap();

    // Bootstrap-owned state.json and .env are removed, while user-managed credentials survive.
    assert!(!state_dir.join("state.json").is_file());
    assert!(!state_dir.join(".env").is_file());
    assert_eq!(
        model::fs::read_text(&secrets.join("admin-password"), 1024).unwrap(),
        "user-managed-password"
    );
    assert_eq!(
        model::fs::read_text(&user_tls_dir.join("ca.crt"), 1024).unwrap(),
        "USER-CA"
    );
    assert_eq!(
        model::fs::read_text(&user_tls_dir.join("tls.crt"), 1024).unwrap(),
        "USER-CERT"
    );
    assert_eq!(
        model::fs::read_text(&user_tls_dir.join("tls.key"), 1024).unwrap(),
        "USER-KEY"
    );

    // Symlink indirection safety: if `secrets` is a symlink pointing outside `state_dir`,
    // `purge_state_dir` MUST NOT follow it or delete external targets.
    #[cfg(unix)]
    {
        let external_dir = tmp.path().join("external-secrets");
        fs::create_dir_all(&external_dir).unwrap();
        let external_secret = external_dir.join("admin-password");
        model::fs::atomic_write(&external_secret, b"do-not-delete", None).unwrap();

        let sym_state_dir = tmp.path().join("sym-state");
        fs::create_dir_all(&sym_state_dir).unwrap();
        std::os::unix::fs::symlink(&external_dir, sym_state_dir.join("secrets")).unwrap();

        let mut owned = BTreeSet::new();
        owned.insert("secrets/admin-password".to_owned());
        let saved = StackState {
            owner_id: "0123456789abcdef0123456789abcdef".to_owned(),
            profile: StackProfile::Default,
            with: Vec::new(),
            compose_dir: repo_docker_dir(),
            project: "sym-proj".to_owned(),
            owned_files: owned,
            pending_direct_tls_files: BTreeSet::new(),
            node_ids: BTreeMap::new(),
            pending_owner_override_sha256: None,
            staging: None,
        };
        saved.save(&sym_state_dir).unwrap();

        state::purge_state_dir(&sym_state_dir, &saved).unwrap();
        assert!(
            external_secret.is_file(),
            "purge_state_dir must NEVER delete files through symlinked directories"
        );
    }
}

#[test]
fn round2_finding6_pki_check_aligns_with_runtime_loader_and_validates_signature_chain() {
    let now = model::time::now_secs();
    let (ca_mat, ca_auth) = CaAuthority::generate("gamja-pki-r2", now).unwrap();
    let ca_pin = ca_auth.sha256_pin();
    let kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();

    // 1. Parseable, loadable cert+key (`load_committed_pki` returns `Some`), but WITHOUT a Gamja
    //    SPIFFE principal (using the self-signed Root CA cert+key itself as a leaf).
    //    Runtime `load_or_enroll_pki` WOULD retain it, so `verify_pki_identity` MUST return
    //    `Mismatched` (fail closed), NOT `Unusable`!
    let result = verify_pki_identity(
        ca_mat.cert_pem.as_bytes(),
        ca_mat.cert_pem.as_bytes(),
        ca_mat.key_pem.as_bytes(),
        &ca_pin,
        PeerRole::GatewayS3,
        "gamja-gw-s3-1",
    );
    assert!(
        matches!(result, PkiVerification::Mismatched(_)),
        "parseable identity retained by load_committed_pki must be Mismatched, got {result:?}"
    );

    // 2. Corrupted leaf certificate signature: flip a byte inside the DER signature while keeping
    //    SKI/AKI and public key intact. Must be rejected by cryptographic chain verification!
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
    let mut tampered_der = valid_leaf.cert_der.clone();
    let last = tampered_der.len() - 1;
    tampered_der[last] ^= 0xff;
    let tampered_pem = pem_encode_cert(&tampered_der);

    let tampered_res = verify_pki_identity(
        ca_mat.cert_pem.as_bytes(),
        tampered_pem.as_bytes(),
        kp.key_pem.as_bytes(),
        &ca_pin,
        PeerRole::GatewayS3,
        "gamja-gw-s3-1",
    );
    assert!(
        matches!(tampered_res, PkiVerification::Mismatched(_)),
        "corrupted leaf signature must fail cryptographic chain validation, got {tampered_res:?}"
    );

    // Both roots are valid, but only the first one identifies the active cluster.
    let (other_ca, _) = CaAuthority::generate("other-root", now).unwrap();
    let root_bundle = format!("{}{}", other_ca.cert_pem, ca_mat.cert_pem);
    let other_pin = cert_pem_sha256_pin(other_ca.cert_pem.as_bytes()).unwrap();
    pki::tls::verify_client_cert_chain(root_bundle.as_bytes(), valid_leaf.cert_pem.as_bytes(), now)
        .unwrap();
    let committed = TempDir::new().unwrap();
    transport::bootstrap::write_pki_files_atomic(
        committed.path(),
        root_bundle.as_bytes(),
        valid_leaf.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )
    .unwrap();
    assert!(matches!(
        pki_check::verify_committed_pki_dir(
            committed.path(),
            &other_pin,
            PeerRole::GatewayS3,
            "gamja-gw-s3-1",
        ).unwrap(),
        PkiVerification::Mismatched(ref reason) if reason.contains("chain")
    ));

    // The pinned first root can still authenticate its own leaf in a multi-root bundle.
    let pinned_bundle = format!("{}{}", ca_mat.cert_pem, other_ca.cert_pem);
    assert_eq!(
        verify_pki_identity(
            pinned_bundle.as_bytes(),
            valid_leaf.cert_pem.as_bytes(),
            kp.key_pem.as_bytes(),
            &ca_pin,
            PeerRole::GatewayS3,
            "gamja-gw-s3-1",
        ),
        PkiVerification::Valid
    );
}

fn pem_encode_cert(der: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

#[test]
fn round2_finding7_probe_invocation_and_error_redaction_never_expose_private_keys() {
    // 1. Probe container args use `--log-driver none` and invoke `/usr/local/bin/gamja` directly.
    let args = volume_probe::build_internal_probe_args(
        "gamja-cli:local",
        "proj_gw-s3-pki",
        &["workload-pki", "/mnt", "00", "gateway-s3", "gamja-gw-s3-1"],
    );
    assert!(args.windows(2).any(|w| w == ["--log-driver", "none"]));
    assert!(
        args.windows(2)
            .any(|w| w == ["--entrypoint", "/usr/local/bin/gamja"])
    );
    assert!(
        !args
            .iter()
            .any(|a| a.contains("tls.key") || a.contains("cat ")),
        "probe command must never shell-cat private keys: {args:?}"
    );

    // 2. Error/output redactor scrubs both join tokens and PEM private key blocks.
    let leaked = "err: token=gjt1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\n-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgSECRETKEYBYTES==\n-----END PRIVATE KEY-----\ntrailer";
    let redacted = redact_sensitive_output(leaked);
    assert!(!redacted.contains("gjt1."));
    assert!(!redacted.contains("SECRETKEYBYTES"));
    assert!(redacted.contains("<redacted-join-token>"));
    assert!(redacted.contains("<redacted-private-key>"));
    assert!(redacted.contains("trailer"));

    // Unterminated private key block is redacted fail-closed to end of string.
    let truncated_key = "prefix\n-----BEGIN EC PRIVATE KEY-----\nMIGHSECRETTRUNCATED";
    let redacted_trunc = redact_sensitive_output(truncated_key);
    assert!(!redacted_trunc.contains("MIGHSECRETTRUNCATED"));
    assert!(redacted_trunc.contains("<redacted-private-key>"));
}

#[test]
fn round2_finding8_direct_tls_crash_safe_serial_reservation_and_ca_key_mismatch() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let compose_dir = repo_docker_dir();
    let runner = FakeComposeRunner::new();
    let mut args = default_up_args(&state_dir, &compose_dir);
    args.profile = Some(StackProfile::Direct);
    execute_up(&runner, &args).unwrap();
    let env_file = EnvFile::load(&state_dir.join(".env")).unwrap().unwrap();
    let mut state = StackState::load(&state_dir).unwrap().unwrap();

    // 2. Incremental addition of TWO services (`table` and `sqs`), interrupted right after leaf 1.
    let extra_with = [OptionalService::Table, OptionalService::Sqs];
    let expanded_workloads = enabled_workloads(StackProfile::Direct, &extra_with);
    let expanded_ids = resolve_service_node_ids(
        &compose_dir,
        StackProfile::Direct,
        &expanded_workloads,
        &env_file,
    )
    .unwrap();

    let mut interrupted = false;
    let err = direct_tls::reconcile_direct_tls_with_hook(
        &state_dir,
        &mut state,
        &env_file,
        &expanded_workloads,
        &expanded_ids,
        &mut |_svc| {
            if !interrupted {
                interrupted = true;
                return Err(Error::backend_message("simulated crash after leaf 1"));
            }
            Ok(())
        },
    )
    .unwrap_err();
    assert!(
        interrupted,
        "hook must have fired after first incremental leaf: {err:?}"
    );

    // Retry through the public entry point, loading the ownership reservation from disk.
    let tls_root = state_dir.join("secrets/direct-tls");
    let leaf_one = tls_root.join("gamja-gw-table/tls.crt");
    let interrupted_cert =
        model::fs::read_bounded(&leaf_one, contracts::validation::MAX_PEM_BYTES).unwrap();
    args.with = extra_with.to_vec();
    execute_up(&runner, &args).unwrap();

    let cert1_pem =
        model::fs::read_bounded(&leaf_one, contracts::validation::MAX_PEM_BYTES).unwrap();
    let cert2_pem = model::fs::read_bounded(
        &tls_root.join("gamja-gw-sqs/tls.crt"),
        contracts::validation::MAX_PEM_BYTES,
    )
    .unwrap();
    assert_eq!(
        cert1_pem, interrupted_cert,
        "retry must preserve the published leaf"
    );
    let serial1 = extract_x509_serial_bytes(&cert1_pem);
    let serial2 = extract_x509_serial_bytes(&cert2_pem);
    assert_ne!(
        serial1, serial2,
        "interrupted incremental leaf issuance must NEVER reuse a serial number"
    );

    // 3. Corrupt `direct-ca-seed.json` with a mismatched CA private key -> fail closed before
    //    issuing another incremental service leaf (`rdb`).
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
        serde_json::to_string_pretty(&seed_json).unwrap().as_bytes(),
        None,
    )
    .unwrap();

    let rdb_workloads = enabled_workloads(
        StackProfile::Direct,
        &[
            OptionalService::Table,
            OptionalService::Sqs,
            OptionalService::Rdb,
        ],
    );
    let rdb_ids = resolve_service_node_ids(
        &compose_dir,
        StackProfile::Direct,
        &rdb_workloads,
        &env_file,
    )
    .unwrap();
    let mut state = StackState::load(&state_dir).unwrap().unwrap();
    let mismatch_err = direct_tls::reconcile_direct_tls_material(
        &state_dir,
        &mut state,
        &env_file,
        &rdb_workloads,
        &rdb_ids,
    )
    .expect_err("mismatched CA signer key must fail closed");
    assert!(
        matches!(mismatch_err, Error::Conflict(_)),
        "expected Conflict for mismatched CA private key, got {mismatch_err:?}"
    );
    assert!(
        !tls_root.join("gamja-gw-rdb").exists(),
        "no leaf directory should be created when CA signer verification fails"
    );

    execute_down(&runner, &purge_args(&args)).unwrap();
    assert!(
        !tls_root.exists(),
        "purge must remove every generated triplet and directory"
    );
    assert!(!seed_path.exists());
    execute_up(&runner, &args).unwrap();
    assert!(
        leaf_one.is_file(),
        "fresh up must recreate the direct TLS tree"
    );
}

fn extract_x509_serial_bytes(cert_pem: &[u8]) -> Vec<u8> {
    let certs = pki::parse_cert_chain(cert_pem).unwrap();
    let der = certs[0].as_ref();
    // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version, serialNumber INTEGER, ... } }
    fn tlv(input: &[u8]) -> (u8, &[u8], &[u8]) {
        let tag = input[0];
        let len_b = input[1];
        let (len, rest) = if len_b & 0x80 == 0 {
            (usize::from(len_b), &input[2..])
        } else {
            let n = usize::from(len_b & 0x7f);
            let mut len = 0usize;
            for &b in &input[2..2 + n] {
                len = (len << 8) | usize::from(b);
            }
            (len, &input[2 + n..])
        };
        (tag, &rest[..len], &rest[len..])
    }
    let (_, cert_body, _) = tlv(der);
    let (_, tbs_body, _) = tlv(cert_body);
    let (first_tag, first_val, after_first) = tlv(tbs_body);
    if first_tag == 0xa0 {
        let (ser_tag, ser_val, _) = tlv(after_first);
        assert_eq!(ser_tag, 0x02);
        ser_val.to_vec()
    } else {
        assert_eq!(first_tag, 0x02);
        first_val.to_vec()
    }
}

#[test]
fn stale_empty_teardown_holds_project_ownership_until_the_daemon_operation_finishes() {
    let tmp = TempDir::new().unwrap();
    let runner = FakeComposeRunner::new();
    let compose_dir = repo_docker_dir();
    let old = default_up_args(&tmp.path().join("old"), &compose_dir);
    let replacement = default_up_args(&tmp.path().join("replacement"), &compose_dir);
    execute_up(&runner, &old).unwrap();

    let project = old.project.as_deref().unwrap();
    runner.state.lock().projects.remove(project);
    *runner.up_during_down.lock() = Some(replacement.clone());
    assert!(
        execute_down(&runner, &purge_args(&old))
            .unwrap()
            .state_purged
    );
    assert!(runner.up_during_down.lock().is_none());
    assert!(!replacement.state_dir.as_ref().unwrap().exists());

    execute_up(&runner, &replacement).unwrap();
    let new_owner = StackState::load(replacement.state_dir.as_deref().unwrap())
        .unwrap()
        .unwrap()
        .owner_id;
    let volumes = runner.list_project_volumes(project).unwrap();
    assert!(!volumes.is_empty());
    assert!(
        volumes
            .iter()
            .all(|volume| volume.owner_id.as_deref() == Some(&new_owner))
    );
    assert!(execute_down(&runner, &purge_args(&old)).is_err());
    assert_eq!(runner.list_project_volumes(project).unwrap(), volumes);
}

#[test]
fn initial_up_preserves_a_preexisting_owner_override() {
    let tmp = TempDir::new().unwrap();
    let runner = FakeComposeRunner::new();
    let state_dir = tmp.path().join("chosen-state");
    fs::create_dir(&state_dir).unwrap();
    let override_path = state_dir.join(OWNER_OVERRIDE_FILE_NAME);
    let contents = b"# user-owned override\nservices: {}\n";
    model::fs::atomic_write(&override_path, contents, None).unwrap();

    let args = default_up_args(&state_dir, &repo_docker_dir());
    let err = execute_up(&runner, &args).unwrap_err();
    assert!(matches!(err, Error::Conflict(ref why) if why.contains("unowned")));
    assert!(StackState::load(&state_dir).unwrap().is_none());
    assert!(execute_down(&runner, &purge_args(&args)).is_err());
    assert_eq!(
        model::fs::read_bounded(&override_path, 1024).unwrap(),
        contents
    );
    assert!(runner.state.lock().projects.is_empty());
}

#[test]
fn compose_adapter_resolves_inherited_interpolation_and_colon_assignments() {
    const CHILD_CASE: &str = "GAMJA_TEST_COMPOSE_CHILD";
    if std::env::var_os(CHILD_CASE).is_none() {
        use std::process::Command;

        if !Command::new("docker")
            .args(["compose", "version", "--short"])
            .output()
            .is_ok_and(|out| out.status.success())
        {
            eprintln!("skipping Compose adapter regression because Docker Compose is unavailable");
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
        assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
        return;
    }

    let tmp = TempDir::new().unwrap();
    let env_file = tmp.path().join(".env");
    model::fs::atomic_write(
        &env_file,
        b"NODE_PREFIX=file\nGAMJA_AGENT_NODE_ID: \"${NODE_PREFIX}-agent\"\n",
        None,
    )
    .unwrap();
    let mut ctx = ComposeContext {
        compose_dir: repo_docker_dir(),
        env_file,
        project: "gamja-compose-identity-test".to_owned(),
        profile: StackProfile::Default,
        with: vec![],
        cli_image: DEFAULT_CLI_IMAGE.to_owned(),
        owner_override_file: None,
        project_lock: None,
    };
    let workloads = enabled_workloads(ctx.profile, &ctx.with);
    let docker_runner = DockerComposeRunner::default();
    let ids = docker_runner.resolve_node_ids(&ctx, &workloads).unwrap();
    assert_eq!(ids["gamja-agent"], "inherited-agent");

    let yaml =
        render_owner_override_yaml(&ctx.compose_dir, ctx.profile, "fixture-owner", &ids).unwrap();
    let override_path = tmp.path().join(OWNER_OVERRIDE_FILE_NAME);
    state::write_owner_override(&override_path, &yaml).unwrap();
    ctx.owner_override_file = Some(override_path);
    ctx.env_file = tmp.path().join("startup.env");
    model::fs::atomic_write(&ctx.env_file, b"GAMJA_AGENT_NODE_ID=would-change\n", None).unwrap();
    let startup_ids = docker_runner.resolve_node_ids(&ctx, &workloads).unwrap();
    assert_eq!(startup_ids, ids);

    // Extend through full `execute_up` enrollment and a later restart after the original
    // interpolation inputs change.
    let state_dir = tmp.path().join("enrolled-state");
    fs::create_dir_all(&state_dir).unwrap();
    model::fs::atomic_write(
        &state_dir.join(".env"),
        b"NODE_PREFIX=file\nGAMJA_AGENT_NODE_ID: \"${NODE_PREFIX}-agent\"\n",
        None,
    )
    .unwrap();
    let runner = FakeComposeRunner {
        compose_config: Some(docker_runner),
        ..FakeComposeRunner::new()
    };
    let args = default_up_args(&state_dir, &repo_docker_dir());
    let first = execute_up(&runner, &args).unwrap();
    assert!(first.tokens_issued_count > 0);
    let saved = StackState::load(&state_dir).unwrap().unwrap();
    assert_eq!(
        saved.node_ids.get("gamja-agent").map(String::as_str),
        Some("inherited-agent")
    );

    // Stop gamja-agent and change the .env interpolation input; later `up` must preserve the
    // recorded identity so existing PKI validates cleanly without re-enrollment.
    model::fs::atomic_write(
        &state_dir.join(".env"),
        b"GAMJA_AGENT_NODE_ID=completely-different-agent\n",
        None,
    )
    .unwrap();
    {
        let mut st = runner.state.lock();
        if let Some(proj) = st.projects.get_mut(&first.project)
            && let Some(agent) = proj.containers.get_mut("gamja-agent")
        {
            agent.status.state = "exited".to_owned();
            agent.status.health = "none".to_owned();
        }
    }
    runner.clear_call_logs();
    let second = execute_up(&runner, &args).unwrap();
    assert_eq!(
        second.tokens_issued_count, 0,
        "stopped workload must reuse its enrolled PKI under the preserved identity"
    );
    let override_raw = model::fs::read_text(
        &state_dir.join(OWNER_OVERRIDE_FILE_NAME),
        contracts::validation::MAX_CONFIG_BYTES,
    )
    .unwrap();
    assert!(
        override_raw.contains("GAMJA_NODE_ID: \"inherited-agent\""),
        "compose.owner.yaml must keep pinning the original enrolled identity: {override_raw}"
    );
}

#[test]
fn round4_finding1_storage_probe_retries_across_concurrent_commits() {
    use std::io::{Read, Seek, SeekFrom};
    use volume::{
        PAGE_BYTES,
        block_container::BlockSuperblock,
        format::{DATA_START, DeviceHeader, ROOT_OFFSETS, WITNESS_BANKS},
    };

    let dir = TempDir::new().unwrap();
    let path = dir.path().join("pool.img");
    let live_pool = pool::Pool::create_image(&path, 16 << 20, volume::Limits::default()).unwrap();

    let mut setup_file = fs::File::open(&path).unwrap();
    let mut page = [0u8; PAGE_BYTES];
    setup_file.read_exact(&mut page).unwrap();
    let layout = BlockSuperblock::decode(&page).unwrap().layout().unwrap();
    let base = layout.btree_region.offset;
    let btree_len = layout.btree_region.len;
    setup_file.seek(SeekFrom::Start(base)).unwrap();
    setup_file.read_exact(&mut page).unwrap();
    let header = DeviceHeader::decode(&page).unwrap();
    drop(setup_file);

    // Subtest A: A live serving commit (`pool.checkpoint()`) lands AFTER the probe reads the root
    // slots and BEFORE it reads the witnesses. The probe must retry and report `Initialized`
    // instead of falsely reporting a healthy pool as corrupt.
    struct RaceBetweenRootAndWitness<'a> {
        file: fs::File,
        pos: u64,
        base: u64,
        root_reads: usize,
        fired: bool,
        on_fire: Option<Box<dyn FnOnce() + 'a>>,
    }
    impl Seek for RaceBetweenRootAndWitness<'_> {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.pos = self.file.seek(pos)?;
            Ok(self.pos)
        }
    }
    impl Read for RaceBetweenRootAndWitness<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let rel = self.pos.saturating_sub(self.base);
            if !self.fired && self.root_reads == ROOT_OFFSETS.len() {
                let is_witness = WITNESS_BANKS.iter().flatten().any(|&off| off == rel);
                if is_witness {
                    self.fired = true;
                    if let Some(f) = self.on_fire.take() {
                        f();
                    }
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

    let mut reader_a = RaceBetweenRootAndWitness {
        file: fs::File::open(&path).unwrap(),
        pos: 0,
        base,
        root_reads: 0,
        fired: false,
        on_fire: Some(Box::new(|| {
            live_pool.checkpoint().unwrap();
        })),
    };
    let state_a =
        volume_probe::inspect_storage_btree_snapshot(&mut reader_a, base, btree_len, &header)
            .unwrap();
    assert!(
        reader_a.fired,
        "expected concurrent commit injection between root and witness reads to fire"
    );
    assert_eq!(state_a, VolumeInitState::Initialized { ca_pin: None });

    // Subtest B: A live serving commit + page reclamation happens during B-tree page reads.
    // The probe must detect that the committed root advanced, retry the full read, and succeed.
    struct RaceDuringBtreeRead<'a> {
        file: fs::File,
        pos: u64,
        base: u64,
        fired: bool,
        on_fire: Option<Box<dyn FnOnce() + 'a>>,
    }
    impl Seek for RaceDuringBtreeRead<'_> {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.pos = self.file.seek(pos)?;
            Ok(self.pos)
        }
    }
    impl Read for RaceDuringBtreeRead<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let rel = self.pos.saturating_sub(self.base);
            if !self.fired && rel >= DATA_START {
                self.fired = true;
                if let Some(f) = self.on_fire.take() {
                    f();
                }
                // Simulate reading a reclaimed/overwritten page on the stale generation.
                buf.fill(0xAA);
                self.pos += buf.len() as u64;
                return Ok(buf.len());
            }
            let n = self.file.read(buf)?;
            self.pos += n as u64;
            Ok(n)
        }
    }

    let mut reader_b = RaceDuringBtreeRead {
        file: fs::File::open(&path).unwrap(),
        pos: 0,
        base,
        fired: false,
        on_fire: Some(Box::new(|| {
            live_pool.checkpoint().unwrap();
        })),
    };
    let state_b =
        volume_probe::inspect_storage_btree_snapshot(&mut reader_b, base, btree_len, &header)
            .unwrap();
    assert!(
        reader_b.fired,
        "expected B-tree page reclamation race to fire"
    );
    assert_eq!(state_b, VolumeInitState::Initialized { ca_pin: None });
}

#[cfg(unix)]
#[test]
fn round4_finding2_docker_runner_pins_single_target_for_lock_inventory_and_teardown() {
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

    const TEST_NAME: &str = "up::tests::round4_finding2_docker_runner_pins_single_target_for_lock_inventory_and_teardown";
    const CHILD_CASE: &str = "GAMJA_TEST_DOCKER_TARGET_CHILD";
    if std::env::var_os("GAMJA_TEST_DOCKER_SOCKET_PROBE").is_some() {
        let host = std::env::var("DOCKER_HOST").unwrap();
        UnixStream::connect_addr(&socket_addr(&host)).unwrap();
        return;
    }

    if std::env::var_os(CHILD_CASE).is_none() {
        let tmp = TempDir::new_in("/tmp").unwrap();
        let caller_cwd = tmp.path().join("caller".repeat(20));
        let caller_cfg = caller_cwd.join("rel-docker-cfg");
        fs::create_dir_all(&caller_cfg).unwrap();
        assert!(caller_cwd.as_os_str().as_encoded_bytes().len() > 108);

        let absolute_host = format!("unix://{}", tmp.path().join("docker.sock").display());
        let hosts = [
            None,
            Some("unix://docker.sock"),
            Some(absolute_host.as_str()),
        ];
        #[cfg(target_os = "linux")]
        let abstract_host = format!("unix://@{}", tmp.path().file_name().unwrap().display());
        #[cfg(target_os = "linux")]
        let hosts = hosts.into_iter().chain([Some(abstract_host.as_str())]);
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
            if let Some(host) = host {
                child.env("DOCKER_HOST", host);
            }
            let out = child.output().unwrap();
            assert!(
                out.status.success(),
                "host={host:?}\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&out.stdout),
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
    let wrong_cfg = compose_dir.join("rel-docker-cfg");
    fs::create_dir_all(&wrong_cfg).unwrap();
    model::fs::atomic_write(&wrong_cfg.join("active-context"), b"ctx-wrong\n", None).unwrap();
    model::fs::atomic_write(&compose_dir.join("compose.yaml"), b"services: {}\n", None).unwrap();

    let log_file = root.join("docker.log");
    model::fs::atomic_write(&log_file, b"", None).unwrap();
    let fake_docker = root.join("fake-docker.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
if [ -n "${{DOCKER_HOST:-}}" ]; then
    GAMJA_TEST_DOCKER_SOCKET_PROBE=1 "{test_bin}" --exact "{TEST_NAME}" >&2
fi
printf '%s|%s|%s|%s\n' "${{DOCKER_CONFIG:-}}" "${{DOCKER_CONTEXT:-}}" "${{DOCKER_HOST:-}}" "$*" >> "{log}"
case "$1" in
  context)
    if [ "${{2:-}}" = "show" ]; then
      cat "${{DOCKER_CONFIG}}/active-context"
      exit 0
    fi
    ;;
  info)
    if [ "${{3:-}}" = "{{{{.ID}}}}" ]; then
      echo "daemon-id-a"
    else
      echo "27.0.0"
    fi
    exit 0
    ;;
  volume)
    exit 0
    ;;
  ps)
    # Mutate default context after inventory check and before compose down.
    printf 'ctx-b\n' > "${{DOCKER_CONFIG}}/active-context"
    exit 0
    ;;
  compose)
    if [ "${{2:-}}" = "version" ]; then
      echo "2.27.0"
      exit 0
    fi
    exit 0
    ;;
esac
exit 0
"#,
        log = log_file.display(),
        test_bin = std::env::current_exe().unwrap().display(),
    );
    model::fs::atomic_write(&fake_docker, script.as_bytes(), Some(0o755)).unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let state_dir = state_dir.canonicalize().unwrap();
    let env_file = state_dir.join(".env");
    let override_file = state_dir.join(OWNER_OVERRIDE_FILE_NAME);
    model::fs::atomic_write(&env_file, b"", None).unwrap();
    model::fs::atomic_write(&override_file, b"services: {}\n", None).unwrap();
    let compose_dir = compose_dir.canonicalize().unwrap();
    let saved = StackState {
        owner_id: "0123456789abcdef0123456789abcdef".to_owned(),
        profile: StackProfile::Default,
        with: Vec::new(),
        compose_dir: compose_dir.clone(),
        project: "pin-target-proj".to_owned(),
        owned_files: BTreeSet::from([OWNER_OVERRIDE_FILE_NAME.to_owned()]),
        pending_direct_tls_files: BTreeSet::new(),
        node_ids: BTreeMap::new(),
        pending_owner_override_sha256: None,
        staging: None,
    };
    saved.save(&state_dir).unwrap();

    let runner = DockerComposeRunner::with_docker_bin(fake_docker);
    let down_args = DownArgs {
        profile: None,
        compose_dir: None,
        state_dir: Some(state_dir),
        project: None,
        volumes: true,
        purge: false,
    };
    execute_down(&runner, &down_args).unwrap();

    let log = model::fs::read_text(&log_file, contracts::validation::MAX_CONFIG_BYTES).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    assert!(lines.len() >= 5, "expected docker calls, got:\n{log}");
    let expected_cfg = caller_cfg.to_string_lossy();
    let expected_context = if expected_host.is_empty() {
        "ctx-a"
    } else {
        ""
    };
    let mut saw_context = false;
    let mut saw_info_id = false;
    let mut saw_volume_ls = false;
    let mut saw_ps = false;
    let mut saw_compose_down = false;
    for line in lines {
        let mut parts = line.splitn(4, '|');
        let cfg = parts.next().unwrap();
        let ctx = parts.next().unwrap();
        let host = parts.next().unwrap();
        let cmd = parts.next().unwrap();
        assert_eq!(
            cfg, expected_cfg,
            "every docker call must use caller's absolutized DOCKER_CONFIG: {line}"
        );
        if cmd == "context show" {
            saw_context = true;
            continue;
        }
        assert_eq!(
            ctx, expected_context,
            "every docker call after target resolution must use the pinned context: {line}"
        );
        assert_eq!(
            host, expected_host,
            "every call must use the pinned host: {line}"
        );
        if cmd.starts_with("info --format {{.ID}}") {
            saw_info_id = true;
        } else if cmd.starts_with("volume ls") {
            saw_volume_ls = true;
        } else if cmd.starts_with("ps -a") {
            saw_ps = true;
        } else if cmd.starts_with("compose ") && cmd.contains(" down ") {
            assert!(
                cmd.contains(" down --volumes "),
                "expected volume teardown: {line}"
            );
            assert!(cmd.contains(&format!("--project-directory {}", compose_dir.display())));
            assert!(cmd.contains(&format!("--env-file {}", env_file.display())));
            assert!(cmd.contains(&format!(
                "-f {}",
                compose_dir.join("compose.yaml").display()
            )));
            assert!(cmd.contains(&format!("-f {}", override_file.display())));
            saw_compose_down = true;
        }
    }
    assert_eq!(saw_context, expected_host.is_empty(), "{log}");
    assert!(
        saw_info_id && saw_volume_ls && saw_ps && saw_compose_down,
        "log:\n{log}"
    );
}

#[test]
fn round4_finding3_first_ownership_serializes_across_project_names() {
    use std::sync::{Arc, mpsc};

    struct BlockingFirstRunner {
        inner: FakeComposeRunner,
        entered_tx: parking_lot::Mutex<Option<mpsc::Sender<()>>>,
        release_rx: parking_lot::Mutex<Option<mpsc::Receiver<()>>>,
    }
    impl ComposeRunner for BlockingFirstRunner {
        fn check_docker(&self) -> Result<()> {
            self.inner.check_docker()
        }
        fn lock_project(&self, project: &str) -> Result<fs::File> {
            let guard = self.inner.lock_project(project)?;
            if let Some(tx) = self.entered_tx.lock().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release_rx.lock().take() {
                let _ = rx.recv();
            }
            Ok(guard)
        }
        fn resolve_node_ids(
            &self,
            ctx: &ComposeContext,
            workloads: &[ServiceSpec],
        ) -> Result<BTreeMap<String, String>> {
            self.inner.resolve_node_ids(ctx, workloads)
        }
        fn list_project_volumes(&self, project: &str) -> Result<Vec<ProjectVolume>> {
            self.inner.list_project_volumes(project)
        }
        fn list_project_containers(&self, project: &str) -> Result<Vec<ProjectContainer>> {
            self.inner.list_project_containers(project)
        }
        fn inspect_volume_init(
            &self,
            ctx: &ComposeContext,
            docker_volume: &str,
            kind: InitTargetKind,
        ) -> Result<VolumeInitState> {
            self.inner.inspect_volume_init(ctx, docker_volume, kind)
        }
        fn remove_empty_storage_stub(
            &self,
            ctx: &ComposeContext,
            docker_volume: &str,
        ) -> Result<()> {
            self.inner.remove_empty_storage_stub(ctx, docker_volume)
        }
        fn read_controller_ca_pem(
            &self,
            ctx: &ComposeContext,
            controller_service: &str,
            pki_dir: &str,
        ) -> Result<Vec<u8>> {
            self.inner
                .read_controller_ca_pem(ctx, controller_service, pki_dir)
        }
        fn verify_workload_pki(
            &self,
            ctx: &ComposeContext,
            docker_volume: &str,
            expected_ca_pin: &[u8; 32],
            expected_role: PeerRole,
            expected_node_id: &str,
        ) -> Result<PkiVerification> {
            self.inner.verify_workload_pki(
                ctx,
                docker_volume,
                expected_ca_pin,
                expected_role,
                expected_node_id,
            )
        }
        fn compose_ps(&self, ctx: &ComposeContext) -> Result<Vec<ContainerStatus>> {
            self.inner.compose_ps(ctx)
        }
        fn compose_run_init(&self, ctx: &ComposeContext, init_service: &str) -> Result<()> {
            self.inner.compose_run_init(ctx, init_service)
        }
        fn compose_up_wait(
            &self,
            ctx: &ComposeContext,
            services: &[&str],
            timeout_secs: u64,
        ) -> Result<()> {
            self.inner.compose_up_wait(ctx, services, timeout_secs)
        }
        fn exec_join_token_issue(
            &self,
            ctx: &ComposeContext,
            params: &JoinTokenIssueParams<'_>,
        ) -> Result<Zeroizing<String>> {
            self.inner.exec_join_token_issue(ctx, params)
        }
        fn compose_down(
            &self,
            ctx: &ComposeContext,
            all_profiles: &[&str],
            volumes: bool,
        ) -> Result<()> {
            self.inner.compose_down(ctx, all_profiles, volumes)
        }
    }

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("shared-empty-state");
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    let runner_a = Arc::new(BlockingFirstRunner {
        inner: FakeComposeRunner::new(),
        entered_tx: parking_lot::Mutex::new(Some(entered_tx)),
        release_rx: parking_lot::Mutex::new(Some(release_rx)),
    });
    let mut args_a = default_up_args(&state_dir, &repo_docker_dir());
    args_a.project = Some("proj-alpha".to_owned());

    let runner_a_bg = Arc::clone(&runner_a);
    let handle_a = std::thread::spawn(move || execute_up(runner_a_bg.as_ref(), &args_a));

    entered_rx.recv().unwrap();

    // While proj-alpha is mid-flight claiming the empty state directory, a second `up` with a
    // different `--project` targeting the same empty directory must be rejected immediately.
    let runner_b = FakeComposeRunner::new();
    let mut args_b = default_up_args(&state_dir, &repo_docker_dir());
    args_b.project = Some("proj-beta".to_owned());
    let err_during = execute_up(&runner_b, &args_b).unwrap_err();
    assert!(
        matches!(err_during, Error::Conflict(_)),
        "expected Conflict while another project claims the state dir, got {err_during:?}"
    );

    release_tx.send(()).unwrap();
    let summary_a = handle_a.join().unwrap().unwrap();
    assert_eq!(summary_a.project, "proj-alpha");

    let saved = StackState::load(&state_dir).unwrap().unwrap();
    assert_eq!(saved.project, "proj-alpha");

    // Even after proj-alpha finishes, proj-beta targeting the same state directory is rejected.
    let err_after = execute_up(&runner_b, &args_b).unwrap_err();
    assert!(matches!(err_after, Error::Conflict(_)));
    assert_eq!(
        StackState::load(&state_dir).unwrap().unwrap().project,
        "proj-alpha"
    );
}

#[test]
fn round4_finding4_first_override_publish_is_create_only_with_proof() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let mut stack = StackState {
        owner_id: "0123456789abcdef0123456789abcdef".to_owned(),
        profile: StackProfile::Default,
        with: Vec::new(),
        compose_dir: repo_docker_dir(),
        project: "override-create-only".to_owned(),
        owned_files: BTreeSet::new(),
        pending_direct_tls_files: BTreeSet::new(),
        node_ids: BTreeMap::new(),
        pending_owner_override_sha256: None,
        staging: None,
    };
    let yaml = "services:\n  gamja-agent:\n    labels:\n      io.gamja.bootstrap.owner: \"0123456789abcdef0123456789abcdef\"\n";

    // Simulate interruption AFTER `state.json` records the pending override proof and BEFORE the
    // create-only publish creates `compose.owner.yaml`.
    let interrupted =
        state::publish_owner_override_with_hook(&state_dir, &mut stack, yaml, &mut || {
            Err(Error::backend_message(
                "simulated crash before override publish",
            ))
        });
    assert!(interrupted.is_err());

    let persisted = StackState::load(&state_dir).unwrap().unwrap();
    assert!(!persisted.owned_files.contains(OWNER_OVERRIDE_FILE_NAME));
    assert!(persisted.pending_owner_override_sha256.is_some());

    // A user places their own file at the reserved override path before retry or purge.
    let override_path = state_dir.join(OWNER_OVERRIDE_FILE_NAME);
    let user_content = b"# user-owned compose override\nservices: {}\n";
    model::fs::atomic_write(&override_path, user_content, None).unwrap();

    // Retry must refuse to overwrite the user file.
    let mut retry_stack = persisted.clone();
    let retry_err = state::publish_owner_override(&state_dir, &mut retry_stack, yaml).unwrap_err();
    assert!(
        matches!(retry_err, Error::Conflict(_)),
        "expected Conflict against user file at reserved override path, got {retry_err:?}"
    );
    assert_eq!(
        model::fs::read_bounded(&override_path, contracts::validation::MAX_CONFIG_BYTES).unwrap(),
        user_content
    );

    // Purge must ALSO preserve the user file because its digest does not match bootstrap's proof.
    state::purge_state_dir(&state_dir, &persisted).unwrap();
    assert_eq!(
        model::fs::read_bounded(&override_path, contracts::validation::MAX_CONFIG_BYTES).unwrap(),
        user_content,
        "purge_state_dir must not delete a user file placed at an unpublished override path"
    );

    // Conversely, if bootstrap DID publish the exact file and crashed before updating owned_files,
    // both retry and purge recognize the digest proof.
    let state_dir2 = tmp.path().join("state2");
    fs::create_dir_all(&state_dir2).unwrap();
    let mut stack2 = stack.clone();
    stack2.owned_files.clear();
    stack2.pending_owner_override_sha256 = None;
    let _ = state::publish_owner_override_with_hook(&state_dir2, &mut stack2, yaml, &mut || {
        Err(Error::backend_message("crash"))
    });
    let override_path2 = state_dir2.join(OWNER_OVERRIDE_FILE_NAME);
    model::fs::atomic_write(&override_path2, yaml.as_bytes(), Some(0o600)).unwrap();
    let persisted2 = StackState::load(&state_dir2).unwrap().unwrap();
    let mut retry2 = persisted2.clone();
    state::publish_owner_override(&state_dir2, &mut retry2, yaml).unwrap();
    assert!(retry2.owned_files.contains(OWNER_OVERRIDE_FILE_NAME));
    assert!(retry2.pending_owner_override_sha256.is_none());
    state::purge_state_dir(&state_dir2, &retry2).unwrap();
    assert!(!override_path2.exists());
}

#[test]
fn owned_files_preserves_preexisting_staging_directory_on_up_and_purge() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let staging_dir = state_dir.join(".gamja-staging");
    fs::create_dir_all(&staging_dir).unwrap();
    let user_file = staging_dir.join(".owner-override.123.0.tmp");
    let contents = b"user bytes in the old staging directory";
    model::fs::atomic_write(&user_file, contents, None).unwrap();

    let runner = FakeComposeRunner::new();
    let mut args = default_up_args(&state_dir, &repo_docker_dir());
    args.profile = Some(StackProfile::Direct);
    execute_up(&runner, &args).unwrap();
    assert_eq!(model::fs::read_bounded(&user_file, 1024).unwrap(), contents);

    // The previous format could mark a pre-existing directory as owned. That field alone
    // cannot prove ownership, even for an interrupted run using the previous format.
    let mut stack = StackState::load(&state_dir).unwrap().unwrap();
    let staged = state::stage_owned_file(
        &state_dir,
        &mut stack,
        &state_dir.join(OWNER_OVERRIDE_FILE_NAME),
        b"interrupted Compose override update",
        state::ENV_FILE_MODE,
    )
    .unwrap();
    let state_path = state_dir.join(state::STATE_FILE_NAME);
    let mut saved: serde_json::Value = serde_json::from_slice(
        &model::fs::read_bounded(&state_path, contracts::validation::MAX_CONFIG_BYTES).unwrap(),
    )
    .unwrap();
    saved["staging_dir"] = serde_json::json!(".gamja-staging");
    model::fs::atomic_write(&state_path, &serde_json::to_vec(&saved).unwrap(), None).unwrap();

    let loaded = StackState::load(&state_dir).unwrap().unwrap();
    let staging_dir_path = state_dir.join(&loaded.staging.as_ref().unwrap().dir);
    state::purge_state_dir(&state_dir, &loaded).unwrap();
    assert_eq!(model::fs::read_bounded(&user_file, 1024).unwrap(), contents);
    assert!(!staged.exists());
    assert!(!staging_dir_path.exists());
    assert!(!state_path.exists());
}

#[test]
fn owned_files_preserves_foreign_file_on_exclusive_staging_conflict() {
    for precreate_dir in [false, true] {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path();
        let target = state_dir.join(OWNER_OVERRIDE_FILE_NAME);
        let mut stack = staging_test_stack();
        let mut conflict_path = None;
        let result = state::stage_owned_file_with_hooks(
            state_dir,
            &mut stack,
            &target,
            state::ENV_FILE_MODE,
            |staging_dir| {
                conflict_path = Some(staging_dir.to_path_buf());
                if precreate_dir {
                    fs::create_dir_all(staging_dir)?;
                    model::fs::atomic_write(
                        &staging_dir.join("keep.txt"),
                        b"foreign dir bytes",
                        None,
                    )
                } else {
                    model::fs::atomic_write(staging_dir, b"foreign bytes", None)
                }
            },
            |_| panic!("exclusive mkdirat must fail before writing"),
        );
        assert!(matches!(result, Err(Error::Conflict(_))));
        assert!(stack.staging.is_none());
        let saved = StackState::load(state_dir).unwrap();
        assert!(saved.as_ref().and_then(|s| s.staging.as_ref()).is_none());
        state::purge_state_dir(state_dir, &stack).unwrap();
        let conflict = conflict_path.unwrap();
        if precreate_dir {
            assert_eq!(
                model::fs::read_bounded(&conflict.join("keep.txt"), 1024).unwrap(),
                b"foreign dir bytes"
            );
        } else {
            assert_eq!(
                model::fs::read_bounded(&conflict, 1024).unwrap(),
                b"foreign bytes"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn owned_files_preserves_foreign_replacement_including_same_inode_recycle() {
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    #[derive(Clone, Copy)]
    enum ReplacementKind {
        SameInodeFileAtDirPath,
        SameInodeFileInForeignDir,
        ForeignFileInForeignDirWithWrongMarker,
    }

    for purge in [false, true] {
        for kind in [
            ReplacementKind::SameInodeFileAtDirPath,
            ReplacementKind::SameInodeFileInForeignDir,
            ReplacementKind::ForeignFileInForeignDirWithWrongMarker,
        ] {
            let tmp = TempDir::new().unwrap();
            let state_dir = tmp.path();
            let target = state_dir.join(OWNER_OVERRIDE_FILE_NAME);
            let mut stack = staging_test_stack();
            let result = state::stage_owned_file_with_hooks(
                state_dir,
                &mut stack,
                &target,
                state::ENV_FILE_MODE,
                |_| Ok(()),
                |file| {
                    file.write_all(b"partial bootstrap bytes")?;
                    Err(Error::backend_message("interrupted during staged write"))
                },
            );
            assert!(result.is_err());

            let mut saved = StackState::load(state_dir).unwrap().unwrap();
            let journal = saved
                .staging
                .clone()
                .expect("staging journal must be persisted");
            let staging_dir = state_dir.join(&journal.dir);
            let staged_file = staging_dir.join("staged");
            let orig_meta = fs::symlink_metadata(&staged_file).unwrap();
            let (orig_dev, orig_ino) = (orig_meta.dev(), orig_meta.ino());

            // Preserve the exact inode while replacing the contents in-place so the
            // same-inode recycle case is deterministic on every Unix filesystem (APFS/ext4/tmpfs).
            let recycled = state_dir.join("recycled-foreign-holder");
            fs::rename(&staged_file, &recycled).unwrap();
            {
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&recycled)
                    .unwrap();
                f.write_all(b"foreign recycled-inode bytes").unwrap();
                f.sync_all().unwrap();
            }
            fs::remove_dir_all(&staging_dir).unwrap();

            let (check_path, expected_reason) = match kind {
                ReplacementKind::SameInodeFileAtDirPath => {
                    fs::rename(&recycled, &staging_dir).unwrap();
                    let meta = fs::symlink_metadata(&staging_dir).unwrap();
                    assert_eq!((meta.dev(), meta.ino()), (orig_dev, orig_ino));
                    (
                        staging_dir.clone(),
                        state::StagingOwnershipLossReason::NotDirectoryOrSymlink,
                    )
                }
                ReplacementKind::SameInodeFileInForeignDir => {
                    fs::create_dir(&staging_dir).unwrap();
                    fs::rename(&recycled, &staged_file).unwrap();
                    let meta = fs::symlink_metadata(&staged_file).unwrap();
                    assert_eq!((meta.dev(), meta.ino()), (orig_dev, orig_ino));
                    (
                        staged_file.clone(),
                        state::StagingOwnershipLossReason::MarkerMissingOrUnreadable,
                    )
                }
                ReplacementKind::ForeignFileInForeignDirWithWrongMarker => {
                    fs::create_dir(&staging_dir).unwrap();
                    model::fs::atomic_write(
                        &staging_dir.join(".gamja-staging-marker"),
                        b"ffffffffffffffffffffffffffffffff",
                        None,
                    )
                    .unwrap();
                    fs::rename(&recycled, &staged_file).unwrap();
                    let meta = fs::symlink_metadata(&staged_file).unwrap();
                    assert_eq!((meta.dev(), meta.ino()), (orig_dev, orig_ino));
                    (
                        staged_file.clone(),
                        state::StagingOwnershipLossReason::MarkerMismatch,
                    )
                }
            };

            if purge {
                let (_, warning) =
                    state::purge_state_dir_reporting_staging(state_dir, &saved).unwrap();
                assert_eq!(
                    warning,
                    Some(state::StagingOwnershipLost {
                        dir: journal.dir.clone(),
                        reason: expected_reason,
                    })
                );
                assert!(StackState::load(state_dir).unwrap().is_none());
            } else {
                let warning = state::discard_staged_file_reporting(state_dir, &mut saved).unwrap();
                assert_eq!(
                    warning,
                    Some(state::StagingOwnershipLost {
                        dir: journal.dir.clone(),
                        reason: expected_reason,
                    })
                );
                assert!(
                    StackState::load(state_dir)
                        .unwrap()
                        .unwrap()
                        .staging
                        .is_none()
                );
                state::publish_owner_override(state_dir, &mut saved, "services: {}\n").unwrap();
                assert!(
                    StackState::load(state_dir)
                        .unwrap()
                        .unwrap()
                        .staging
                        .is_none()
                );
            }

            assert_eq!(
                model::fs::read_bounded(&check_path, 1024).unwrap(),
                b"foreign recycled-inode bytes"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn owned_files_preserves_foreign_directory_or_symlink_at_staging_path() {
    #[derive(Clone, Copy)]
    enum Tamper {
        Missing,
        ForeignDirNoMarker,
        ForeignDirWrongMarker,
        SymlinkToDirWithMatchingMarker,
        SymlinkMarkerInsideDir,
        UnexpectedSymlinkEntryInsideDir,
        ReplacedMarkerWithMatchingNonce,
        ReplacedStagedFile,
        MissingStagedFile,
        ExtraRegularFile,
    }

    for purge in [false, true] {
        for tamper in [
            Tamper::Missing,
            Tamper::ForeignDirNoMarker,
            Tamper::ForeignDirWrongMarker,
            Tamper::SymlinkToDirWithMatchingMarker,
            Tamper::SymlinkMarkerInsideDir,
            Tamper::UnexpectedSymlinkEntryInsideDir,
            Tamper::ReplacedMarkerWithMatchingNonce,
            Tamper::ReplacedStagedFile,
            Tamper::MissingStagedFile,
            Tamper::ExtraRegularFile,
        ] {
            let tmp = TempDir::new().unwrap();
            let state_dir = tmp.path().join("state");
            let outside_dir = tmp.path().join("outside");
            fs::create_dir_all(&state_dir).unwrap();
            fs::create_dir_all(&outside_dir).unwrap();
            let outside_keep = outside_dir.join("keep.txt");
            model::fs::atomic_write(&outside_keep, b"outside precious bytes", None).unwrap();

            let mut stack = staging_test_stack();
            let _staged = state::stage_owned_file(
                &state_dir,
                &mut stack,
                &state_dir.join(OWNER_OVERRIDE_FILE_NAME),
                b"bootstrap staged bytes",
                state::ENV_FILE_MODE,
            )
            .unwrap();
            let mut saved = StackState::load(&state_dir).unwrap().unwrap();
            let journal = saved.staging.clone().unwrap();
            let staging_dir = state_dir.join(&journal.dir);
            let marker_path = staging_dir.join(".gamja-staging-marker");

            let (expected_reason, protected_file) = match tamper {
                Tamper::Missing => {
                    fs::remove_dir_all(&staging_dir).unwrap();
                    (
                        state::StagingOwnershipLossReason::Missing,
                        outside_keep.clone(),
                    )
                }
                Tamper::ForeignDirNoMarker => {
                    fs::remove_dir_all(&staging_dir).unwrap();
                    fs::create_dir(&staging_dir).unwrap();
                    let keep = staging_dir.join("user.txt");
                    model::fs::atomic_write(&keep, b"foreign dir contents", None).unwrap();
                    (
                        state::StagingOwnershipLossReason::MarkerMissingOrUnreadable,
                        keep,
                    )
                }
                Tamper::ForeignDirWrongMarker => {
                    fs::remove_dir_all(&staging_dir).unwrap();
                    fs::create_dir(&staging_dir).unwrap();
                    model::fs::atomic_write(
                        &marker_path,
                        b"00000000000000000000000000000000",
                        None,
                    )
                    .unwrap();
                    let keep = staging_dir.join("user.txt");
                    model::fs::atomic_write(&keep, b"wrong marker contents", None).unwrap();
                    (state::StagingOwnershipLossReason::MarkerMismatch, keep)
                }
                Tamper::SymlinkToDirWithMatchingMarker => {
                    fs::remove_dir_all(&staging_dir).unwrap();
                    // Even if the symlink target contains a matching marker, O_NOFOLLOW must refuse it.
                    model::fs::atomic_write(
                        &outside_dir.join(".gamja-staging-marker"),
                        journal.nonce.as_bytes(),
                        None,
                    )
                    .unwrap();
                    std::os::unix::fs::symlink(&outside_dir, &staging_dir).unwrap();
                    (
                        state::StagingOwnershipLossReason::NotDirectoryOrSymlink,
                        outside_keep.clone(),
                    )
                }
                Tamper::SymlinkMarkerInsideDir => {
                    fs::remove_file(&marker_path).unwrap();
                    let fake_marker = outside_dir.join("fake-marker");
                    model::fs::atomic_write(&fake_marker, journal.nonce.as_bytes(), None).unwrap();
                    std::os::unix::fs::symlink(&fake_marker, &marker_path).unwrap();
                    (
                        state::StagingOwnershipLossReason::MarkerMissingOrUnreadable,
                        staging_dir.join("staged"),
                    )
                }
                Tamper::UnexpectedSymlinkEntryInsideDir => {
                    let keep = staging_dir.join("escape");
                    std::os::unix::fs::symlink(&outside_keep, &keep).unwrap();
                    (state::StagingOwnershipLossReason::UnexpectedEntry, keep)
                }
                Tamper::ReplacedMarkerWithMatchingNonce => {
                    fs::rename(&marker_path, outside_dir.join("original-marker")).unwrap();
                    model::fs::atomic_write(&marker_path, journal.nonce.as_bytes(), None).unwrap();
                    (
                        state::StagingOwnershipLossReason::MarkerMismatch,
                        marker_path.clone(),
                    )
                }
                Tamper::ReplacedStagedFile | Tamper::MissingStagedFile => {
                    let staged = staging_dir.join("staged");
                    // Keep the original inode allocated so the replacement has a distinct identity.
                    fs::rename(&staged, outside_dir.join("original-staged")).unwrap();
                    let keep = if matches!(tamper, Tamper::ReplacedStagedFile) {
                        model::fs::atomic_write(&staged, b"replacement staged bytes", None)
                            .unwrap();
                        staged
                    } else {
                        marker_path.clone()
                    };
                    (
                        state::StagingOwnershipLossReason::StagedEntryMissingOrReplaced,
                        keep,
                    )
                }
                Tamper::ExtraRegularFile => {
                    let keep = staging_dir.join("unrelated.txt");
                    model::fs::atomic_write(&keep, b"unrelated staging bytes", None).unwrap();
                    (state::StagingOwnershipLossReason::UnexpectedEntry, keep)
                }
            };

            let warning = if purge {
                let (_, warning) =
                    state::purge_state_dir_reporting_staging(&state_dir, &saved).unwrap();
                assert!(StackState::load(&state_dir).unwrap().is_none());
                warning
            } else {
                let warning = state::discard_staged_file_reporting(&state_dir, &mut saved).unwrap();
                assert!(
                    StackState::load(&state_dir)
                        .unwrap()
                        .unwrap()
                        .staging
                        .is_none()
                );
                warning
            };
            assert_eq!(
                warning,
                Some(state::StagingOwnershipLost {
                    dir: journal.dir.clone(),
                    reason: expected_reason,
                })
            );
            assert!(
                protected_file.exists(),
                "protected file `{}` must remain untouched on ownership loss",
                protected_file.display()
            );
            assert_eq!(
                model::fs::read_bounded(&outside_keep, 1024).unwrap(),
                b"outside precious bytes"
            );
            if matches!(tamper, Tamper::SymlinkToDirWithMatchingMarker) {
                assert!(
                    fs::symlink_metadata(&staging_dir)
                        .unwrap()
                        .file_type()
                        .is_symlink()
                );
            }
            match tamper {
                Tamper::ReplacedStagedFile => {
                    assert_eq!(
                        model::fs::read_bounded(&protected_file, 1024).unwrap(),
                        b"replacement staged bytes"
                    );
                    assert!(marker_path.is_file());
                }
                Tamper::ExtraRegularFile => {
                    assert_eq!(
                        model::fs::read_bounded(&protected_file, 1024).unwrap(),
                        b"unrelated staging bytes"
                    );
                    assert!(staging_dir.is_dir());
                    assert!(!staging_dir.join("staged").exists());
                    assert!(!marker_path.exists());
                }
                _ => {}
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn owned_files_preserves_directory_swapped_before_removal() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path();
    let mut stack = staging_test_stack();
    let staged = state::stage_owned_file(
        state_dir,
        &mut stack,
        &state_dir.join(OWNER_OVERRIDE_FILE_NAME),
        b"bootstrap staged bytes",
        state::ENV_FILE_MODE,
    )
    .unwrap();
    let staging_dir = staged.parent().unwrap();
    let moved = state_dir.join("moved-staging");
    let mut saved = StackState::load(state_dir).unwrap().unwrap();
    let dir = saved.staging.as_ref().unwrap().dir.clone();

    let warning = saved
        .discard_staging_before_remove(state_dir, || {
            assert!(fs::read_dir(staging_dir)?.next().is_none());
            fs::rename(staging_dir, &moved)?;
            fs::create_dir(staging_dir)?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        warning,
        Some(state::StagingOwnershipLost {
            dir,
            reason: state::StagingOwnershipLossReason::DirectoryReplaced,
        })
    );
    assert!(moved.is_dir());
    assert!(staging_dir.is_dir());
    assert!(fs::read_dir(staging_dir).unwrap().next().is_none());
}

#[cfg(unix)]
#[test]
fn owned_files_normal_cleanup_removes_staging_directory_without_warning() {
    for purge in [false, true] {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path();
        let mut stack = staging_test_stack();
        let staged = state::stage_owned_file(
            state_dir,
            &mut stack,
            &state_dir.join(OWNER_OVERRIDE_FILE_NAME),
            b"bootstrap staged bytes",
            state::ENV_FILE_MODE,
        )
        .unwrap();
        let mut saved = StackState::load(state_dir).unwrap().unwrap();
        let warning = if purge {
            let (removed, warning) =
                state::purge_state_dir_reporting_staging(state_dir, &saved).unwrap();
            assert!(removed);
            warning
        } else {
            state::discard_staged_file_reporting(state_dir, &mut saved).unwrap()
        };
        assert_eq!(warning, None);
        assert!(!staged.parent().unwrap().exists());
    }
}

#[cfg(unix)]
#[test]
fn owned_files_published_tls_recovers_through_retry_down_and_fresh_up() {
    for phase in [
        StagedWritePhase::RenameSynced,
        StagedWritePhase::BeforeCleanup,
    ] {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let root = state_dir.join("secrets/direct-tls");
        let target = root.join("tls.key");
        let workloads = enabled_workloads(StackProfile::Direct, &[]);
        let node_ids: BTreeMap<_, _> = workloads
            .iter()
            .map(|workload| (workload.service.to_owned(), workload.node_id.to_owned()))
            .collect();
        let mut args = default_up_args(&state_dir, &repo_docker_dir());
        args.profile = Some(StackProfile::Direct);
        let mut stack = StackState {
            profile: StackProfile::Direct,
            compose_dir: repo_docker_dir(),
            project: args.project.clone().unwrap(),
            node_ids: node_ids.clone(),
            ..staging_test_stack()
        };
        let mut staging_dir = None;
        let interrupted = direct_tls::reconcile_direct_tls_with_hooks(
            &state_dir,
            &mut stack,
            &EnvFile::default(),
            &workloads,
            &node_ids,
            &mut |_| Ok(()),
            &mut |actual_phase, staged, destination| {
                if actual_phase == phase && destination == target {
                    assert!(!staged.exists());
                    staging_dir = staged.parent().map(Path::to_owned);
                    return Err(Error::backend_message("interrupted after TLS rename"));
                }
                Ok(())
            },
        );
        assert!(
            interrupted
                .unwrap_err()
                .to_string()
                .contains("interrupted after TLS rename")
        );
        let staging_dir = staging_dir.unwrap();
        let persisted = StackState::load(&state_dir).unwrap().unwrap();
        assert_eq!(
            state_dir.join(&persisted.staging.as_ref().unwrap().dir),
            staging_dir
        );
        let triplet = ["ca.crt", "tls.crt", "tls.key"].map(|name| root.join(name));
        let snapshot = || {
            triplet
                .clone()
                .map(|path| model::fs::read_bounded(&path, 16 * 1024).unwrap())
        };
        let published = snapshot();
        let runner = FakeComposeRunner::new();

        if phase == StagedWritePhase::BeforeCleanup {
            // Purge must leave TLS and its journal intact if cleanup encounters a foreign entry.
            let foreign = staging_dir.join("foreign");
            model::fs::atomic_write(&foreign, b"keep", None).unwrap();
            let error = execute_down(&runner, &purge_args(&args)).unwrap_err();
            assert!(error.to_string().contains("unrelated entry"));
            assert_eq!(snapshot(), published);
            assert_eq!(
                StackState::load(&state_dir).unwrap().unwrap().staging,
                persisted.staging
            );
            assert_eq!(model::fs::read_bounded(&foreign, 16).unwrap(), b"keep");
            fs::remove_file(foreign).unwrap();
        }

        assert_eq!(execute_up(&runner, &args).unwrap().profile, "direct");
        assert_eq!(snapshot(), published);
        assert!(!staging_dir.exists());
        let recovered = StackState::load(&state_dir).unwrap().unwrap();
        assert!(recovered.staging.is_none());
        assert!(recovered.pending_direct_tls_files.is_empty());
        let down = DownArgs {
            purge: false,
            volumes: false,
            ..purge_args(&args)
        };
        execute_down(&runner, &down).unwrap();
        assert_eq!(snapshot(), published);
        execute_down(&runner, &purge_args(&args)).unwrap();
        assert!(!root.exists());
        assert_eq!(execute_up(&runner, &args).unwrap().profile, "direct");
        assert!(triplet.iter().all(|path| path.is_file()));
    }
}

#[cfg(unix)]
#[test]
fn owned_files_interrupted_write_retry_cleans_only_own_entries() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path();
    let unrelated_file = state_dir.join("user-notes.txt");
    model::fs::atomic_write(&unrelated_file, b"keep user file", None).unwrap();
    let unrelated_stage_dir = state_dir.join(".gamja-stage-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    fs::create_dir(&unrelated_stage_dir).unwrap();
    let unrelated_stage_file = unrelated_stage_dir.join("keep.txt");
    model::fs::atomic_write(&unrelated_stage_file, b"keep foreign stage dir", None).unwrap();

    let target = state_dir.join(OWNER_OVERRIDE_FILE_NAME);
    let mut stack = staging_test_stack();
    let interrupted = state::stage_owned_file_with_hooks(
        state_dir,
        &mut stack,
        &target,
        state::ENV_FILE_MODE,
        |_| Ok(()),
        |file| {
            // Journal must already be persisted before any staged bytes are written.
            let persisted = StackState::load(state_dir).unwrap().unwrap();
            let journal = persisted
                .staging
                .as_ref()
                .expect("journal recorded before write");
            let dir = state_dir.join(&journal.dir);
            assert_eq!(
                fs::symlink_metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                model::fs::read_bounded(&dir.join(".gamja-staging-marker"), 128).unwrap(),
                journal.nonce.as_bytes()
            );
            file.write_all(b"half-written")?;
            Err(Error::backend_message("interrupted mid-write"))
        },
    );
    assert!(interrupted.is_err());

    let mut retry_stack = StackState::load(state_dir).unwrap().unwrap();
    let interrupted_dir = state_dir.join(&retry_stack.staging.as_ref().unwrap().dir);
    assert!(interrupted_dir.join("staged").is_file());

    // Retry completes publication and cleans up ONLY its own interrupted staging directory.
    let published =
        state::publish_owner_override(state_dir, &mut retry_stack, "services: {}\n").unwrap();
    assert_eq!(published, target);
    assert_eq!(
        model::fs::read_bounded(&published, 1024).unwrap(),
        b"services: {}\n"
    );
    assert!(!interrupted_dir.exists());
    assert!(
        StackState::load(state_dir)
            .unwrap()
            .unwrap()
            .staging
            .is_none()
    );
    assert_eq!(
        model::fs::read_bounded(&unrelated_file, 1024).unwrap(),
        b"keep user file"
    );
    assert_eq!(
        model::fs::read_bounded(&unrelated_stage_file, 1024).unwrap(),
        b"keep foreign stage dir"
    );
}

fn staging_test_stack() -> StackState {
    StackState {
        owner_id: "0123456789abcdef0123456789abcdef".to_owned(),
        profile: StackProfile::Default,
        with: Vec::new(),
        compose_dir: repo_docker_dir(),
        project: "staging-identity-test".to_owned(),
        owned_files: BTreeSet::new(),
        pending_direct_tls_files: BTreeSet::new(),
        node_ids: BTreeMap::new(),
        pending_owner_override_sha256: None,
        staging: None,
    }
}

#[test]
fn round4_finding5_staged_direct_tls_recovers_through_retry_purge_and_fresh_up() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("direct-state");
    // Model a separate secrets mount by checking the paths before each rename.
    let mount = state_dir.join("secrets");
    fs::create_dir_all(&mount).unwrap();
    let check_same_device_staging = |source: &Path, target: &Path| {
        if source.starts_with(&mount) != target.starts_with(&mount) {
            return Err(std::io::Error::from(std::io::ErrorKind::CrossesDevices).into());
        }
        assert_eq!(source.parent().and_then(Path::parent), target.parent());
        Ok(())
    };

    let workloads = enabled_workloads(StackProfile::Direct, &[]);
    let effective_ids: BTreeMap<String, String> = workloads
        .iter()
        .map(|w| (w.service.to_owned(), w.node_id.to_owned()))
        .collect();
    let env_file = EnvFile::default();
    let mut stack = StackState {
        owner_id: "fedcba9876543210fedcba9876543210".to_owned(),
        profile: StackProfile::Direct,
        with: Vec::new(),
        compose_dir: repo_docker_dir(),
        project: "direct-staged-recovery".to_owned(),
        owned_files: BTreeSet::new(),
        pending_direct_tls_files: BTreeSet::new(),
        node_ids: effective_ids.clone(),
        pending_owner_override_sha256: None,
        staging: None,
    };

    // Interrupt right after staging `tls.key` and BEFORE renaming it into `secrets/direct-tls/`.
    let mut staged_seen = None;
    let interrupted = direct_tls::reconcile_direct_tls_with_hooks(
        &state_dir,
        &mut stack,
        &env_file,
        &workloads,
        &effective_ids,
        &mut |_| Ok(()),
        &mut |phase, staged, target| {
            if phase != StagedWritePhase::BeforeRename {
                return Ok(());
            }
            if target.file_name().and_then(|n| n.to_str()) == Some("tls.key") {
                staged_seen = Some(staged.to_path_buf());
                return Err(Error::backend_message("simulated kill before leaf rename"));
            }
            check_same_device_staging(staged, target)
        },
    );
    assert!(interrupted.is_err());
    let staged_path = staged_seen.expect("expected staged file before rename");
    let staging_dir = staged_path.parent().unwrap();
    assert!(
        staged_path.is_file(),
        "interrupted staged file should remain inside its exclusive staging dir"
    );
    assert_eq!(staging_dir.parent().unwrap(), mount.join("direct-tls"));

    // Retry completes all leaves and cleans up the recorded staging directory.
    let mut retry_stack = StackState::load(&state_dir).unwrap().unwrap();
    assert_eq!(
        state_dir.join(&retry_stack.staging.as_ref().unwrap().dir),
        staging_dir
    );
    direct_tls::reconcile_direct_tls_with_hooks(
        &state_dir,
        &mut retry_stack,
        &env_file,
        &workloads,
        &effective_ids,
        &mut |_| Ok(()),
        &mut |phase, staged, target| {
            if phase == StagedWritePhase::BeforeRename {
                check_same_device_staging(staged, target)?;
            }
            Ok(())
        },
    )
    .unwrap();
    assert!(!staged_path.exists());
    assert!(!staging_dir.exists());
    assert!(
        StackState::load(&state_dir)
            .unwrap()
            .unwrap()
            .staging
            .is_none()
    );

    // Purge removes all bootstrap-owned TLS files, leaving `secrets/direct-tls` completely absent.
    state::purge_state_dir(&state_dir, &retry_stack).unwrap();
    assert!(!state_dir.join("secrets/direct-tls").exists());
    assert!(!state_dir.join("secrets").exists());

    // Fresh `gamja up --profile direct` on the same state directory succeeds cleanly.
    let runner = FakeComposeRunner::new();
    let mut fresh_args = default_up_args(&state_dir, &repo_docker_dir());
    fresh_args.profile = Some(StackProfile::Direct);
    let summary = execute_up(&runner, &fresh_args).unwrap();
    assert_eq!(summary.profile, "direct");
    assert!(state_dir.join("secrets/direct-tls/ca.crt").is_file());
}

#[test]
fn round4_finding6_preserves_recorded_node_ids_across_restarts_and_new_with() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    model::fs::atomic_write(
        &state_dir.join(".env"),
        b"GAMJA_AGENT_NODE_ID=pinned-agent-01\n",
        None,
    )
    .unwrap();

    let runner = FakeComposeRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());
    let first = execute_up(&runner, &args).unwrap();
    let saved = StackState::load(&state_dir).unwrap().unwrap();
    assert_eq!(
        saved.node_ids.get("gamja-agent").map(String::as_str),
        Some("pinned-agent-01")
    );

    // Mutate `.env` so `GAMJA_AGENT_NODE_ID` would evaluate differently, stop `gamja-agent`, and
    // add a new optional service `--with gw-table`.
    model::fs::atomic_write(
        &state_dir.join(".env"),
        b"GAMJA_AGENT_NODE_ID=drifted-agent-99\nGAMJA_GW_TABLE_NODE_ID=fresh-table-02\n",
        None,
    )
    .unwrap();
    {
        let mut st = runner.state.lock();
        if let Some(proj) = st.projects.get_mut(&first.project)
            && let Some(agent) = proj.containers.get_mut("gamja-agent")
        {
            agent.status.state = "exited".to_owned();
            agent.status.health = "none".to_owned();
        }
    }
    runner.clear_call_logs();

    let mut second_args = default_up_args(&state_dir, &repo_docker_dir());
    second_args.with = vec![OptionalService::Table];
    let second = execute_up(&runner, &second_args).unwrap();
    assert_eq!(
        second.tokens_issued_count, 1,
        "only the newly added gw-table workload should require a join token"
    );
    let st = runner.state.lock();
    assert!(
        !st.issue_calls
            .iter()
            .any(|(role, _, _, _)| *role == PeerRole::Agent),
        "gamja-agent must not re-enroll when its recorded identity is preserved: {:?}",
        st.issue_calls
    );
    assert!(
        st.issue_calls
            .iter()
            .any(|(role, id, _, _)| *role == PeerRole::GatewayTable && id == "fresh-table-02"),
        "new workload gw-table must be resolved via Compose: {:?}",
        st.issue_calls
    );
    drop(st);

    let saved2 = StackState::load(&state_dir).unwrap().unwrap();
    assert_eq!(
        saved2.node_ids.get("gamja-agent").map(String::as_str),
        Some("pinned-agent-01")
    );
    assert_eq!(
        saved2
            .node_ids
            .get(OptionalService::Table.service_spec().service)
            .map(String::as_str),
        Some("fresh-table-02")
    );
}

#[test]
fn round2_finding9_compose_compatible_dotenv_quotes_and_interpolation() {
    let env_raw = concat!(
        "CUSTOM_PREFIX=dev\n",
        "export GAMJA_AGENT_NODE_ID=\"${CUSTOM_PREFIX}-agent-01\" # inline comment\n",
        "GAMJA_GW_S3_NODE_ID='s3-literal-02'\n",
        "SINGLE_NO_INTERP='${CUSTOM_PREFIX}'\n",
        "UNQUOTED_COMMENT=bare-val # trailing comment\n",
    );
    let env = EnvFile::parse(env_raw);
    let resolved = env.resolve_all().unwrap();
    assert_eq!(
        resolved.get("GAMJA_AGENT_NODE_ID").map(String::as_str),
        Some("dev-agent-01")
    );
    assert_eq!(
        resolved.get("GAMJA_GW_S3_NODE_ID").map(String::as_str),
        Some("s3-literal-02")
    );
    assert_eq!(
        resolved.get("SINGLE_NO_INTERP").map(String::as_str),
        Some("${CUSTOM_PREFIX}")
    );
    assert_eq!(
        resolved.get("UNQUOTED_COMMENT").map(String::as_str),
        Some("bare-val")
    );

    // Unterminated quote must fail closed.
    let bad_env = EnvFile::parse("GAMJA_AGENT_NODE_ID=\"unterminated\n");
    assert!(bad_env.resolve_all().is_err());

    // End-to-end `execute_up` with quoted & interpolated `GAMJA_AGENT_NODE_ID` issues the join
    // token for the exact resolved node ID (no quotes, interpolation expanded).
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    model::fs::atomic_write(
        &state_dir.join(".env"),
        b"NODE_PREFIX=stage\nGAMJA_AGENT_NODE_ID=\"${NODE_PREFIX}-agent-99\"\nGAMJA_GW_S3_NODE_ID='custom-s3-77'\n",
        None,
    )
    .unwrap();

    let runner = FakeComposeRunner::new();
    let args = default_up_args(&state_dir, &repo_docker_dir());
    execute_up(&runner, &args).unwrap();

    let st = runner.state.lock();
    assert!(
        st.issue_calls
            .iter()
            .any(|(role, id, _, _)| *role == PeerRole::Agent && id == "stage-agent-99"),
        "expected Agent join token for interpolated node_id `stage-agent-99`, got {:?}",
        st.issue_calls
    );
    assert!(
        st.issue_calls
            .iter()
            .any(|(role, id, _, _)| *role == PeerRole::GatewayS3 && id == "custom-s3-77"),
        "expected GatewayS3 join token for single-quoted node_id `custom-s3-77`, got {:?}",
        st.issue_calls
    );
}

#[test]
fn up_stages_agents_and_credential_authorities_before_stateless_gateways() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let runner = FakeComposeRunner::new();
    let mut args = default_up_args(&state_dir, &repo_docker_dir());
    args.with = vec![
        OptionalService::IdVault,
        OptionalService::Function,
        OptionalService::Rdb,
    ];

    let summary = execute_up(&runner, &args).unwrap();
    assert!(summary.all_healthy);
    let st = runner.state.lock();
    assert_eq!(
        st.up_calls,
        vec![
            vec!["gamja-controller"],
            vec!["gamja-agent"],
            vec!["gamja-console-user", "gamja-console-admin", "gamja-id"],
            vec![
                "gamja-gw-s3",
                "gamja-edge-data",
                "gamja-edge-control",
                "gamja-gw-function",
                "gamja-gw-rdb",
            ],
        ]
    );
}

#[test]
fn compose_defines_distinct_join_token_keys_for_all_enrollable_workloads() {
    let compose_dir = repo_docker_dir();
    for profile in [
        StackProfile::Default,
        StackProfile::Ha,
        StackProfile::Autopilot,
    ] {
        let keys = resolve_service_token_env_keys(&compose_dir, profile).unwrap();
        let mut used_keys = BTreeSet::new();
        for workload in enabled_workloads(profile, OptionalService::ALL) {
            let key = keys.get(workload.service).unwrap_or_else(|| {
                panic!(
                    "{profile:?} service {} is missing a join-token key",
                    workload.service
                )
            });
            assert!(
                key.starts_with("GAMJA_") && key.ends_with("_JOIN_TOKEN"),
                "{profile:?} service {} uses unexpected join-token key {key}",
                workload.service
            );
            assert!(
                used_keys.insert(key),
                "{profile:?} repeats join-token key {key}"
            );
        }
    }
}

#[test]
fn stack_state_requires_collections_survives_empty_and_fails_before_purge_when_malformed() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let empty_state = StackState {
        owner_id: "0123456789abcdef0123456789abcdef".into(),
        profile: StackProfile::Default,
        with: Vec::new(),
        compose_dir: repo_docker_dir(),
        project: "gamja-empty-test".into(),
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
    empty_state.save(&state_dir).unwrap();
    let raw = model::fs::read_text(&state_dir.join(state::STATE_FILE_NAME), 64 * 1024).unwrap();
    let parsed_json: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(parsed_json.get("pending_direct_tls_files").is_none());
    assert_eq!(
        StackState::load(&state_dir).unwrap(),
        Some(empty_state.clone())
    );

    let env_path = state_dir.join(state::ENV_FILE_NAME);
    model::fs::atomic_write(&env_path, b"GAMJA_PUBLIC_HOST=localhost\n", None).unwrap();
    let runner = FakeComposeRunner::new();
    for missing in ["with", "owned_files"] {
        let mut malformed = serde_json::to_value(&empty_state).unwrap();
        malformed.as_object_mut().unwrap().remove(missing);
        model::fs::atomic_write(
            &state_dir.join(state::STATE_FILE_NAME),
            serde_json::to_string_pretty(&malformed).unwrap().as_bytes(),
            None,
        )
        .unwrap();
        assert!(StackState::load(&state_dir).is_err(), "missing {missing}");
        let err = execute_down(
            &runner,
            &DownArgs {
                state_dir: Some(state_dir.clone()),
                compose_dir: None,
                project: None,
                profile: None,
                volumes: true,
                purge: true,
            },
        )
        .unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)), "{err:?}");
        assert!(
            env_path.is_file(),
            "purge must not run when {missing} is missing"
        );
        assert!(state_dir.join(state::STATE_FILE_NAME).is_file());
        assert!(runner.state.lock().down_calls.is_empty());
    }

    let default_endpoints = state::derive_endpoints(
        &EnvFile::default(),
        &state_dir.join("secrets/admin-password"),
    );
    assert_eq!(
        default_endpoints.admin_console_url,
        "https://admin.localhost:8445/console/"
    );
    let mut override_env = EnvFile::default();
    override_env.set(model::env::EDGE_CONTROL_HTTPS_PORT, "18445");
    let custom_endpoints =
        state::derive_endpoints(&override_env, &state_dir.join("secrets/admin-password"));
    assert_eq!(
        custom_endpoints.admin_console_url,
        "https://admin.localhost:18445/console/"
    );
}
