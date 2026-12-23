//! Docker Engine and Compose v2 command adapter for `gamja up` / `gamja down` / `gamja status`.
//!
//! All subprocess stdout/stderr is captured (never inherited) and scrubbed via
//! [`super::state::redact_sensitive_output`] before surfacing any error so join tokens and
//! private key material can never leak to stdout, stderr, or logs.

mod docker;

use super::{
    bootstrap::PkiVerification,
    spec::{InitTargetKind, OptionalService, ServiceSpec, StackProfile},
    state::redact_sensitive_output,
};
use contracts::controller::{IssuedJoinToken, PeerRole};
pub use docker::DockerComposeRunner;
use model::{Error, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::{
    collections::BTreeMap,
    env,
    ffi::OsStr,
    fs::File,
    path::PathBuf,
    process::{Command, Output},
    sync::Arc,
};
use zeroize::Zeroizing;

pub(crate) const DEFAULT_CLI_IMAGE: &str = "gamja-cli:local";
/// Docker label binding containers and named volumes to a specific bootstrap `StackState::owner_id`.
pub(crate) const BOOTSTRAP_OWNER_LABEL: &str = "io.gamja.bootstrap.owner";

/// Resolved Compose invocation parameters shared across runner calls. Paths are absolute
/// because Docker runs from the caller's directory.
#[derive(Clone, Debug)]
pub struct ComposeContext {
    pub compose_dir: PathBuf,
    pub env_file: PathBuf,
    pub project: String,
    pub profile: StackProfile,
    pub with: Vec<OptionalService>,
    pub cli_image: String,
    pub owner_override_file: Option<PathBuf>,
    pub(crate) project_lock: Option<Arc<File>>,
}

/// Docker named volume belonging to a Compose project along with its bootstrap ownership label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectVolume {
    pub logical: String,
    pub docker_name: String,
    pub owner_id: Option<String>,
}

/// Docker container belonging to a Compose project along with its bootstrap ownership label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectContainer {
    pub name: String,
    pub service: String,
    pub owner_id: Option<String>,
}

/// Inspected initialization state of a Docker named volume owned by a Compose project, and the
/// bounded non-secret JSON that `--internal-probe storage|controller` prints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VolumeInitState {
    Empty,
    EmptyStorageStub,
    Initialized {
        #[serde(rename = "ca_pin_hex", default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        #[serde(serialize_with = "encode_ca_pin", deserialize_with = "decode_ca_pin")]
        ca_pin: Option<[u8; 32]>,
    },
    PartialOrCorrupt {
        detail: String,
    },
}

fn encode_ca_pin<S: Serializer>(
    pin: &Option<[u8; 32]>,
    out: S,
) -> std::result::Result<S::Ok, S::Error> {
    pin.map(|pin| model::hex::encode(&pin)).serialize(out)
}

fn decode_ca_pin<'de, D: Deserializer<'de>>(
    raw: D,
) -> std::result::Result<Option<[u8; 32]>, D::Error> {
    Option::<String>::deserialize(raw)?
        .map(|hex| model::hex::decode_array(&hex, "invalid ca_pin_hex"))
        .transpose()
        .map_err(de::Error::custom)
}

/// Container status parsed from `docker compose ps --all --format json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ContainerStatus {
    pub service: String,
    pub state: String,
    pub health: String,
    pub status: String,
}

impl ContainerStatus {
    pub fn is_running_healthy(&self) -> bool {
        self.state.eq_ignore_ascii_case("running") && self.health.eq_ignore_ascii_case("healthy")
    }
}

/// Parameters for issuing a single-use join token via `gamja-controller join-token issue`.
#[derive(Clone, Copy, Debug)]
pub struct JoinTokenIssueParams<'a> {
    pub controller_service: &'a str,
    pub seeds: &'a str,
    pub pki_dir: &'a str,
    pub role: PeerRole,
    pub node_id: &'a str,
    pub ttl_secs: u64,
    pub max_uses: u32,
}

/// Dependency-inverted Compose execution port.
pub trait ComposeRunner {
    fn check_docker(&self) -> Result<()>;
    fn lock_project(&self, project: &str) -> Result<File>;
    fn resolve_node_ids(
        &self,
        ctx: &ComposeContext,
        workloads: &[ServiceSpec],
    ) -> Result<BTreeMap<String, String>>;
    fn list_project_volumes(&self, project: &str) -> Result<Vec<ProjectVolume>>;
    fn list_project_containers(&self, project: &str) -> Result<Vec<ProjectContainer>>;
    fn inspect_volume_init(
        &self,
        ctx: &ComposeContext,
        docker_volume: &str,
        kind: InitTargetKind,
    ) -> Result<VolumeInitState>;
    fn remove_empty_storage_stub(&self, ctx: &ComposeContext, docker_volume: &str) -> Result<()>;
    fn read_controller_ca_pem(
        &self,
        ctx: &ComposeContext,
        controller_service: &str,
        pki_dir: &str,
    ) -> Result<Vec<u8>>;
    fn verify_workload_pki(
        &self,
        ctx: &ComposeContext,
        docker_volume: &str,
        expected_ca_pin: &[u8; 32],
        expected_role: PeerRole,
        expected_node_id: &str,
    ) -> Result<PkiVerification>;
    fn compose_ps(&self, ctx: &ComposeContext) -> Result<Vec<ContainerStatus>>;
    fn compose_run_init(&self, ctx: &ComposeContext, init_service: &str) -> Result<()>;
    fn compose_up_wait(
        &self,
        ctx: &ComposeContext,
        services: &[&str],
        timeout_secs: u64,
    ) -> Result<()>;
    fn exec_join_token_issue(
        &self,
        ctx: &ComposeContext,
        params: &JoinTokenIssueParams<'_>,
    ) -> Result<Zeroizing<String>>;
    fn compose_down(
        &self,
        ctx: &ComposeContext,
        all_profiles: &[&str],
        volumes: bool,
    ) -> Result<()>;
}

pub(crate) fn is_stripped_docker_env_key(key: &str) -> bool {
    key.starts_with("GAMJA_") || key.starts_with("COMPOSE_")
}

pub(crate) fn sanitize_docker_env(cmd: &mut Command) {
    sanitize_docker_env_keys(cmd, env::vars_os().map(|(k, _)| k));
}

pub(crate) fn sanitize_docker_env_keys<I, K>(cmd: &mut Command, keys: I)
where
    I: IntoIterator<Item = K>,
    K: AsRef<OsStr>,
{
    for key in keys {
        let key_ref = key.as_ref();
        if let Some(name) = key_ref.to_str()
            && is_stripped_docker_env_key(name)
        {
            cmd.env_remove(key_ref);
        }
    }
}

pub(crate) fn parse_compose_node_ids(
    raw: Zeroizing<Vec<u8>>,
    workloads: &[ServiceSpec],
) -> Result<BTreeMap<String, String>> {
    #[derive(serde::Deserialize)]
    struct Project {
        services: BTreeMap<String, Service>,
    }
    #[derive(serde::Deserialize)]
    struct Service {
        environment: Option<Identity>,
    }
    #[derive(serde::Deserialize)]
    struct Identity {
        #[serde(rename = "GAMJA_NODE_ID")]
        node_id: Option<String>,
    }

    let project: Project = serde_json::from_slice(&raw)
        .map_err(|_| Error::backend_message("invalid JSON from docker compose config"))?;
    workloads
        .iter()
        .map(|workload| {
            let node_id = project
                .services
                .get(workload.service)
                .and_then(|service| service.environment.as_ref())
                .and_then(|env| env.node_id.as_ref())
                .filter(|id| pki::validate_node_id(id).is_ok())
                .ok_or_else(|| {
                    Error::InvalidArgument(
                        format!(
                            "missing or invalid effective GAMJA_NODE_ID for service `{}`",
                            workload.service
                        )
                        .into(),
                    )
                })?;
            Ok((workload.service.to_owned(), node_id.to_string()))
        })
        .collect()
}

pub fn parse_issued_join_token(raw: &str) -> Result<Zeroizing<String>> {
    let issued: IssuedJoinToken = serde_json::from_str(raw).map_err(|err| {
        Error::backend_message(format!(
            "invalid JSON from gamja-controller join-token issue: {}",
            redact_sensitive_output(&err.to_string())
        ))
    })?;
    let token = Zeroizing::new(issued.token);
    pki::JoinToken::parse(&token).map_err(|_| {
        Error::backend_message("controller returned malformed join token".to_owned())
    })?;
    Ok(token)
}

pub fn parse_compose_ps_json(raw: &str) -> Result<Vec<ContainerStatus>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let values: Vec<serde_json::Value> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|err| {
            Error::backend_message(format!("invalid docker compose ps JSON array: {err}"))
        })?
    } else {
        trimmed
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| {
                serde_json::from_str(line).map_err(|err| {
                    Error::backend_message(format!("invalid docker compose ps NDJSON line: {err}"))
                })
            })
            .collect::<Result<Vec<_>>>()?
    };

    let json_str = |val: &serde_json::Value, key: &str| {
        val.get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned()
    };
    Ok(values
        .into_iter()
        .filter_map(|item| {
            let service = json_str(&item, "Service");
            (!service.is_empty()).then(|| ContainerStatus {
                service,
                state: json_str(&item, "State"),
                health: json_str(&item, "Health"),
                status: json_str(&item, "Status"),
            })
        })
        .collect())
}

fn parse_tab3_lines(raw: &str) -> impl Iterator<Item = (&str, &str, Option<String>)> {
    raw.lines()
        .map(|line| line.trim_end_matches(&['\r', '\n'][..]))
        .filter(|trimmed| !trimmed.trim().is_empty())
        .map(|trimmed| {
            let mut parts = trimmed.split('\t');
            let first = parts.next().unwrap_or_default().trim();
            let second = parts.next().unwrap_or_default().trim();
            let third = parts.next().unwrap_or_default().trim();
            let owner_id = (!third.is_empty() && third != "<no value>").then(|| third.to_owned());
            (first, second, owner_id)
        })
}

pub(crate) fn parse_volume_ls_output(raw: &str) -> Vec<ProjectVolume> {
    parse_tab3_lines(raw)
        .filter(|(_, docker_name, _)| !docker_name.is_empty())
        .map(|(logical, docker_name, owner_id)| ProjectVolume {
            logical: logical.to_owned(),
            docker_name: docker_name.to_owned(),
            owner_id,
        })
        .collect()
}

pub(crate) fn parse_container_ls_output(raw: &str) -> Vec<ProjectContainer> {
    parse_tab3_lines(raw)
        .filter(|(name, _, _)| !name.is_empty())
        .map(|(name, service, owner_id)| ProjectContainer {
            name: name.to_owned(),
            service: service.to_owned(),
            owner_id,
        })
        .collect()
}

pub(crate) fn parse_volume_probe_report(raw: &str) -> Result<VolumeInitState> {
    serde_json::from_str(raw.trim()).map_err(|err| {
        Error::backend_message(format!(
            "invalid volume probe JSON output: {}",
            redact_sensitive_output(&err.to_string())
        ))
    })
}

pub(crate) fn parse_pki_verification_output(raw: &str) -> Result<PkiVerification> {
    serde_json::from_str(raw.trim()).map_err(|err| {
        Error::backend_message(format!(
            "invalid PKI probe JSON output: {}",
            redact_sensitive_output(&err.to_string())
        ))
    })
}

pub(crate) fn is_compose_v2_version(raw: &str) -> bool {
    raw.trim()
        .trim_start_matches('v')
        .split('.')
        .next()
        .and_then(|part| part.parse::<u64>().ok())
        .is_some_and(|v| v >= 2)
}

pub(crate) fn summarize_failure(out: &Output) -> String {
    for bytes in [&out.stderr, &out.stdout] {
        let text = String::from_utf8_lossy(bytes);
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            return redact_sensitive_output(trimmed);
        }
    }
    format!("exit status {}", out.status)
}
