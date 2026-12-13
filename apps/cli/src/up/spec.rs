//! Declarative Compose topology specification for `gamja up` / `gamja down` / `gamja status`.
//!
//! Wraps the canonical `tools/deploy/docker/compose*.yaml` definitions without introducing a
//! second deployment manifest.

use contracts::controller::PeerRole;
use model::{Error, Result};
use serde::{Deserialize, Serialize};

pub(crate) const DEFAULT_PROJECT_NAME: &str = "gamja-msa";
pub(crate) const CONTROLLER_PKI_DIR_IN_CONTAINER: &str = "/var/lib/gamja/controller/pki";
pub(crate) const JOIN_TOKEN_TTL_SECS: u64 = 900;
pub(crate) const JOIN_TOKEN_MAX_USES: u32 = 1;

const SINGLE_CONTROLLER_SEEDS: &str = "https://gamja-controller:7443";
const HA_CONTROLLER_SEEDS: &str = "https://gamja-controller-1:7443,https://gamja-controller-2:7443,https://gamja-controller-3:7443";

/// Supported local Compose deployment profiles matching `tools/deploy/docker/compose*.yaml`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StackProfile {
    #[default]
    Default,
    Ha,
    Direct,
    Autopilot,
}

impl StackProfile {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "default" => Ok(Self::Default),
            "ha" => Ok(Self::Ha),
            "direct" => Ok(Self::Direct),
            "autopilot" => Ok(Self::Autopilot),
            _ => Err(Error::InvalidArgument(
                "invalid --profile (expected default, ha, direct, or autopilot)".into(),
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Ha => "ha",
            Self::Direct => "direct",
            Self::Autopilot => "autopilot",
        }
    }

    pub const fn compose_files(self) -> &'static [&'static str] {
        match self {
            Self::Default => &["compose.yaml"],
            Self::Ha => &["compose.yaml", "compose.ha.yaml"],
            Self::Direct => &["compose.yaml", "compose.direct.yaml"],
            Self::Autopilot => &["compose.yaml", "compose.autopilot.yaml"],
        }
    }

    pub const fn has_controller(self) -> bool {
        !matches!(self, Self::Direct)
    }

    pub const fn controller_services(self) -> &'static [&'static str] {
        match self {
            Self::Default | Self::Autopilot => &["gamja-controller"],
            Self::Ha => &[
                "gamja-controller-1",
                "gamja-controller-2",
                "gamja-controller-3",
            ],
            Self::Direct => &[],
        }
    }

    pub const fn controller_exec_service(self) -> Option<&'static str> {
        match self {
            Self::Default | Self::Autopilot => Some("gamja-controller"),
            Self::Ha => Some("gamja-controller-1"),
            Self::Direct => None,
        }
    }

    pub const fn controller_seeds(self) -> Option<&'static str> {
        match self {
            Self::Default | Self::Autopilot => Some(SINGLE_CONTROLLER_SEEDS),
            Self::Ha => Some(HA_CONTROLLER_SEEDS),
            Self::Direct => None,
        }
    }

    pub const fn init_targets(self) -> &'static [InitSpec] {
        match self {
            Self::Default | Self::Autopilot => &[
                InitSpec {
                    service: "init-storage",
                    kind: InitTargetKind::Storage,
                    volumes: &["agent-data"],
                },
                InitSpec {
                    service: "init-controller",
                    kind: InitTargetKind::Controller,
                    volumes: &["controller-state"],
                },
            ],
            Self::Ha => &[
                InitSpec {
                    service: "init-ha-controllers",
                    kind: InitTargetKind::Controller,
                    volumes: &[
                        "controller-state-1",
                        "controller-state-2",
                        "controller-state-3",
                    ],
                },
                InitSpec {
                    service: "init-ha-storage-1",
                    kind: InitTargetKind::Storage,
                    volumes: &["agent-data-1"],
                },
                InitSpec {
                    service: "init-ha-storage-2",
                    kind: InitTargetKind::Storage,
                    volumes: &["agent-data-2"],
                },
                InitSpec {
                    service: "init-ha-storage-3",
                    kind: InitTargetKind::Storage,
                    volumes: &["agent-data-3"],
                },
            ],
            Self::Direct => &[InitSpec {
                service: "init-storage",
                kind: InitTargetKind::Storage,
                volumes: &["agent-data"],
            }],
        }
    }

    /// Base non-controller services started by this profile (excluding `--with` extras).
    pub fn base_workloads(self) -> Vec<ServiceSpec> {
        let mut out = Vec::with_capacity(9);
        match self {
            Self::Ha => {
                out.push(ServiceSpec::new(
                    "gamja-agent-1",
                    PeerRole::Agent,
                    "gamja-agent-1",
                    "agent-pki-1",
                    true,
                ));
                out.push(ServiceSpec::new(
                    "gamja-agent-2",
                    PeerRole::Agent,
                    "gamja-agent-2",
                    "agent-pki-2",
                    true,
                ));
                out.push(ServiceSpec::new(
                    "gamja-agent-3",
                    PeerRole::Agent,
                    "gamja-agent-3",
                    "agent-pki-3",
                    true,
                ));
            }
            Self::Default | Self::Direct | Self::Autopilot => {
                out.push(ServiceSpec::new(
                    "gamja-agent",
                    PeerRole::Agent,
                    "gamja-agent-1",
                    "agent-pki",
                    true,
                ));
            }
        }
        out.extend_from_slice(&[
            ServiceSpec::new(
                "gamja-console-user",
                PeerRole::Console,
                "gamja-console-user-1",
                "console-user-pki",
                false,
            ),
            ServiceSpec::new(
                "gamja-console-admin",
                PeerRole::Console,
                "gamja-console-admin-1",
                "console-admin-pki",
                false,
            ),
            ServiceSpec::new(
                "gamja-gw-s3",
                PeerRole::GatewayS3,
                "gamja-gw-s3-1",
                "gw-s3-pki",
                false,
            ),
            ServiceSpec::new(
                "gamja-edge-data",
                PeerRole::Edge,
                "gamja-edge-data-1",
                "edge-data-pki",
                false,
            ),
            ServiceSpec::new(
                "gamja-edge-control",
                PeerRole::Edge,
                "gamja-edge-control-1",
                "edge-control-pki",
                false,
            ),
        ]);
        if self == Self::Autopilot {
            out.push(ServiceSpec::new(
                "gamja-autopilot",
                PeerRole::Autopilot,
                "gamja-autopilot-1",
                "autopilot-pki",
                false,
            ));
        }
        out
    }
}

/// Optional Compose gateway/service profiles enabled via `--with`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OptionalService {
    Nfs,
    Registry,
    Webdav,
    Table,
    Sqs,
    Function,
    Rdb,
    IdVault,
    Kvstore,
}

impl OptionalService {
    pub const ALL: &'static [Self] = &[
        Self::Nfs,
        Self::Registry,
        Self::Webdav,
        Self::Table,
        Self::Sqs,
        Self::Function,
        Self::Rdb,
        Self::IdVault,
        Self::Kvstore,
    ];

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "nfs" => Ok(Self::Nfs),
            "registry" => Ok(Self::Registry),
            "webdav" => Ok(Self::Webdav),
            "table" => Ok(Self::Table),
            "sqs" => Ok(Self::Sqs),
            "function" => Ok(Self::Function),
            "rdb" => Ok(Self::Rdb),
            "id-vault" | "id" | "vault" => Ok(Self::IdVault),
            "kvstore" => Ok(Self::Kvstore),
            other => Err(Error::InvalidArgument(
                format!(
                    "unknown --with service `{other}` (expected one of: nfs, registry, webdav, table, sqs, function, rdb, id-vault, kvstore)"
                )
                .into(),
            )),
        }
    }

    pub const fn compose_profile(self) -> &'static str {
        match self {
            Self::Nfs => "nfs",
            Self::Registry => "registry",
            Self::Webdav => "webdav",
            Self::Table => "table",
            Self::Sqs => "sqs",
            Self::Function => "function",
            Self::Rdb => "rdb",
            Self::IdVault => "id-vault",
            Self::Kvstore => "kvstore",
        }
    }

    pub const fn service_spec(self) -> ServiceSpec {
        match self {
            Self::Nfs => ServiceSpec::new(
                "gamja-gw-nfs",
                PeerRole::GatewayNfs,
                "gamja-gw-nfs-1",
                "gw-nfs-pki",
                true,
            ),
            Self::Registry => ServiceSpec::new(
                "gamja-gw-registry",
                PeerRole::GatewayRegistry,
                "gamja-gw-registry-1",
                "gw-registry-pki",
                false,
            ),
            Self::Webdav => ServiceSpec::new(
                "gamja-gw-webdav",
                PeerRole::GatewayWebdav,
                "gamja-gw-webdav-1",
                "gw-webdav-pki",
                false,
            ),
            Self::Table => ServiceSpec::new(
                "gamja-gw-table",
                PeerRole::GatewayTable,
                "gamja-gw-table-1",
                "gw-table-pki",
                false,
            ),
            Self::Sqs => ServiceSpec::new(
                "gamja-gw-sqs",
                PeerRole::GatewaySqs,
                "gamja-gw-sqs-1",
                "gw-sqs-pki",
                false,
            ),
            Self::Function => ServiceSpec::new(
                "gamja-gw-function",
                PeerRole::GatewayFunction,
                "gamja-gw-function-1",
                "gw-function-pki",
                false,
            ),
            Self::Rdb => ServiceSpec::new(
                "gamja-gw-rdb",
                PeerRole::GatewayRdb,
                "gamja-gw-rdb-1",
                "gw-rdb-pki",
                false,
            ),
            Self::IdVault => ServiceSpec::new(
                "gamja-id",
                PeerRole::IdVault,
                "gamja-id-vault-1",
                "id-vault-pki",
                false,
            ),
            Self::Kvstore => ServiceSpec::new(
                "gamja-gw-kvstore",
                PeerRole::GatewayKvstore,
                "gamja-gw-kvstore-1",
                "gw-kvstore-pki",
                false,
            ),
        }
    }
}

/// Kind of persistent state initialized by a one-off Compose init service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitTargetKind {
    /// Storage pool image (`/var/lib/gamja/data/pool.img`).
    Storage,
    /// Controller PKI + cluster seed (`/var/lib/gamja/controller*/pki`).
    Controller,
}

/// One-off Compose initializer service and every named volume it initializes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitSpec {
    pub service: &'static str,
    pub kind: InitTargetKind,
    pub volumes: &'static [&'static str],
}

/// Metadata for a single enrollable Compose service.
///
/// The `.env` variable name for each service's join token is read directly from
/// `tools/deploy/docker/compose*.yaml` (`GAMJA_JOIN_TOKEN: ${<VAR>:-}`) via
/// [`resolve_service_token_env_keys`] so Compose remains the single source of truth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceSpec {
    pub service: &'static str,
    pub role: PeerRole,
    pub node_id: &'static str,
    pub pki_volume: &'static str,
    pub direct_uses_root_tls: bool,
}

impl ServiceSpec {
    pub const fn new(
        service: &'static str,
        role: PeerRole,
        node_id: &'static str,
        pki_volume: &'static str,
        direct_uses_root_tls: bool,
    ) -> Self {
        Self {
            service,
            role,
            node_id,
            pki_volume,
            direct_uses_root_tls,
        }
    }
}

pub use super::compose_yaml::{
    compose_project_name, compose_yaml_defines_service, discover_compose_dir,
    render_owner_override_yaml, resolve_existing_compose_dir, resolve_service_token_env_keys,
    validate_with_services,
};

#[cfg(test)]
pub use super::compose_yaml::resolve_service_node_ids;

/// Compute all non-controller workloads enabled for `(profile, with)`.
pub fn enabled_workloads(profile: StackProfile, with: &[OptionalService]) -> Vec<ServiceSpec> {
    let mut services = profile.base_workloads();
    for &extra in with {
        services.push(extra.service_spec());
    }
    services
}
