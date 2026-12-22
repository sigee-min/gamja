//! Declarative Compose topology specification for `gamja up` / `gamja down` / `gamja status`.
//!
//! Wraps the canonical `tools/deploy/docker/compose*.yaml` definitions without introducing a
//! second deployment manifest.

use InitTargetKind::{Controller, Storage};
use contracts::controller::PeerRole;
use model::{Error, Result};
use serde::{Deserialize, Serialize};

pub(crate) const DEFAULT_PROJECT_NAME: &str = "gamja-msa";
pub(crate) const CONTROLLER_PKI_DIR_IN_CONTAINER: &str = "/var/lib/gamja/controller/pki";
pub(crate) const JOIN_TOKEN_TTL_SECS: u64 = 900;
pub(crate) const JOIN_TOKEN_MAX_USES: u32 = 1;

macro_rules! service_spec {
    ($prefix:literal, $slug:literal, $role:ident $(, service: $svc:literal)? $(, node: $node:literal)? $(, pki: $pki:literal)? $(, root_tls: $root:expr)?) => {
        ServiceSpec::new(
            service_spec!(@or concat!("gamja-", $prefix, $slug) $(, $svc)?),
            PeerRole::$role,
            service_spec!(@or concat!("gamja-", $prefix, $slug, "-1") $(, $node)?),
            service_spec!(@or concat!($prefix, $slug, "-pki") $(, $pki)?),
            service_spec!(@or false $(, $root)?),
        )
    };
    (@or $default:expr) => { $default };
    (@or $default:expr, $val:expr) => { $val };
}

const fn init(
    service: &'static str,
    kind: InitTargetKind,
    volumes: &'static [&'static str],
) -> InitSpec {
    InitSpec {
        service,
        kind,
        volumes,
    }
}

const SINGLE_CONTROLLERS: &[&str] = &["gamja-controller"];
const HA_CONTROLLERS: &[&str] = &[
    "gamja-controller-1",
    "gamja-controller-2",
    "gamja-controller-3",
];
const SINGLE_SEEDS: &str = "https://gamja-controller:7443";
const HA_SEEDS: &str = "https://gamja-controller-1:7443,https://gamja-controller-2:7443,https://gamja-controller-3:7443";

const SINGLE_INITS: &[InitSpec] = &[
    init("init-storage", Storage, &["agent-data"]),
    init("init-controller", Controller, &["controller-state"]),
];
const DIRECT_INITS: &[InitSpec] = &[SINGLE_INITS[0]];
const HA_CTRL_VOLS: &[&str] = &[
    "controller-state-1",
    "controller-state-2",
    "controller-state-3",
];
const HA_INITS: &[InitSpec] = &[
    init("init-ha-controllers", Controller, HA_CTRL_VOLS),
    init("init-ha-storage-1", Storage, &["agent-data-1"]),
    init("init-ha-storage-2", Storage, &["agent-data-2"]),
    init("init-ha-storage-3", Storage, &["agent-data-3"]),
];

const SINGLE_AGENT: &[ServiceSpec] = &[service_spec!("", "agent", Agent, root_tls: true)];
const HA_AGENTS: &[ServiceSpec] = &[
    service_spec!("", "agent-1", Agent, node: "gamja-agent-1", pki: "agent-pki-1", root_tls: true),
    service_spec!("", "agent-2", Agent, node: "gamja-agent-2", pki: "agent-pki-2", root_tls: true),
    service_spec!("", "agent-3", Agent, node: "gamja-agent-3", pki: "agent-pki-3", root_tls: true),
];
const COMMON_SERVICES: &[ServiceSpec] = &[
    service_spec!("", "console-user", Console),
    service_spec!("", "console-admin", Console),
    service_spec!("gw-", "s3", GatewayS3),
    service_spec!("", "edge-data", Edge),
    service_spec!("", "edge-control", Edge),
];
const AUTOPILOT_EXTRA: &[ServiceSpec] = &[service_spec!("", "autopilot", Autopilot)];

struct StackProfileDef {
    profile: StackProfile,
    name: &'static str,
    compose_files: &'static [&'static str],
    controllers: &'static [&'static str],
    seeds: Option<&'static str>,
    inits: &'static [InitSpec],
    agents: &'static [ServiceSpec],
    extra: &'static [ServiceSpec],
}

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
    const CATALOG: &'static [StackProfileDef] = &[
        StackProfileDef {
            profile: Self::Default,
            name: "default",
            compose_files: &["compose.yaml"],
            controllers: SINGLE_CONTROLLERS,
            seeds: Some(SINGLE_SEEDS),
            inits: SINGLE_INITS,
            agents: SINGLE_AGENT,
            extra: &[],
        },
        StackProfileDef {
            profile: Self::Ha,
            name: "ha",
            compose_files: &["compose.yaml", "compose.ha.yaml"],
            controllers: HA_CONTROLLERS,
            seeds: Some(HA_SEEDS),
            inits: HA_INITS,
            agents: HA_AGENTS,
            extra: &[],
        },
        StackProfileDef {
            profile: Self::Direct,
            name: "direct",
            compose_files: &["compose.yaml", "compose.direct.yaml"],
            controllers: &[],
            seeds: None,
            inits: DIRECT_INITS,
            agents: SINGLE_AGENT,
            extra: &[],
        },
        StackProfileDef {
            profile: Self::Autopilot,
            name: "autopilot",
            compose_files: &["compose.yaml", "compose.autopilot.yaml"],
            controllers: SINGLE_CONTROLLERS,
            seeds: Some(SINGLE_SEEDS),
            inits: SINGLE_INITS,
            agents: SINGLE_AGENT,
            extra: AUTOPILOT_EXTRA,
        },
    ];

    const fn def(self) -> &'static StackProfileDef {
        &Self::CATALOG[self as usize]
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        for def in Self::CATALOG {
            if trimmed.eq_ignore_ascii_case(def.name) {
                return Ok(def.profile);
            }
        }
        let mut msg = String::from("invalid --profile (expected ");
        for (i, def) in Self::CATALOG.iter().enumerate() {
            msg.push_str(match i {
                0 => "",
                n if n + 1 == Self::CATALOG.len() => ", or ",
                _ => ", ",
            });
            msg.push_str(def.name);
        }
        msg.push(')');
        Err(Error::InvalidArgument(msg.into()))
    }

    pub const fn as_str(self) -> &'static str {
        self.def().name
    }

    pub const fn compose_files(self) -> &'static [&'static str] {
        self.def().compose_files
    }

    pub const fn has_controller(self) -> bool {
        !self.controller_services().is_empty()
    }

    pub const fn controller_services(self) -> &'static [&'static str] {
        self.def().controllers
    }

    pub const fn controller_exec_service(self) -> Option<&'static str> {
        self.controller_services().first().copied()
    }

    pub const fn controller_seeds(self) -> Option<&'static str> {
        self.def().seeds
    }

    pub const fn init_targets(self) -> &'static [InitSpec] {
        self.def().inits
    }
}

/// Canonical declaration for a single `--with` optional Compose service.
pub(crate) struct OptionalServiceDef {
    pub service: OptionalService,
    pub profile: &'static str,
    pub aliases: &'static [&'static str],
    pub spec: ServiceSpec,
}

macro_rules! optional_services {
    ($($variant:ident => ($slug:literal, $role:ident $(, aliases: $aliases:expr)? $(, service: $svc:literal, node: $node:literal, pki: $pki:literal)? $(, root_tls: $root:expr)?)),* $(,)?) => {
        /// Optional Compose gateway/service profiles enabled via `--with`.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "kebab-case")]
        pub enum OptionalService {
            $($variant,)*
        }

        impl OptionalService {
            pub(crate) const CATALOG: &'static [OptionalServiceDef] = &[
                $(OptionalServiceDef {
                    service: Self::$variant,
                    profile: $slug,
                    aliases: service_spec!(@or &[] $(, $aliases)?),
                    spec: service_spec!("gw-", $slug, $role $(, service: $svc)?
                        $(, node: $node)? $(, pki: $pki)? $(, root_tls: $root)?),
                },)*
            ];
        }
    };
}

optional_services! {
    Nfs      => ("nfs", GatewayNfs, root_tls: true),
    Registry => ("registry", GatewayRegistry),
    Webdav   => ("webdav", GatewayWebdav),
    Table    => ("table", GatewayTable),
    Sqs      => ("sqs", GatewaySqs),
    Function => ("function", GatewayFunction),
    Rdb      => ("rdb", GatewayRdb),
    IdVault  => ("id-vault", IdVault, aliases: &["id", "vault"], service: "gamja-id", node: "gamja-id-vault-1", pki: "id-vault-pki"),
    Kvstore  => ("kvstore", GatewayKvstore),
}

const _: () = assert!(OptionalService::CATALOG.len() <= u16::BITS as usize);

impl OptionalService {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        for def in Self::CATALOG {
            if trimmed.eq_ignore_ascii_case(def.profile)
                || def.aliases.iter().any(|a| trimmed.eq_ignore_ascii_case(a))
            {
                return Ok(def.service);
            }
        }
        let mut msg = String::with_capacity(128 + trimmed.len());
        msg.push_str("unknown --with service `");
        msg.extend(trimmed.chars().map(|c| c.to_ascii_lowercase()));
        msg.push_str("` (expected one of: ");
        for (i, d) in Self::CATALOG.iter().enumerate() {
            msg.push_str(if i == 0 { "" } else { ", " });
            msg.push_str(d.profile);
        }
        msg.push(')');
        Err(Error::InvalidArgument(msg.into()))
    }

    const fn def(self) -> &'static OptionalServiceDef {
        &Self::CATALOG[self as usize]
    }

    pub const fn compose_profile(self) -> &'static str {
        self.def().profile
    }

    pub const fn service_spec(self) -> ServiceSpec {
        self.def().spec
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

/// Compute all non-controller workloads enabled for `(profile, with)`.
pub fn enabled_workloads(profile: StackProfile, with: &[OptionalService]) -> Vec<ServiceSpec> {
    let def = profile.def();
    let mut services =
        Vec::with_capacity(def.agents.len() + COMMON_SERVICES.len() + def.extra.len() + with.len());
    services.extend_from_slice(def.agents);
    services.extend_from_slice(COMMON_SERVICES);
    services.extend_from_slice(def.extra);
    services.extend(with.iter().map(|&extra| extra.service_spec()));
    services
}

#[cfg(test)]
mod tests {
    use super::{StackProfile::*, *};

    #[test]
    fn stack_profile_contract() {
        let got = [StackProfile::default(), Ha, Direct, Autopilot].map(|p| {
            let cs = p.controller_services();
            assert_eq!(p.has_controller(), !cs.is_empty());
            let (ni, nw) = (p.init_targets().len(), enabled_workloads(p, &[]).len());
            (p.as_str(), cs.len(), p.controller_exec_service(), ni, nw)
        });
        let want = [
            ("default", 1, Some("gamja-controller"), 2, 6),
            ("ha", 3, Some("gamja-controller-1"), 4, 8),
            ("direct", 0, None, 1, 6),
            ("autopilot", 1, Some("gamja-controller"), 2, 7),
        ];
        let last = enabled_workloads(Autopilot, &[]).pop().unwrap().service;
        let err = StackProfile::parse(" FOO ").unwrap_err().to_string();
        assert_eq!((got, last), (want, "gamja-autopilot"));
        let msg = "invalid --profile (expected default, ha, direct, or autopilot)";
        assert_eq!(err, format!("invalid argument: {msg}"));
    }
}
