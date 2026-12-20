//! Single canonical route inventory for `gamja-controller:7443` operations.
//!
//! Every controller operation is declared once here with its stable HTTP path,
//! wire mode, pre-body framing class, revocation freshness gate, and client
//! replay semantics. Transport framing, `ControllerClient`, and the controller
//! HTTP router all derive from [`ControllerRoute`].

/// Canonical path prefix for `gamja-controller:7443` routes.
pub const CTRL_PATH_PREFIX: &str = "/v1/ctrl/";

/// Path prefix for inter-controller Raft consensus routes.
pub const CTRL_CONSENSUS_PREFIX: &str = "/v1/ctrl/consensus/";

/// Wire encoding and content-type framing for a controller route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControllerWireMode {
    Json,
    Binary,
    /// Binary route whose `Content-Type` parameters (e.g. `watch-revision=2`) are preserved.
    BinaryWatch,
}

impl ControllerWireMode {
    pub const fn is_binary(self) -> bool {
        matches!(self, Self::Binary | Self::BinaryWatch)
    }

    pub const fn preserves_content_type_params(self) -> bool {
        matches!(self, Self::BinaryWatch)
    }
}

/// Pre-body mTLS admission class enforced by transport framing before reading the body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControllerFramingClass {
    /// Standard mTLS route: requires a verified SPIFFE peer certificate.
    Standard,
    /// Unauthenticated first-boot enrollment over pinned-CA TLS.
    Enrollment,
    /// Inter-controller consensus RPC: requires `PeerRole::Controller` before body admission.
    Consensus,
}

/// Certificate revocation freshness gate enforced by the controller before dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationGate {
    /// Unauthenticated enrollment routes.
    Skip,
    /// Raft consensus RPCs: verify against the local store only.
    LocalOnly,
    /// Leader-only write routes: verify local cert state and quorum-backed leadership with a
    /// committed term barrier without consuming a linearizable read permit.
    LeaderWrite,
    /// Read routes: confirm linearizable Raft freshness before verifying revocation state.
    LinearizableRead,
}

/// Client-side seed-failover retry semantics for a controller route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControllerReplay {
    /// Safe to retry on another seed after an ambiguous transport failure.
    Idempotent,
    /// Mutating operation: retry only after definite non-delivery.
    AtMostOnce,
}

macro_rules! define_controller_routes {
    ($(
        $variant:ident => ($path:literal, $wire:ident, $framing:ident, $gate:ident, $replay:ident)
    ),+ $(,)?) => {
        /// Canonical typed identity for every `gamja-controller:7443` operation.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum ControllerRoute {
            $($variant,)+
        }

        impl ControllerRoute {
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            pub const fn path(self) -> &'static str {
                match self {
                    $(Self::$variant => $path,)+
                }
            }

            pub fn from_path(path: &str) -> Option<Self> {
                match path {
                    $($path => Some(Self::$variant),)+
                    _ => None,
                }
            }

            pub const fn wire_mode(self) -> ControllerWireMode {
                match self {
                    $(Self::$variant => ControllerWireMode::$wire,)+
                }
            }

            pub const fn framing_class(self) -> ControllerFramingClass {
                match self {
                    $(Self::$variant => ControllerFramingClass::$framing,)+
                }
            }

            pub const fn revocation_gate(self) -> RevocationGate {
                match self {
                    $(Self::$variant => RevocationGate::$gate,)+
                }
            }

            pub const fn replay(self) -> ControllerReplay {
                match self {
                    $(Self::$variant => ControllerReplay::$replay,)+
                }
            }
        }
    };
}

define_controller_routes! {
    // Consensus (4)
    ConsensusVote => ("/v1/ctrl/consensus/vote", Json, Consensus, LocalOnly, AtMostOnce),
    ConsensusHeartbeat => ("/v1/ctrl/consensus/heartbeat", Json, Consensus, LocalOnly, AtMostOnce),
    ConsensusReadIndex => ("/v1/ctrl/consensus/read-index", Json, Consensus, LocalOnly, Idempotent),
    ConsensusReplicate => ("/v1/ctrl/consensus/replicate", Json, Consensus, LocalOnly, AtMostOnce),

    // PKI & audit (9)
    Enroll => ("/v1/ctrl/enroll", Json, Enrollment, Skip, AtMostOnce),
    EnrollK8s => ("/v1/ctrl/enroll-k8s", Json, Enrollment, Skip, Idempotent),
    Renew => ("/v1/ctrl/renew", Json, Standard, LeaderWrite, AtMostOnce),
    TokensIssue => ("/v1/ctrl/tokens/issue", Json, Standard, LeaderWrite, AtMostOnce),
    TokensList => ("/v1/ctrl/tokens/list", Json, Standard, LinearizableRead, Idempotent),
    TokensRevoke => ("/v1/ctrl/tokens/revoke", Json, Standard, LeaderWrite, AtMostOnce),
    CertsList => ("/v1/ctrl/certs/list", Json, Standard, LinearizableRead, Idempotent),
    CertsRevoke => ("/v1/ctrl/certs/revoke", Json, Standard, LeaderWrite, AtMostOnce),
    AuditList => ("/v1/ctrl/audit", Json, Standard, LinearizableRead, Idempotent),

    // Discovery (2)
    WatchDelta => ("/v1/ctrl/watch-delta", BinaryWatch, Standard, LinearizableRead, Idempotent),
    ClusterSnapshot => ("/v1/ctrl/cluster/snapshot", Json, Standard, LinearizableRead, Idempotent),

    // Topology, heartbeat & autopilot (11)
    TreePosition => ("/v1/ctrl/tree-position", Json, Standard, LinearizableRead, Idempotent),
    LivenessDelta => ("/v1/ctrl/liveness-delta", Binary, Standard, LinearizableRead, Idempotent),
    PromotionAudit => ("/v1/ctrl/promotion-audit", Json, Standard, LeaderWrite, AtMostOnce),
    Drain => ("/v1/ctrl/drain", Json, Standard, LeaderWrite, AtMostOnce),
    PlacementPolicyUpsert => ("/v1/ctrl/placement-policy", Json, Standard, LeaderWrite, AtMostOnce),
    PlacementPolicyErasure => ("/v1/ctrl/placement-policy/erasure", Json, Standard, LeaderWrite, AtMostOnce),
    PlacementPolicyGet => ("/v1/ctrl/placement-policy/get", Json, Standard, LinearizableRead, Idempotent),
    ErasureStatus => ("/v1/ctrl/erasure-status", Json, Standard, LinearizableRead, Idempotent),
    EventsList => ("/v1/ctrl/events", Json, Standard, LinearizableRead, Idempotent),
    Heartbeat => ("/v1/ctrl/heartbeat", Binary, Standard, LeaderWrite, Idempotent),
    AdminForceRecover => ("/v1/ctrl/admin/force-recover", Json, Standard, LeaderWrite, AtMostOnce),

    // Admin execute (1)
    AdminExecute => ("/v1/ctrl/admin/execute", Json, Standard, LeaderWrite, AtMostOnce),

    // Tables & generations (16)
    TablePublication => ("/v1/ctrl/tables/publication", Json, Standard, LeaderWrite, AtMostOnce),
    TablesCreate => ("/v1/ctrl/tables/create", Json, Standard, LeaderWrite, AtMostOnce),
    TablesUpdate => ("/v1/ctrl/tables/update", Json, Standard, LeaderWrite, AtMostOnce),
    TablesDescribe => ("/v1/ctrl/tables/describe", Json, Standard, LinearizableRead, Idempotent),
    TablesList => ("/v1/ctrl/tables/list", Json, Standard, LinearizableRead, Idempotent),
    TablesDelete => ("/v1/ctrl/tables/delete", Json, Standard, LeaderWrite, AtMostOnce),
    TablesDirectory => ("/v1/ctrl/tables/directory", Json, Standard, LinearizableRead, Idempotent),
    TablesSplit => ("/v1/ctrl/tables/split", Json, Standard, LeaderWrite, AtMostOnce),
    TablesCompact => ("/v1/ctrl/tables/compact", Json, Standard, LeaderWrite, AtMostOnce),
    TablesPlatformEnsure => ("/v1/ctrl/tables/platform/ensure", Json, Standard, LeaderWrite, Idempotent),
    TablesPlatformAdopt => ("/v1/ctrl/tables/platform/adopt", Json, Standard, LeaderWrite, Idempotent),
    TablesBoundRagCreate => ("/v1/ctrl/tables/generation/bound/create", Json, Standard, LeaderWrite, AtMostOnce),
    TablesBoundRagDrop => ("/v1/ctrl/tables/generation/bound/drop", Json, Standard, LeaderWrite, AtMostOnce),
    TablesGenerationCreate => ("/v1/ctrl/tables/generation/create", Json, Standard, LeaderWrite, AtMostOnce),
    TablesGenerationSwap => ("/v1/ctrl/tables/generation/swap", Json, Standard, LeaderWrite, AtMostOnce),
    TablesGenerationDrop => ("/v1/ctrl/tables/generation/drop", Json, Standard, LeaderWrite, AtMostOnce),

    // Ops events & hooks (9)
    EventsOutbox => ("/v1/ctrl/events/outbox", Json, Standard, LinearizableRead, Idempotent),
    EventsIngest => ("/v1/ctrl/events/ingest", Json, Standard, LeaderWrite, AtMostOnce),
    EventsReplay => ("/v1/ctrl/events/replay", Json, Standard, LinearizableRead, AtMostOnce),
    HooksList => ("/v1/ctrl/hooks/list", Json, Standard, LinearizableRead, Idempotent),
    HooksUpsert => ("/v1/ctrl/hooks/upsert", Json, Standard, LeaderWrite, AtMostOnce),
    HooksDelete => ("/v1/ctrl/hooks/delete", Json, Standard, LeaderWrite, AtMostOnce),
    HooksDlqList => ("/v1/ctrl/hooks/dlq/list", Json, Standard, LinearizableRead, Idempotent),
    HooksDlqReplay => ("/v1/ctrl/hooks/dlq/replay", Json, Standard, LeaderWrite, AtMostOnce),
    HooksTest => ("/v1/ctrl/hooks/test", Json, Standard, LeaderWrite, AtMostOnce),

    // Ops diagnostics, policies & auth (17)
    OpsTelemetry => ("/v1/ctrl/ops/telemetry", Json, Standard, LinearizableRead, Idempotent),
    OpsDoctor => ("/v1/ctrl/ops/doctor", Json, Standard, LinearizableRead, Idempotent),
    OpsPreflight => ("/v1/ctrl/ops/preflight", Json, Standard, LinearizableRead, Idempotent),
    OpsTopologyPlan => ("/v1/ctrl/ops/topology/plan", Json, Standard, LinearizableRead, Idempotent),
    OpsUpgradePlan => ("/v1/ctrl/ops/upgrade/plan", Json, Standard, LinearizableRead, Idempotent),
    OpsUpgradeVerify => ("/v1/ctrl/ops/upgrade/verify", Json, Standard, LinearizableRead, AtMostOnce),
    OpsRuntimeLimits => ("/v1/ctrl/ops/runtime-limits", Json, Standard, LinearizableRead, Idempotent),
    OpsQuotasUpsert => ("/v1/ctrl/ops/quotas/upsert", Json, Standard, LeaderWrite, AtMostOnce),
    OpsQuotasList => ("/v1/ctrl/ops/quotas/list", Json, Standard, LinearizableRead, Idempotent),
    OpsIlmUpsert => ("/v1/ctrl/ops/ilm/upsert", Json, Standard, LeaderWrite, AtMostOnce),
    OpsIlmList => ("/v1/ctrl/ops/ilm/list", Json, Standard, LinearizableRead, Idempotent),
    OpsStorageProfileUpsert => ("/v1/ctrl/ops/storage-profiles/upsert", Json, Standard, LeaderWrite, AtMostOnce),
    OpsStorageProfileList => ("/v1/ctrl/ops/storage-profiles/list", Json, Standard, LinearizableRead, Idempotent),
    OpsStorageProfileGet => ("/v1/ctrl/ops/storage-profiles/get", Json, Standard, LinearizableRead, Idempotent),
    OpsStorageProfileDelete => ("/v1/ctrl/ops/storage-profiles/delete", Json, Standard, LeaderWrite, AtMostOnce),
    OpsStorageProfileBind => ("/v1/ctrl/ops/storage-profiles/bind", Json, Standard, LeaderWrite, AtMostOnce),
    OpsStorageProfileBindingsList => ("/v1/ctrl/ops/storage-profiles/bindings/list", Json, Standard, LinearizableRead, Idempotent),
    OpsBackupsScheduleUpsert => ("/v1/ctrl/ops/backups/schedule/upsert", Json, Standard, LeaderWrite, AtMostOnce),
    OpsBackupsScheduleList => ("/v1/ctrl/ops/backups/schedule/list", Json, Standard, LinearizableRead, Idempotent),
    OpsAuthGet => ("/v1/ctrl/ops/auth/get", Json, Standard, LinearizableRead, Idempotent),
    OpsAuthRuntime => ("/v1/ctrl/ops/auth/runtime", Json, Standard, LinearizableRead, Idempotent),
    OpsAuthUpsert => ("/v1/ctrl/ops/auth/upsert", Json, Standard, LeaderWrite, AtMostOnce),
    OpsAuthScimRotate => ("/v1/ctrl/ops/auth/scim/rotate", Json, Standard, LeaderWrite, AtMostOnce),

    // Ops shield (7)
    OpsShieldStatus => ("/v1/ctrl/ops/shield/status", Json, Standard, LinearizableRead, Idempotent),
    OpsShieldPolicy => ("/v1/ctrl/ops/shield/policy", Json, Standard, LeaderWrite, AtMostOnce),
    OpsShieldWormSeal => ("/v1/ctrl/ops/shield/worm/seal", Json, Standard, LeaderWrite, AtMostOnce),
    OpsShieldWormRestore => ("/v1/ctrl/ops/shield/worm/restore", Json, Standard, LeaderWrite, AtMostOnce),
    OpsShieldWormDelete => ("/v1/ctrl/ops/shield/worm/delete", Json, Standard, LeaderWrite, AtMostOnce),
    OpsShieldQuarantine => ("/v1/ctrl/ops/shield/quarantine", Json, Standard, LeaderWrite, AtMostOnce),
    OpsShieldUnquarantine => ("/v1/ctrl/ops/shield/unquarantine", Json, Standard, LeaderWrite, AtMostOnce),
}
