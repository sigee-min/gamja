//! Canonical declarative `:7000` multiplexed RPC route table (Single Source of Truth).
//!
//! Drives three subsystems from one table so routes can never drift across layers:
//! - **QoS & wire opcodes** (`crate::rpc::qos`): `opcode_for_route`, `tier_for_route`, `tier_for_opcode`
//! - **Pre-body RBAC & scope extraction** (`crate::server::rbac`): `authorize_route`
//! - **Service dispatch** (`crate::server::dispatch`): `dispatch_authorized_route`

use crate::{
    rpc::frame::{QosTier, opcode},
    wire,
};

/// Declarative RBAC and scope-extraction policy enforced BEFORE reading request bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteRbacPolicy {
    /// Evaluated against `PEER_POLICIES` (`peer:RpcInvoke`); produces `AuthorizedScope::None`.
    Rpc,
    /// Evaluated against `PEER_POLICIES` (`peer:BlockAdmin`); produces `AuthorizedScope::BlockAdmin { role }`.
    BlockAdmin,
    /// Evaluated against `PEER_POLICIES` (`peer:RpcInvoke`) + optional `x-gamja-dataset` header; produces `AuthorizedScope::Files`.
    Files,
    /// Evaluated against `PEER_POLICIES` (`peer:RpcInvoke`); produces `AuthorizedScope::Catalog { role }`.
    Catalog,
    /// Evaluated against `PEER_POLICIES` (`peer:RpcInvoke`); produces `AuthorizedScope::Table { role }`.
    Table,
    /// Evaluated against `PEER_POLICIES` (`peer:RpcInvoke`); per-table `peer:PlatformTable*` checked post-decode.
    PlatformTable,
    /// Evaluated against `PEER_POLICIES` (`peer:AgentAdmin` + `gamja:allow_console_admin`); produces `AuthorizedScope::None`.
    AgentAdmin,
    /// Evaluated against `PEER_POLICIES` (`peer:RpcInvoke` + `peer:ObjectScope`) via `x-gamja-object-scope`; produces `AuthorizedScope::Object`.
    ObjectScope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ObjectRoute {
    Call,
    Read,
    Write,
    Activation,
    Clone,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FilesRoute {
    Call,
    Read,
    Write,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockRoute {
    Call,
    Read,
    Admin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AgentRoute {
    ReadOnly,
    Admin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TableRoute {
    Op,
    Admin,
    Split,
    PlatformOp,
    PlatformEnsure,
}

/// Typed route variant for `/v1/repl/*` handlers (eliminates secondary path-string matching).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum ReplicationRoute {
    Replicate,
    Fence,
    Fetch,
    Vote,
}

/// Exhaustive typed identifier for every built-in route in [`ROUTE_TABLE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum RouteId {
    Replication(ReplicationRoute),
    AgentStatus,
    AgentAdmin,
    AgentTelemetry,
    BlockCall,
    BlockRead,
    BlockAdmin,
    ObjectsCall,
    ObjectsRead,
    ObjectsWrite,
    ObjectsActivation,
    ObjectsClone,
    FilesCall,
    FilesRead,
    FilesWrite,
    Catalog,
    TableOp,
    TableSplit,
    TableAdmin,
    PlatformTableOp,
    PlatformTableEnsure,
}

impl RouteId {
    const fn ordinal(self) -> usize {
        match self {
            Self::Replication(ReplicationRoute::Replicate) => 0,
            Self::Replication(ReplicationRoute::Fence) => 1,
            Self::Replication(ReplicationRoute::Fetch) => 2,
            Self::Replication(ReplicationRoute::Vote) => 3,
            Self::AgentStatus => 4,
            Self::AgentAdmin => 5,
            Self::BlockCall => 6,
            Self::BlockRead => 7,
            Self::BlockAdmin => 8,
            Self::ObjectsCall => 9,
            Self::ObjectsRead => 10,
            Self::ObjectsWrite => 11,
            Self::ObjectsActivation => 12,
            Self::ObjectsClone => 13,
            Self::FilesCall => 14,
            Self::FilesRead => 15,
            Self::FilesWrite => 16,
            Self::Catalog => 17,
            Self::TableOp => 18,
            Self::TableSplit => 19,
            Self::AgentTelemetry => 20,
            Self::TableAdmin => 21,
            Self::PlatformTableOp => 22,
            Self::PlatformTableEnsure => 23,
        }
    }
}

/// Typed dispatch destination resolved directly from [`ROUTE_TABLE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DispatchTarget {
    Objects(ObjectRoute),
    Files(FilesRoute),
    Catalog,
    Block(BlockRoute),
    Replication,
    Agent(AgentRoute),
    Table(TableRoute),
}

/// Single canonical `:7000` RPC route definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RpcRoute {
    pub(crate) id: RouteId,
    pub(crate) path: &'static str,
    pub(crate) opcode: u8,
    pub(crate) qos: QosTier,
    pub(crate) rbac: RouteRbacPolicy,
    pub(crate) target: DispatchTarget,
}

/// Canonical `:7000` multiplexed RPC route table.
///
/// Every route's [`RouteId`], path, `GJRPC01` opcode, default [`QosTier`],
/// [`RouteRbacPolicy`], and [`DispatchTarget`] are declared once here. Duplicate route IDs,
/// paths, or opcodes fail at compile time.
pub(crate) const ROUTE_TABLE: &[RpcRoute] = &[
    // P0: Consensus / fencing / liveness / admin / control
    RpcRoute {
        id: RouteId::Replication(ReplicationRoute::Replicate),
        path: "/v1/repl/quorum/replicate",
        opcode: opcode::QUORUM_REPLICATE,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Replication,
    },
    RpcRoute {
        id: RouteId::Replication(ReplicationRoute::Fence),
        path: "/v1/repl/quorum/fence",
        opcode: opcode::QUORUM_FENCE,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Replication,
    },
    RpcRoute {
        id: RouteId::Replication(ReplicationRoute::Fetch),
        path: "/v1/repl/quorum/fetch",
        opcode: opcode::QUORUM_FETCH,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Replication,
    },
    RpcRoute {
        id: RouteId::Replication(ReplicationRoute::Vote),
        path: "/v1/repl/quorum/vote",
        opcode: opcode::QUORUM_VOTE,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Replication,
    },
    RpcRoute {
        id: RouteId::AgentStatus,
        path: super::agent::PATH_STATUS,
        opcode: opcode::AGENT_STATUS,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Agent(AgentRoute::ReadOnly),
    },
    RpcRoute {
        id: RouteId::AgentAdmin,
        path: super::agent::PATH_ADMIN,
        opcode: opcode::AGENT_ADMIN,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::AgentAdmin,
        target: DispatchTarget::Agent(AgentRoute::Admin),
    },
    RpcRoute {
        id: RouteId::PlatformTableOp,
        path: wire::table::PATH_PLATFORM_RPC,
        opcode: opcode::PLATFORM_TABLE_OP,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::PlatformTable,
        target: DispatchTarget::Table(TableRoute::PlatformOp),
    },
    RpcRoute {
        id: RouteId::PlatformTableEnsure,
        path: wire::table::PATH_PLATFORM_ENSURE,
        opcode: opcode::PLATFORM_TABLE_ENSURE,
        qos: QosTier::P0,
        rbac: RouteRbacPolicy::PlatformTable,
        target: DispatchTarget::Table(TableRoute::PlatformEnsure),
    },
    // P1: Foreground data & metadata planes
    RpcRoute {
        id: RouteId::BlockCall,
        path: "/v1/block",
        opcode: opcode::BLOCK,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Block(BlockRoute::Call),
    },
    RpcRoute {
        id: RouteId::BlockRead,
        path: "/v1/block/read",
        opcode: opcode::BLOCK_READ,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Block(BlockRoute::Read),
    },
    RpcRoute {
        id: RouteId::BlockAdmin,
        path: "/v1/block/admin",
        opcode: opcode::BLOCK_ADMIN,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::BlockAdmin,
        target: DispatchTarget::Block(BlockRoute::Admin),
    },
    RpcRoute {
        id: RouteId::ObjectsCall,
        path: "/v1/objects",
        opcode: opcode::OBJECTS,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::ObjectScope,
        target: DispatchTarget::Objects(ObjectRoute::Call),
    },
    RpcRoute {
        id: RouteId::ObjectsRead,
        path: "/v1/objects/read",
        opcode: opcode::OBJECTS_READ,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::ObjectScope,
        target: DispatchTarget::Objects(ObjectRoute::Read),
    },
    RpcRoute {
        id: RouteId::ObjectsWrite,
        path: "/v1/objects/write",
        opcode: opcode::OBJECTS_WRITE,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::ObjectScope,
        target: DispatchTarget::Objects(ObjectRoute::Write),
    },
    RpcRoute {
        id: RouteId::ObjectsActivation,
        path: wire::OBJECT_ACTIVATION_PATH,
        opcode: opcode::OBJECTS_ACTIVATION,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::ObjectScope,
        target: DispatchTarget::Objects(ObjectRoute::Activation),
    },
    RpcRoute {
        id: RouteId::ObjectsClone,
        path: wire::OBJECT_CLONE_PATH,
        opcode: opcode::OBJECTS_CLONE,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::ObjectScope,
        target: DispatchTarget::Objects(ObjectRoute::Clone),
    },
    RpcRoute {
        id: RouteId::FilesCall,
        path: wire::files::PATH,
        opcode: opcode::FILES,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::Files,
        target: DispatchTarget::Files(FilesRoute::Call),
    },
    RpcRoute {
        id: RouteId::FilesRead,
        path: wire::files::PATH_READ,
        opcode: opcode::FILES_READ,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::Files,
        target: DispatchTarget::Files(FilesRoute::Read),
    },
    RpcRoute {
        id: RouteId::FilesWrite,
        path: wire::files::PATH_WRITE,
        opcode: opcode::FILES_WRITE,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::Files,
        target: DispatchTarget::Files(FilesRoute::Write),
    },
    RpcRoute {
        id: RouteId::Catalog,
        path: super::catalog::PATH,
        opcode: opcode::CATALOG,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::Catalog,
        target: DispatchTarget::Catalog,
    },
    RpcRoute {
        id: RouteId::TableOp,
        path: wire::table::PATH_OP,
        opcode: opcode::TABLE_OP,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::Table,
        target: DispatchTarget::Table(TableRoute::Op),
    },
    RpcRoute {
        id: RouteId::TableSplit,
        path: wire::table::PATH_SPLIT,
        opcode: opcode::TABLE_SPLIT,
        qos: QosTier::P1,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Table(TableRoute::Split),
    },
    // P2: Background scrub / GC / telemetry / table admin
    RpcRoute {
        id: RouteId::AgentTelemetry,
        path: super::agent::PATH_TELEMETRY,
        opcode: opcode::AGENT_TELEMETRY,
        qos: QosTier::P2,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Agent(AgentRoute::ReadOnly),
    },
    RpcRoute {
        id: RouteId::TableAdmin,
        path: wire::table::PATH_ADMIN,
        opcode: opcode::TABLE_ADMIN,
        qos: QosTier::P2,
        rbac: RouteRbacPolicy::Rpc,
        target: DispatchTarget::Table(TableRoute::Admin),
    },
];

const ROUTE_COUNT: usize = ROUTE_TABLE.len();

const _: () = {
    let mut seen = [false; ROUTE_COUNT];
    let mut i = 0;
    while i < ROUTE_COUNT {
        let ord = ROUTE_TABLE[i].id.ordinal();
        assert!(ord < ROUTE_COUNT);
        assert!(!seen[ord], "duplicate RouteId in ROUTE_TABLE");
        seen[ord] = true;
        i += 1;
    }
};

/// Compile-time O(1) opcode -> `ROUTE_TABLE` index; rejects duplicate or reserved opcodes.
const OPCODE_INDEX: [Option<usize>; 256] = {
    let mut table = [None; 256];
    let mut i = 0;
    while i < ROUTE_COUNT {
        let op = ROUTE_TABLE[i].opcode;
        assert!(op != opcode::CREDIT, "ROUTE_TABLE must not claim CREDIT");
        assert!(
            op != opcode::CUSTOM_PATH,
            "ROUTE_TABLE must not claim CUSTOM_PATH"
        );
        let idx = op as usize;
        assert!(
            table[idx].is_none(),
            "duplicate GJRPC01 opcode in ROUTE_TABLE"
        );
        table[idx] = Some(i);
        i += 1;
    }
    table
};

const fn cmp_bytes(a: &[u8], b: &[u8]) -> i8 {
    let min_len = if a.len() < b.len() { a.len() } else { b.len() };
    let mut i = 0;
    while i < min_len {
        if a[i] < b[i] {
            return -1;
        }
        if a[i] > b[i] {
            return 1;
        }
        i += 1;
    }
    if a.len() < b.len() {
        -1
    } else if a.len() > b.len() {
        1
    } else {
        0
    }
}

/// Compile-time sorted `ROUTE_TABLE` indices by path for O(log N) lookup; rejects duplicates.
const PATH_INDEX: [usize; ROUTE_COUNT] = {
    let mut indices = [0usize; ROUTE_COUNT];
    let mut i = 0;
    while i < ROUTE_COUNT {
        indices[i] = i;
        i += 1;
    }
    let mut j = 1;
    while j < ROUTE_COUNT {
        let key = indices[j];
        let key_path = ROUTE_TABLE[key].path.as_bytes();
        let mut k = j;
        while k > 0 {
            let prev = indices[k - 1];
            let ord = cmp_bytes(ROUTE_TABLE[prev].path.as_bytes(), key_path);
            assert!(ord != 0, "duplicate RPC path in ROUTE_TABLE");
            if ord > 0 {
                indices[k] = prev;
                k -= 1;
            } else {
                break;
            }
        }
        indices[k] = key;
        j += 1;
    }
    indices
};

/// Resolve a `:7000` route path against [`ROUTE_TABLE`] in O(log N) with zero allocation.
#[inline]
pub(crate) fn lookup_by_path(path: &str) -> Option<&'static RpcRoute> {
    PATH_INDEX
        .binary_search_by(|&idx| ROUTE_TABLE[idx].path.cmp(path))
        .ok()
        .map(|pos| &ROUTE_TABLE[PATH_INDEX[pos]])
}

/// Resolve a `GJRPC01` opcode against [`ROUTE_TABLE`] in O(1).
#[inline]
pub(crate) fn lookup_by_opcode(op: u8) -> Option<&'static RpcRoute> {
    OPCODE_INDEX[op as usize].map(|idx| &ROUTE_TABLE[idx])
}

