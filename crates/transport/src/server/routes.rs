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

/// Typed dispatch destination resolved directly from [`ROUTE_TABLE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DispatchTarget {
    Objects(ObjectRoute),
    Files(FilesRoute),
    Catalog,
    Block(BlockRoute),
    Replication(ReplicationRoute),
    Agent(AgentRoute),
    Table(TableRoute),
}

/// Single canonical `:7000` RPC route definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RpcRoute {
    pub(crate) path: &'static str,
    pub(crate) opcode: u8,
    pub(crate) qos: QosTier,
    pub(crate) rbac: RouteRbacPolicy,
    pub(crate) target: DispatchTarget,
}

const fn route(
    path: &'static str,
    opcode: u8,
    qos: QosTier,
    rbac: RouteRbacPolicy,
    target: DispatchTarget,
) -> RpcRoute {
    RpcRoute {
        path,
        opcode,
        qos,
        rbac,
        target,
    }
}

/// Canonical `:7000` multiplexed RPC route table.
///
/// Every route's path, `GJRPC01` opcode, default [`QosTier`], [`RouteRbacPolicy`],
/// and [`DispatchTarget`] are declared once here. Duplicate paths or opcodes fail
/// at compile time.
pub(crate) const ROUTE_TABLE: &[RpcRoute] = &[
    // P0: Consensus / fencing / liveness / admin / control
    route(
        "/v1/repl/quorum/replicate",
        opcode::QUORUM_REPLICATE,
        QosTier::P0,
        RouteRbacPolicy::Rpc,
        DispatchTarget::Replication(ReplicationRoute::Replicate),
    ),
    route(
        "/v1/repl/quorum/fence",
        opcode::QUORUM_FENCE,
        QosTier::P0,
        RouteRbacPolicy::Rpc,
        DispatchTarget::Replication(ReplicationRoute::Fence),
    ),
    route(
        "/v1/repl/quorum/fetch",
        opcode::QUORUM_FETCH,
        QosTier::P0,
        RouteRbacPolicy::Rpc,
        DispatchTarget::Replication(ReplicationRoute::Fetch),
    ),
    route(
        "/v1/repl/quorum/vote",
        opcode::QUORUM_VOTE,
        QosTier::P0,
        RouteRbacPolicy::Rpc,
        DispatchTarget::Replication(ReplicationRoute::Vote),
    ),
    route(
        super::agent::PATH_STATUS,
        opcode::AGENT_STATUS,
        QosTier::P0,
        RouteRbacPolicy::Rpc,
        DispatchTarget::Agent(AgentRoute::ReadOnly),
    ),
    route(
        super::agent::PATH_ADMIN,
        opcode::AGENT_ADMIN,
        QosTier::P0,
        RouteRbacPolicy::AgentAdmin,
        DispatchTarget::Agent(AgentRoute::Admin),
    ),
    route(
        wire::table::PATH_PLATFORM_RPC,
        opcode::PLATFORM_TABLE_OP,
        QosTier::P0,
        RouteRbacPolicy::PlatformTable,
        DispatchTarget::Table(TableRoute::PlatformOp),
    ),
    route(
        wire::table::PATH_PLATFORM_ENSURE,
        opcode::PLATFORM_TABLE_ENSURE,
        QosTier::P0,
        RouteRbacPolicy::PlatformTable,
        DispatchTarget::Table(TableRoute::PlatformEnsure),
    ),
    // P1: Foreground data & metadata planes
    route(
        "/v1/block",
        opcode::BLOCK,
        QosTier::P1,
        RouteRbacPolicy::Rpc,
        DispatchTarget::Block(BlockRoute::Call),
    ),
    route(
        "/v1/block/read",
        opcode::BLOCK_READ,
        QosTier::P1,
        RouteRbacPolicy::Rpc,
        DispatchTarget::Block(BlockRoute::Read),
    ),
    route(
        "/v1/block/admin",
        opcode::BLOCK_ADMIN,
        QosTier::P1,
        RouteRbacPolicy::BlockAdmin,
        DispatchTarget::Block(BlockRoute::Admin),
    ),
    route(
        "/v1/objects",
        opcode::OBJECTS,
        QosTier::P1,
        RouteRbacPolicy::ObjectScope,
        DispatchTarget::Objects(ObjectRoute::Call),
    ),
    route(
        "/v1/objects/read",
        opcode::OBJECTS_READ,
        QosTier::P1,
        RouteRbacPolicy::ObjectScope,
        DispatchTarget::Objects(ObjectRoute::Read),
    ),
    route(
        "/v1/objects/write",
        opcode::OBJECTS_WRITE,
        QosTier::P1,
        RouteRbacPolicy::ObjectScope,
        DispatchTarget::Objects(ObjectRoute::Write),
    ),
    route(
        wire::OBJECT_ACTIVATION_PATH,
        opcode::OBJECTS_ACTIVATION,
        QosTier::P1,
        RouteRbacPolicy::ObjectScope,
        DispatchTarget::Objects(ObjectRoute::Activation),
    ),
    route(
        wire::OBJECT_CLONE_PATH,
        opcode::OBJECTS_CLONE,
        QosTier::P1,
        RouteRbacPolicy::ObjectScope,
        DispatchTarget::Objects(ObjectRoute::Clone),
    ),
    route(
        wire::files::PATH,
        opcode::FILES,
        QosTier::P1,
        RouteRbacPolicy::Files,
        DispatchTarget::Files(FilesRoute::Call),
    ),
    route(
        wire::files::PATH_READ,
        opcode::FILES_READ,
        QosTier::P1,
        RouteRbacPolicy::Files,
        DispatchTarget::Files(FilesRoute::Read),
    ),
    route(
        wire::files::PATH_WRITE,
        opcode::FILES_WRITE,
        QosTier::P1,
        RouteRbacPolicy::Files,
        DispatchTarget::Files(FilesRoute::Write),
    ),
    route(
        super::catalog::PATH,
        opcode::CATALOG,
        QosTier::P1,
        RouteRbacPolicy::Catalog,
        DispatchTarget::Catalog,
    ),
    route(
        wire::table::PATH_OP,
        opcode::TABLE_OP,
        QosTier::P1,
        RouteRbacPolicy::Table,
        DispatchTarget::Table(TableRoute::Op),
    ),
    route(
        wire::table::PATH_SPLIT,
        opcode::TABLE_SPLIT,
        QosTier::P1,
        RouteRbacPolicy::Rpc,
        DispatchTarget::Table(TableRoute::Split),
    ),
    // P2: Background scrub / GC / telemetry / table admin
    route(
        super::agent::PATH_TELEMETRY,
        opcode::AGENT_TELEMETRY,
        QosTier::P2,
        RouteRbacPolicy::Rpc,
        DispatchTarget::Agent(AgentRoute::ReadOnly),
    ),
    route(
        wire::table::PATH_ADMIN,
        opcode::TABLE_ADMIN,
        QosTier::P2,
        RouteRbacPolicy::Rpc,
        DispatchTarget::Table(TableRoute::Admin),
    ),
];

const ROUTE_COUNT: usize = ROUTE_TABLE.len();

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
