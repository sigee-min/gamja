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

/// Canonical `:7000` multiplexed RPC route table.
///
/// Every route's path, `GJRPC01` opcode, default [`QosTier`], [`RouteRbacPolicy`],
/// and [`DispatchTarget`] are declared once here. Duplicate paths or opcodes fail
/// at compile time.
macro_rules! route_table {
    ($( $path:expr, $op:ident, $qos:ident, $rbac:ident, $target:expr; )+) => {
        pub(crate) const ROUTE_TABLE: &[RpcRoute] = &[
            $( RpcRoute {
                path: $path,
                opcode: opcode::$op,
                qos: QosTier::$qos,
                rbac: RouteRbacPolicy::$rbac,
                target: $target,
            }, )+
        ];
    };
}

route_table! {
    // P0: Consensus / fencing / liveness / admin / control
    "/v1/repl/quorum/replicate", QUORUM_REPLICATE, P0, Rpc, DispatchTarget::Replication(ReplicationRoute::Replicate);
    "/v1/repl/quorum/fence", QUORUM_FENCE, P0, Rpc, DispatchTarget::Replication(ReplicationRoute::Fence);
    "/v1/repl/quorum/fetch", QUORUM_FETCH, P0, Rpc, DispatchTarget::Replication(ReplicationRoute::Fetch);
    "/v1/repl/quorum/vote", QUORUM_VOTE, P0, Rpc, DispatchTarget::Replication(ReplicationRoute::Vote);
    super::agent::PATH_STATUS, AGENT_STATUS, P0, Rpc, DispatchTarget::Agent(AgentRoute::ReadOnly);
    super::agent::PATH_ADMIN, AGENT_ADMIN, P0, AgentAdmin, DispatchTarget::Agent(AgentRoute::Admin);
    wire::table::PATH_PLATFORM_RPC, PLATFORM_TABLE_OP, P0, PlatformTable, DispatchTarget::Table(TableRoute::PlatformOp);
    wire::table::PATH_PLATFORM_ENSURE, PLATFORM_TABLE_ENSURE, P0, PlatformTable, DispatchTarget::Table(TableRoute::PlatformEnsure);
    // P1: Foreground data & metadata planes
    "/v1/block", BLOCK, P1, Rpc, DispatchTarget::Block(BlockRoute::Call);
    "/v1/block/read", BLOCK_READ, P1, Rpc, DispatchTarget::Block(BlockRoute::Read);
    "/v1/block/admin", BLOCK_ADMIN, P1, BlockAdmin, DispatchTarget::Block(BlockRoute::Admin);
    "/v1/objects", OBJECTS, P1, ObjectScope, DispatchTarget::Objects(ObjectRoute::Call);
    "/v1/objects/read", OBJECTS_READ, P1, ObjectScope, DispatchTarget::Objects(ObjectRoute::Read);
    "/v1/objects/write", OBJECTS_WRITE, P1, ObjectScope, DispatchTarget::Objects(ObjectRoute::Write);
    wire::OBJECT_ACTIVATION_PATH, OBJECTS_ACTIVATION, P1, ObjectScope, DispatchTarget::Objects(ObjectRoute::Activation);
    wire::OBJECT_CLONE_PATH, OBJECTS_CLONE, P1, ObjectScope, DispatchTarget::Objects(ObjectRoute::Clone);
    wire::files::PATH, FILES, P1, Files, DispatchTarget::Files(FilesRoute::Call);
    wire::files::PATH_READ, FILES_READ, P1, Files, DispatchTarget::Files(FilesRoute::Read);
    wire::files::PATH_WRITE, FILES_WRITE, P1, Files, DispatchTarget::Files(FilesRoute::Write);
    super::catalog::PATH, CATALOG, P1, Catalog, DispatchTarget::Catalog;
    wire::table::PATH_OP, TABLE_OP, P1, Table, DispatchTarget::Table(TableRoute::Op);
    wire::table::PATH_SPLIT, TABLE_SPLIT, P1, Rpc, DispatchTarget::Table(TableRoute::Split);
    // P2: Background scrub / GC / telemetry / table admin
    super::agent::PATH_TELEMETRY, AGENT_TELEMETRY, P2, Rpc, DispatchTarget::Agent(AgentRoute::ReadOnly);
    wire::table::PATH_ADMIN, TABLE_ADMIN, P2, Rpc, DispatchTarget::Table(TableRoute::Admin);
}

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
