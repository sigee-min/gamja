//! Typed BLAKE3-sealed binary `:7000` extension RPC clients and Shield wire DTOs
//! for branch, table-branch, projection, AutoRAG, and Shield services.

pub mod handlers;
pub mod live_events;
pub mod rdb;
pub mod stack;

pub use contracts::auto_rag::rpc::{PATH_AUTORAG_ADMIN, PATH_AUTORAG_EVENT, PATH_AUTORAG_READ};
pub use live_events::{
    AsyncLiveEventPublisher, LiveEventsClient, LiveEventsRpcExtension, LiveEventsRpcHandler,
    PATH_LIVE_EVENTS_POLL, PATH_LIVE_EVENTS_PUBLISH,
};

use crate::{
    client::Connection,
    control::{RestoreWormRequest, SealWormRequest},
};
use contracts::{
    auto_rag::{
        AutoRagDlqPage, AutoRagStatusReply, BUCKET_AUTO_INDEX_POLICY_PREFIX, DLQ_PAGE_SIZE,
        rpc::{
            AutoRagDlqReplayReport, AutoRagQueueStats, AutoRagRpcReq, AutoRagRpcResp,
            MAX_AUTORAG_STATUS_BATCH, decode_autorag_rpc_req, decode_autorag_rpc_resp,
            encode_autorag_rpc_req, encode_autorag_rpc_resp,
        },
        validate_policy_id,
    },
    branch_rpc::{
        BranchRpcReq, BranchRpcResp, StackBranchRpcReq, StackBranchRpcResp, decode_branch_rpc_req,
        decode_branch_rpc_resp, decode_stack_branch_rpc_req, decode_stack_branch_rpc_resp,
        encode_branch_rpc_req, encode_branch_rpc_resp, encode_stack_branch_rpc_req,
        encode_stack_branch_rpc_resp,
    },
    branch_stack::{
        Admitted, CreateRestorePoint, CreateStackReq, DeleteRestorePoint, DeleteStackReq,
        ForkRestorePoint, ListRestorePoints, ListStackReq, MergePreview, MergeReq, Page,
        PreviewReq, Promote, RestorePoint, RollbackReport, RollbackReq, StackAuthContext,
        StackBranchError, StackBranchPort, StackBranchResult, StackDiffPage, StackDiffReq,
        StackRef,
    },
    events::CloudEvent,
    projection_rpc::{
        ProjectionRpcReq, ProjectionRpcResp, decode_projection_rpc_req, decode_projection_rpc_resp,
        encode_projection_rpc_req, encode_projection_rpc_resp,
    },
    rpc_wire::MAX_EXT_RPC_WIRE_BYTES,
    security_shield::{QuarantinedPrincipal, ShieldPolicy, ShieldStatusReply},
    table::{
        BranchTableRpcReq, BranchTableRpcReqRef, BranchTableRpcResp, PATH_BRANCH_TABLE_CALL,
        decode_branch_table_rpc_req, decode_branch_table_rpc_resp, encode_branch_table_rpc_req,
        encode_branch_table_rpc_resp,
    },
};
use model::{Error, Result, binary::Magic};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    marker::PhantomData,
};

pub const PATH_SHIELD_READ: &str = "/v1/shield/read";
pub const PATH_SHIELD_EVENT: &str = "/v1/shield/event";
pub const PATH_SHIELD_ADMIN: &str = "/v1/shield/admin";

/// Typed binary-framed request routed to `/v1/shield/*`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ShieldRpcReq {
    Status,
    GetPolicy,
    ListQuarantine,
    ListEvents,
    RecordEvent(CloudEvent),
    UpdatePolicy(ShieldPolicy),
    Quarantine(QuarantinedPrincipal),
    Unquarantine { principal_id: String },
    ReplaceQuarantineList(Vec<QuarantinedPrincipal>),
    WormSeal(SealWormRequest),
    WormRestore(RestoreWormRequest),
    WormDelete { lock_id: String },
}

impl ShieldRpcReq {
    pub(super) fn rpc_path(&self) -> &'static str {
        match self {
            Self::Status | Self::GetPolicy | Self::ListQuarantine | Self::ListEvents => {
                PATH_SHIELD_READ
            }
            Self::RecordEvent(_) => PATH_SHIELD_EVENT,
            Self::UpdatePolicy(_)
            | Self::Quarantine(_)
            | Self::Unquarantine { .. }
            | Self::ReplaceQuarantineList(_)
            | Self::WormSeal(_)
            | Self::WormRestore(_)
            | Self::WormDelete { .. } => PATH_SHIELD_ADMIN,
        }
    }
}

/// Typed binary-framed reply returned by `/v1/shield/*`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ShieldRpcResp {
    Status(ShieldStatusReply<()>),
    Policy(ShieldPolicy),
    QuarantineList(Vec<QuarantinedPrincipal>),
    Events(Vec<CloudEvent>),
    Unit,
}

contracts::define_rpc_wire_codec! {
    magic: Magic::ShieldRpcWire,
    req: ShieldRpcReq => (encode_shield_rpc_req, decode_shield_rpc_req),
    resp: ShieldRpcResp => (encode_shield_rpc_resp, decode_shield_rpc_resp),
}

#[derive(Clone)]
pub(super) enum RpcTarget {
    Direct(Connection),
    Pooled(crate::AgentPool),
}

impl RpcTarget {
    pub(super) fn connection(&self) -> Result<Connection> {
        match self {
            Self::Direct(conn) => Ok(conn.clone()),
            Self::Pooled(pool) => pool.primary_connection(),
        }
    }

    pub(super) fn connection_for_key(&self, key: &[u8]) -> Result<Connection> {
        match self {
            Self::Direct(conn) => Ok(conn.clone()),
            Self::Pooled(pool) => pool.connection_for_key(key),
        }
    }

    pub(super) fn all_connections(&self) -> Result<Vec<Connection>> {
        match self {
            Self::Direct(conn) => Ok(vec![conn.clone()]),
            Self::Pooled(pool) => pool.all_group_leader_connections(),
        }
    }

    pub(super) fn shares_connection(&self, other: &Self) -> bool {
        match (self.connection(), other.connection()) {
            (Ok(a), Ok(b)) => a.shares_transport(&b),
            _ => false,
        }
    }
}

fn binary_call_on<Resp>(
    connection: &Connection,
    path: &str,
    body: Vec<u8>,
    decode: fn(&[u8]) -> Result<Resp>,
) -> Result<Resp> {
    let reply = connection.raw_binary(path, body, MAX_EXT_RPC_WIRE_BYTES)?;
    decode(&reply)
}

pub(super) fn binary_call<Req, Resp>(
    target: &RpcTarget,
    path: &str,
    req: &Req,
    encode: fn(&Req) -> Result<Vec<u8>>,
    decode: fn(&[u8]) -> Result<Resp>,
) -> Result<Resp> {
    let body = encode(req)?;
    let connection = target.connection()?;
    binary_call_on(&connection, path, body, decode)
}

pub(super) fn binary_call_keyed<Req, Resp>(
    target: &RpcTarget,
    key: &[u8],
    path: &str,
    req: &Req,
    encode: fn(&Req) -> Result<Vec<u8>>,
    decode: fn(&[u8]) -> Result<Resp>,
) -> Result<Resp> {
    let body = encode(req)?;
    let connection = target.connection_for_key(key)?;
    binary_call_on(&connection, path, body, decode)
}

pub(super) fn fanout_binary_call<Req, Resp: Send + 'static>(
    target: &RpcTarget,
    path: &'static str,
    req: &Req,
    encode: fn(&Req) -> Result<Vec<u8>>,
    decode: fn(&[u8]) -> Result<Resp>,
) -> Result<Vec<Resp>> {
    let conns = target.all_connections()?;
    let body = encode(req)?;
    if conns.len() <= 1 {
        let conn = conns
            .into_iter()
            .next()
            .ok_or_else(|| Error::ResourceExhausted("no gamja-agent endpoints available".into()))?;
        return Ok(vec![binary_call_on(&conn, path, body, decode)?]);
    }
    let results: Vec<Result<Resp>> = model::exec::global_fanout_pool().map(conns, move |conn| {
        binary_call_on(&conn, path, body.clone(), decode)
    })?;
    results.into_iter().collect()
}

fn keyed_bytes(prefix: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(prefix.len() + tail.len());
    key.extend_from_slice(prefix);
    key.extend_from_slice(tail);
    key
}

/// Generic keep-alive binary `:7000` extension RPC client parameterized by service marker `S`.
pub struct ExtRpcClient<S> {
    pub(super) target: RpcTarget,
    _service: PhantomData<fn() -> S>,
}

impl<S> Clone for ExtRpcClient<S> {
    fn clone(&self) -> Self {
        Self {
            target: self.target.clone(),
            _service: PhantomData,
        }
    }
}

impl<S> ExtRpcClient<S> {
    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            target: RpcTarget::Direct(connection),
            _service: PhantomData,
        }
    }

    pub(crate) fn from_pool(pool: crate::AgentPool) -> Self {
        Self {
            target: RpcTarget::Pooled(pool),
            _service: PhantomData,
        }
    }

    pub fn shares_connection(&self, other: &Self) -> bool {
        self.target.shares_connection(&other.target)
    }
}

pub(super) trait ExtRpcBinding {
    type Req: Send + 'static;
    type Resp: Send + 'static;

    fn encode_req(req: &Self::Req) -> Result<Vec<u8>>;
    fn decode_req(bytes: &[u8]) -> Result<Self::Req>;
    fn encode_resp(resp: &Self::Resp) -> Result<Vec<u8>>;
    fn decode_resp(bytes: &[u8]) -> Result<Self::Resp>;
    fn rpc_path(req: &Self::Req) -> &'static str;

    fn call(target: &RpcTarget, req: &Self::Req) -> Result<Self::Resp> {
        binary_call(
            target,
            Self::rpc_path(req),
            req,
            Self::encode_req,
            Self::decode_resp,
        )
    }

    fn call_on(connection: &Connection, req: &Self::Req) -> Result<Self::Resp> {
        binary_call_on(
            connection,
            Self::rpc_path(req),
            Self::encode_req(req)?,
            Self::decode_resp,
        )
    }

    fn call_keyed(target: &RpcTarget, key: &[u8], req: &Self::Req) -> Result<Self::Resp> {
        binary_call_keyed(
            target,
            key,
            Self::rpc_path(req),
            req,
            Self::encode_req,
            Self::decode_resp,
        )
    }

    fn fanout(target: &RpcTarget, req: &Self::Req) -> Result<Vec<Self::Resp>> {
        fanout_binary_call(
            target,
            Self::rpc_path(req),
            req,
            Self::encode_req,
            Self::decode_resp,
        )
    }
}

macro_rules! ext_rpc_service {
    (
        $vis:vis $marker:ident, $req:ty, $resp:ty,
        $enc_req:expr, $dec_req:path, $enc_resp:path, $dec_resp:path
    ) => {
        $vis enum $marker {}
        impl ExtRpcBinding for $marker {
            type Req = $req;
            type Resp = $resp;
            fn encode_req(req: &$req) -> Result<Vec<u8>> {
                ($enc_req)(req)
            }
            fn decode_req(bytes: &[u8]) -> Result<$req> {
                $dec_req(bytes)
            }
            fn encode_resp(resp: &$resp) -> Result<Vec<u8>> {
                $enc_resp(resp)
            }
            fn decode_resp(bytes: &[u8]) -> Result<$resp> {
                $dec_resp(bytes)
            }
            fn rpc_path(req: &$req) -> &'static str {
                req.rpc_path()
            }
        }
    };
    (
        $(#[$meta:meta])*
        $alias:ident, $marker:ident, $req:ty, $resp:ty,
        $enc_req:expr, $dec_req:path, $enc_resp:path, $dec_resp:path
    ) => {
        ext_rpc_service!(pub $marker, $req, $resp, $enc_req, $dec_req, $enc_resp, $dec_resp);
        $(#[$meta])*
        pub type $alias = ExtRpcClient<$marker>;
    };
}

ext_rpc_service!(
    /// Keep-alive binary RPC client for `/v1/branch/table`.
    BranchTableClient,
    BranchTableService,
    BranchTableRpcReq,
    BranchTableRpcResp,
    |r: &BranchTableRpcReq| encode_branch_table_rpc_req(r.as_ref()),
    decode_branch_table_rpc_req,
    encode_branch_table_rpc_resp,
    decode_branch_table_rpc_resp
);
ext_rpc_service!(
    pub(super) StackBranchService,
    StackBranchRpcReq,
    StackBranchRpcResp,
    encode_stack_branch_rpc_req,
    decode_stack_branch_rpc_req,
    encode_stack_branch_rpc_resp,
    decode_stack_branch_rpc_resp
);
ext_rpc_service!(
    ShieldClient,
    ShieldService,
    ShieldRpcReq,
    ShieldRpcResp,
    encode_shield_rpc_req,
    decode_shield_rpc_req,
    encode_shield_rpc_resp,
    decode_shield_rpc_resp
);
ext_rpc_service!(
    BranchClient,
    BranchService,
    BranchRpcReq,
    BranchRpcResp,
    encode_branch_rpc_req,
    decode_branch_rpc_req,
    encode_branch_rpc_resp,
    decode_branch_rpc_resp
);
ext_rpc_service!(
    ProjectionClient,
    ProjectionService,
    ProjectionRpcReq,
    ProjectionRpcResp,
    encode_projection_rpc_req,
    decode_projection_rpc_req,
    encode_projection_rpc_resp,
    decode_projection_rpc_resp
);
ext_rpc_service!(
    AutoRagClient,
    AutoRagService,
    AutoRagRpcReq,
    AutoRagRpcResp,
    encode_autorag_rpc_req,
    decode_autorag_rpc_req,
    encode_autorag_rpc_resp,
    decode_autorag_rpc_resp
);

impl BranchTableClient {
    pub fn call<'a>(&self, req: impl Into<BranchTableRpcReqRef<'a>>) -> Result<BranchTableRpcResp> {
        let req = req.into();
        binary_call(
            &self.target,
            PATH_BRANCH_TABLE_CALL,
            &req,
            |r| encode_branch_table_rpc_req(*r),
            BranchTableService::decode_resp,
        )
    }
}

impl ShieldClient {
    pub fn call(&self, req: &ShieldRpcReq) -> Result<ShieldRpcResp> {
        ShieldService::call(&self.target, req)
    }
}

impl BranchClient {
    pub fn call(&self, req: &BranchRpcReq) -> Result<BranchRpcResp> {
        match req {
            BranchRpcReq::ListBranches { .. } => {
                let mut by_id = BTreeMap::new();
                for page in BranchService::fanout(&self.target, req)? {
                    let BranchRpcResp::Branches(items) = page else {
                        return Err(unexpected_rpc_reply("Branches"));
                    };
                    for item in items {
                        // Partitioned forks can report different local generations
                        // and overlay counts, but must agree on identity.
                        match by_id.entry(item.branch_id.clone()) {
                            Entry::Vacant(slot) => {
                                slot.insert(item);
                            }
                            Entry::Occupied(slot) => {
                                let prior = slot.get();
                                if prior.owner != item.owner
                                    || prior.scope != item.scope
                                    || prior.parent_branch != item.parent_branch
                                    || prior.created_at_ms != item.created_at_ms
                                    || prior.status != item.status
                                {
                                    return Err(Error::conflict("conflicting branch identity"));
                                }
                            }
                        }
                    }
                }
                Ok(BranchRpcResp::Branches(by_id.into_values().collect()))
            }
            BranchRpcReq::ListBlockVolumes => {
                let mut by_key = BTreeMap::new();
                for page in BranchService::fanout(&self.target, req)? {
                    let BranchRpcResp::BlockVolumes(items) = page else {
                        return Err(unexpected_rpc_reply("BlockVolumes"));
                    };
                    for item in items {
                        by_key
                            .entry((item.volume_id.clone(), item.shard.0))
                            .or_insert(item);
                    }
                }
                Ok(BranchRpcResp::BlockVolumes(by_key.into_values().collect()))
            }
            BranchRpcReq::ResolveAsOf(_) => BranchService::call(&self.target, req),
            other => BranchService::call_keyed(&self.target, &branch_shard_key(other), req),
        }
    }

    pub fn stack_call(&self, req: &StackBranchRpcReq) -> Result<StackBranchRpcResp> {
        StackBranchService::call(&self.target, req)
    }

    fn stack_rpc<T>(
        &self,
        wire: &StackBranchRpcReq,
        extract: impl FnOnce(StackBranchRpcResp) -> Option<StackBranchResult<T>>,
    ) -> StackBranchResult<T> {
        match self.stack_call(wire) {
            Ok(resp) => extract(resp).unwrap_or_else(|| {
                Err(StackBranchError::Internal(
                    "unexpected stack branch RPC reply variant".into(),
                ))
            }),
            Err(e) => Err(StackBranchError::Internal(e.to_string())),
        }
    }
}

macro_rules! impl_stack_methods {
    (
        ctx { $(fn $cfn:ident($carg:ident: $cty:ty) -> $cret:ty => $cwire:expr => $cresp:ident;)* }
        admitted { $(fn $afn:ident($aty:ty) -> $aret:ty => $avar:ident / $aresp:ident;)* }
    ) => {
        impl StackBranchPort for BranchClient {
            $(
                fn $cfn(&self, ctx: &StackAuthContext, $carg: $cty) -> StackBranchResult<$cret> {
                    let wire = ($cwire)(ctx.clone(), $carg);
                    self.stack_rpc(&wire, |r| match r {
                        StackBranchRpcResp::$cresp(v) => Some(v),
                        _ => None,
                    })
                }
            )*
            $(
                fn $afn(&self, req: Admitted<$aty>) -> StackBranchResult<$aret> {
                    self.stack_rpc(&StackBranchRpcReq::$avar(req), |r| match r {
                        StackBranchRpcResp::$aresp(v) => Some(v),
                        _ => None,
                    })
                }
            )*
        }
    };
}

impl_stack_methods! {
    ctx {
        fn create(req: CreateStackReq) -> StackRef => |ctx, req| StackBranchRpcReq::Create { ctx, req } => Stack;
        fn get(name: &str) -> StackRef => |ctx, name: &str| StackBranchRpcReq::Get { ctx, name: name.to_owned() } => Stack;
        fn list(req: ListStackReq) -> Page<StackRef> => |ctx, req| StackBranchRpcReq::List { ctx, req } => Page;
        fn delete(req: DeleteStackReq) -> () => |ctx, req| StackBranchRpcReq::Delete { ctx, req } => Unit;
    }
    admitted {
        fn preview(PreviewReq) -> MergePreview => Preview / Preview;
        fn diff(StackDiffReq) -> StackDiffPage => Diff / Diff;
        fn merge(MergeReq) -> StackRef => Merge / Stack;
        fn promote(Promote) -> () => Promote / Unit;
        fn create_restore_point(CreateRestorePoint) -> RestorePoint => CreateRestorePoint / RestorePoint;
        fn list_restore_points(ListRestorePoints) -> Page<RestorePoint> => ListRestorePoints / RestorePoints;
        fn delete_restore_point(DeleteRestorePoint) -> () => DeleteRestorePoint / Unit;
        fn fork_restore_point(ForkRestorePoint) -> StackRef => ForkRestorePoint / Stack;
        fn rollback(RollbackReq) -> RollbackReport => Rollback / Rollback;
    }
}

fn branch_shard_key(req: &BranchRpcReq) -> Vec<u8> {
    match req {
        BranchRpcReq::GetBranch(id) => keyed_bytes(b"branch\0", id.as_bytes()),
        BranchRpcReq::CreateBranch(r) => keyed_bytes(b"branch\0", r.branch_id.as_bytes()),
        BranchRpcReq::DiffBranches(r) => keyed_bytes(b"branch\0", r.source_branch.as_bytes()),
        BranchRpcReq::MergeBranch(r) => keyed_bytes(b"branch\0", r.source_branch.as_bytes()),
        BranchRpcReq::DeleteBranch(r) => keyed_bytes(b"branch\0", r.branch_id.as_bytes()),
        BranchRpcReq::GetBlockVolume(vol) => keyed_bytes(b"block\0", vol.to_hex().as_bytes()),
        BranchRpcReq::CreateBlockSnapshot(r) => {
            keyed_bytes(b"block\0", r.source_volume.to_hex().as_bytes())
        }
        BranchRpcReq::RestoreBlockSnapshot(r) => keyed_bytes(b"block\0", r.volume_id.as_bytes()),
        BranchRpcReq::ListBranches { .. }
        | BranchRpcReq::ListBlockVolumes
        | BranchRpcReq::ResolveAsOf(_) => Vec::new(),
    }
}

impl ProjectionClient {
    /// The ready set is a transport optimization only. A positive reply
    /// requires durable placement at the receiver. Never send a mutation
    /// while searching for the unique endpoint.
    fn locate(
        connections: Vec<Connection>,
        request: &ProjectionRpcReq,
    ) -> Result<(Connection, ProjectionRpcResp)> {
        let path = ProjectionService::rpc_path(request);
        let bytes = ProjectionService::encode_req(request)?;
        let mut result = None;
        for conn in connections {
            let response =
                binary_call_on(&conn, path, bytes.clone(), ProjectionService::decode_resp)?;
            match (request, &response) {
                (ProjectionRpcReq::Origin(_), ProjectionRpcResp::Origin(None))
                | (ProjectionRpcReq::Inspect(_), ProjectionRpcResp::Inspect(None))
                | (ProjectionRpcReq::Get(_), ProjectionRpcResp::Get(None)) => continue,
                (ProjectionRpcReq::Origin(id), ProjectionRpcResp::Origin(Some(o)))
                    if &o.branch.branch_id == id => {}
                (ProjectionRpcReq::Get(id), ProjectionRpcResp::Get(Some(p)))
                    if &p.projection_id == id => {}
                (ProjectionRpcReq::Inspect(id), ProjectionRpcResp::Inspect(Some(p)))
                    if &p.projection.projection_id == id => {}
                _ => return Err(unexpected_rpc_reply("projection owner")),
            }
            if result.replace((conn, response)).is_some() {
                return Err(Error::conflict("ambiguous projection owner"));
            }
        }
        result.ok_or(Error::NotFound)
    }

    pub fn call(&self, req: &ProjectionRpcReq) -> Result<ProjectionRpcResp> {
        match req {
            ProjectionRpcReq::List => {
                let mut by_id = BTreeMap::new();
                for page in ProjectionService::fanout(&self.target, req)? {
                    let ProjectionRpcResp::List(items) = page else {
                        return Err(unexpected_rpc_reply("ProjectionList"));
                    };
                    for item in items {
                        if by_id.insert(item.projection_id.clone(), item).is_some() {
                            return Err(Error::conflict("multiple projection owners"));
                        }
                    }
                }
                Ok(ProjectionRpcResp::List(by_id.into_values().collect()))
            }
            ProjectionRpcReq::Origin(_) | ProjectionRpcReq::Inspect(_) => {
                Self::locate(self.target.all_connections()?, req).map(|(_, v)| v)
            }
            ProjectionRpcReq::Get(_) if matches!(&self.target, RpcTarget::Pooled(p) if p.is_multi_group()) => {
                match Self::locate(self.target.all_connections()?, req) {
                    Ok((_, v)) => Ok(v),
                    Err(Error::NotFound) => Ok(ProjectionRpcResp::Get(None)),
                    Err(e) => Err(e),
                }
            }
            ProjectionRpcReq::CreateOverlay(_, proof) => {
                let (conn, observed) = Self::locate(
                    self.target.all_connections()?,
                    &ProjectionRpcReq::Origin(proof.branch.branch_id.clone()),
                )?;
                if observed != ProjectionRpcResp::Origin(Some(proof.clone())) {
                    return Err(Error::conflict("projection origin changed"));
                }
                ProjectionService::call_on(&conn, req)
            }
            ProjectionRpcReq::DeleteBound(delete, expected) => {
                let (conn, observed) = Self::locate(
                    self.target.all_connections()?,
                    &ProjectionRpcReq::Inspect(delete.projection_id.clone()),
                )?;
                if !matches!(observed, ProjectionRpcResp::Inspect(Some(mount)) if mount.incarnation == *expected)
                {
                    return Err(Error::conflict("projection replaced"));
                }
                ProjectionService::call_on(&conn, req)
            }
            ProjectionRpcReq::Get(id) => ProjectionService::call_keyed(
                &self.target,
                &keyed_bytes(b"projection\0", id.as_str().as_bytes()),
                req,
            ),
            ProjectionRpcReq::Create(r) => ProjectionService::call_keyed(
                &self.target,
                &keyed_bytes(b"projection\0", r.spec.projection_id.as_str().as_bytes()),
                req,
            ),
            ProjectionRpcReq::Delete(r) => ProjectionService::call_keyed(
                &self.target,
                &keyed_bytes(b"projection\0", r.projection_id.as_str().as_bytes()),
                req,
            ),
        }
    }
}

impl AutoRagClient {
    pub fn call(&self, req: &AutoRagRpcReq) -> Result<AutoRagRpcResp> {
        match req {
            AutoRagRpcReq::ListPolicies => {
                let mut by_id = BTreeMap::new();
                for page in AutoRagService::fanout(&self.target, req)? {
                    let AutoRagRpcResp::Policies(items) = page else {
                        return Err(unexpected_rpc_reply("Policies"));
                    };
                    for item in items {
                        match by_id.entry(item.policy_id.clone()) {
                            Entry::Vacant(slot) => {
                                slot.insert(item);
                            }
                            Entry::Occupied(slot) if slot.get() != &item => {
                                return Err(Error::conflict(
                                    "conflicting Auto-RAG policy authorities",
                                ));
                            }
                            _ => {}
                        }
                    }
                }
                Ok(AutoRagRpcResp::Policies(by_id.into_values().collect()))
            }
            AutoRagRpcReq::GetStatuses { policy_ids } => {
                self.get_statuses(policy_ids).map(AutoRagRpcResp::Statuses)
            }
            AutoRagRpcReq::ListAllDlq { limit, .. } => {
                let limit = limit.unwrap_or(DLQ_PAGE_SIZE);
                let mut by_cursor = BTreeMap::new();
                let mut has_more = false;
                for page in AutoRagService::fanout(&self.target, req)? {
                    let AutoRagRpcResp::Dlq(page) = page else {
                        return Err(unexpected_rpc_reply("Dlq"));
                    };
                    has_more |= page.next_cursor.is_some();
                    for item in page.entries {
                        by_cursor.entry(item.cursor()).or_insert(item);
                        if by_cursor.len() > limit {
                            by_cursor.pop_last();
                            has_more = true;
                        }
                    }
                }
                // Every group resumes after the last entry emitted by the merged page.
                let next_cursor = by_cursor
                    .last_key_value()
                    .filter(|_| has_more)
                    .map(|(key, _)| key.clone());
                Ok(AutoRagRpcResp::Dlq(AutoRagDlqPage {
                    entries: by_cursor.into_values().collect(),
                    next_cursor,
                }))
            }
            AutoRagRpcReq::QueueStats => {
                let mut total = AutoRagQueueStats::default();
                for page in AutoRagService::fanout(&self.target, req)? {
                    let AutoRagRpcResp::QueueStats(s) = page else {
                        return Err(unexpected_rpc_reply("QueueStats"));
                    };
                    total.enqueued_total = total.enqueued_total.saturating_add(s.enqueued_total);
                    total.dropped_full_total = total
                        .dropped_full_total
                        .saturating_add(s.dropped_full_total);
                    total.processed_events_total = total
                        .processed_events_total
                        .saturating_add(s.processed_events_total);
                    total.failed_events_total = total
                        .failed_events_total
                        .saturating_add(s.failed_events_total);
                    total.queue_len = total.queue_len.saturating_add(s.queue_len);
                }
                Ok(AutoRagRpcResp::QueueStats(total))
            }
            AutoRagRpcReq::DrainNow => {
                let mut drained = 0usize;
                for page in AutoRagService::fanout(&self.target, req)? {
                    let AutoRagRpcResp::Drained(n) = page else {
                        return Err(unexpected_rpc_reply("Drained"));
                    };
                    drained = drained.saturating_add(n);
                }
                Ok(AutoRagRpcResp::Drained(drained))
            }
            AutoRagRpcReq::ReplayDlq {
                policy_id: None, ..
            } => {
                let mut report = AutoRagDlqReplayReport::default();
                for page in AutoRagService::fanout(&self.target, req)? {
                    let AutoRagRpcResp::ReplayReport(r) = page else {
                        return Err(unexpected_rpc_reply("ReplayReport"));
                    };
                    report.attempted = report.attempted.saturating_add(r.attempted);
                    report.recovered = report.recovered.saturating_add(r.recovered);
                    report.still_failing = report.still_failing.saturating_add(r.still_failing);
                    report.replayed_ids.extend(r.replayed_ids);
                }
                Ok(AutoRagRpcResp::ReplayReport(report))
            }
            other => AutoRagService::call_keyed(&self.target, &autorag_shard_key(other), req),
        }
    }

    fn get_statuses(&self, policy_ids: &[String]) -> Result<Vec<Option<Box<AutoRagStatusReply>>>> {
        for id in policy_ids {
            validate_policy_id(id)?;
        }
        let mut statuses = vec![None; policy_ids.len()];
        match &self.target {
            RpcTarget::Direct(connection) => {
                let reads: Vec<_> = policy_ids.iter().map(String::as_str).enumerate().collect();
                read_statuses_on(connection, &reads, &mut statuses)?;
            }
            RpcTarget::Pooled(pool) => {
                let mut by_address = BTreeMap::new();
                for (index, id) in policy_ids.iter().enumerate() {
                    let (address, connection) =
                        pool.connection_and_addr_for_key(&autorag_policy_key(id))?;
                    let (_, reads) = by_address
                        .entry(address)
                        .or_insert_with(|| (connection, Vec::new()));
                    reads.push((index, id.as_str()));
                }
                for (connection, reads) in by_address.into_values() {
                    read_statuses_on(&connection, &reads, &mut statuses)?;
                }
            }
        }
        Ok(statuses)
    }
}

fn read_statuses_on(
    connection: &Connection,
    mut reads: &[(usize, &str)],
    statuses: &mut [Option<Box<AutoRagStatusReply>>],
) -> Result<()> {
    while !reads.is_empty() {
        let batch = &reads[..reads.len().min(MAX_AUTORAG_STATUS_BATCH)];
        let req = AutoRagRpcReq::GetStatuses {
            policy_ids: batch.iter().map(|(_, id)| (*id).to_owned()).collect(),
        };
        let reply = AutoRagService::call_on(connection, &req)?;
        let page = match reply {
            AutoRagRpcResp::Statuses(page) if !page.is_empty() && page.len() <= batch.len() => page,
            AutoRagRpcResp::Status(Some(status)) => vec![Some(status)],
            _ => return Err(unexpected_rpc_reply("AutoRag status batch")),
        };
        let processed = page.len();
        for (&(index, id), status) in batch.iter().zip(page) {
            if status
                .as_ref()
                .is_some_and(|reply| reply.policy.policy_id != id)
            {
                return Err(unexpected_rpc_reply("status for requested AutoRag policy"));
            }
            statuses[index] = status;
        }
        reads = &reads[processed..];
    }
    Ok(())
}

fn autorag_policy_key(policy_id: &str) -> Vec<u8> {
    keyed_bytes(b"autorag\0", policy_id.as_bytes())
}

fn autorag_bucket_key(bucket: &str) -> Vec<u8> {
    autorag_policy_key(&format!("{BUCKET_AUTO_INDEX_POLICY_PREFIX}{bucket}"))
}

fn autorag_shard_key(req: &AutoRagRpcReq) -> Vec<u8> {
    match req {
        AutoRagRpcReq::GetStatus { policy_id }
        | AutoRagRpcReq::ListPolicyDlq { policy_id, .. }
        | AutoRagRpcReq::Mutate { policy_id, .. }
        | AutoRagRpcReq::DeletePolicy { policy_id }
        | AutoRagRpcReq::ReplayDlq {
            policy_id: Some(policy_id),
            ..
        } => autorag_policy_key(policy_id),
        AutoRagRpcReq::Provider { account, .. } => autorag_policy_key(account),
        AutoRagRpcReq::UpsertPolicy(p) => autorag_policy_key(&p.policy_id),
        AutoRagRpcReq::EnsureTableAndUpsertPolicy { policy, .. } => {
            autorag_policy_key(&policy.policy_id)
        }
        AutoRagRpcReq::EnqueueEvent {
            event,
            dataset_hint_id,
        } => match dataset_hint_id {
            Some(ds) => ds.to_be_bytes().to_vec(),
            None => keyed_bytes(
                b"autorag-event\0",
                if event.subject.is_empty() {
                    event.source.as_bytes()
                } else {
                    event.subject.as_bytes()
                },
            ),
        },
        AutoRagRpcReq::GetBucketAutoIndex { bucket }
        | AutoRagRpcReq::ReconcileBucketAutoIndex { bucket }
        | AutoRagRpcReq::DeleteBucketAutoIndex { bucket } => autorag_bucket_key(bucket),
        AutoRagRpcReq::PutBucketAutoIndex(req) => autorag_bucket_key(&req.bucket),
        AutoRagRpcReq::ListPolicies
        | AutoRagRpcReq::GetStatuses { .. }
        | AutoRagRpcReq::ListAllDlq { .. }
        | AutoRagRpcReq::QueueStats
        | AutoRagRpcReq::ReplayDlq {
            policy_id: None, ..
        }
        | AutoRagRpcReq::DrainNow => Vec::new(),
    }
}

pub fn unexpected_rpc_reply(expected: &'static str) -> Error {
    Error::Corruption(format!("unexpected RPC reply variant: expected {expected}").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::assert_codec_contract;

    #[test]
    fn shield_rpc_wire_codec_contract() {
        assert_codec_contract(
            &ShieldRpcReq::Status,
            encode_shield_rpc_req,
            decode_shield_rpc_req,
        );
        assert_codec_contract(
            &ShieldRpcResp::Unit,
            encode_shield_rpc_resp,
            decode_shield_rpc_resp,
        );
    }
}
