//! Typed BLAKE3-sealed binary `:7000` extension RPC clients and Shield wire DTOs
//! for branch, table-branch, projection, AutoRAG, and Shield services.

pub mod handlers;
pub mod live_events;
#[cfg(feature = "rdb")]
pub mod rdb;
pub use live_events::{
    AsyncLiveEventPublisher, LiveEventsClient, LiveEventsRpcExtension, LiveEventsRpcHandler,
    PATH_LIVE_EVENTS_POLL, PATH_LIVE_EVENTS_PUBLISH,
};

use crate::{
    client::{Connection, Target},
    control::{RestoreWormRequest, SealWormRequest},
};
use contracts::{
    events::CloudEvent,
    rpc_wire::MAX_EXT_RPC_WIRE_BYTES,
    security_shield::{QuarantinedPrincipal, ShieldPolicy, ShieldStatusReply},
};
use model::{Error, Result, binary::Magic};
use serde::{Deserialize, Serialize};
use std::marker::PhantomData;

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

/// Generic keep-alive binary `:7000` extension RPC client parameterized by service marker `S`.
pub struct ExtRpcClient<S> {
    pub(super) target: Target,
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
            target: Target::Direct(connection),
            _service: PhantomData,
        }
    }

    pub(crate) fn from_pool(pool: crate::AgentPool) -> Self {
        Self {
            target: Target::Pooled(pool),
            _service: PhantomData,
        }
    }

    pub fn shares_connection(&self, other: &Self) -> bool {
        self.target.shares_connection(&other.target)
    }

    #[cfg(all(feature = "object", feature = "block"))]
    pub(super) fn fanout(&self, req: &S::Req) -> Result<Vec<S::Resp>>
    where
        S: ExtRpcBinding,
    {
        S::fanout(&self.target, req)
    }

    #[cfg(feature = "table")]
    pub(super) fn fanout_covered(&self, req: &S::Req) -> Result<Vec<S::Resp>>
    where
        S: ExtRpcBinding,
    {
        S::fanout_covered(&self.target, req)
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

    fn call(target: &Target, req: &Self::Req) -> Result<Self::Resp> {
        target.call_binary(
            Self::rpc_path(req),
            req,
            MAX_EXT_RPC_WIRE_BYTES,
            Self::encode_req,
            Self::decode_resp,
        )
    }

    #[cfg(feature = "table")]
    fn call_on(connection: &Connection, req: &Self::Req) -> Result<Self::Resp> {
        connection.call_binary(
            Self::rpc_path(req),
            req,
            MAX_EXT_RPC_WIRE_BYTES,
            Self::encode_req,
            Self::decode_resp,
        )
    }

    #[cfg(feature = "table")]
    fn call_keyed(target: &Target, key: &[u8], req: &Self::Req) -> Result<Self::Resp> {
        target.call_binary_keyed(
            key,
            Self::rpc_path(req),
            req,
            MAX_EXT_RPC_WIRE_BYTES,
            Self::encode_req,
            Self::decode_resp,
        )
    }

    #[cfg(all(feature = "object", feature = "block"))]
    fn fanout(target: &Target, req: &Self::Req) -> Result<Vec<Self::Resp>> {
        target.fanout_binary(
            Self::rpc_path(req),
            req,
            MAX_EXT_RPC_WIRE_BYTES,
            Self::encode_req,
            Self::decode_resp,
        )
    }

    #[cfg(feature = "table")]
    fn fanout_covered(target: &Target, req: &Self::Req) -> Result<Vec<Self::Resp>> {
        target.fanout_covered_binary(
            Self::rpc_path(req),
            req,
            MAX_EXT_RPC_WIRE_BYTES,
            Self::encode_req,
            Self::decode_resp,
        )
    }
}

#[cfg(feature = "table")]
macro_rules! fanout_pages {
    ($client:expr, $req:expr, $var:path, $label:literal) => {
        fanout_pages!(@map $client.fanout($req)?, $var, $label)
    };
    (covered $client:expr, $req:expr, $var:path, $label:literal) => {
        fanout_pages!(@map $client.fanout_covered($req)?, $var, $label)
    };
    (@map $pages:expr, $var:path, $label:literal) => {
        $pages.into_iter().map(|page| match page {
            $var(v) => Ok(v),
            _ => Err(unexpected_rpc_reply($label)),
        })
    };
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
    ShieldClient,
    ShieldService,
    ShieldRpcReq,
    ShieldRpcResp,
    encode_shield_rpc_req,
    decode_shield_rpc_req,
    encode_shield_rpc_resp,
    decode_shield_rpc_resp
);

pub(super) use ext_rpc_service;

impl ShieldClient {
    pub fn call(&self, req: &ShieldRpcReq) -> Result<ShieldRpcResp> {
        ShieldService::call(&self.target, req)
    }
}

crate::cfg_items! {
    feature = "object" => {
        use contracts::table::{
            BranchTableRpcReq, BranchTableRpcReqRef, BranchTableRpcResp, PATH_BRANCH_TABLE_CALL,
            decode_branch_table_rpc_req, decode_branch_table_rpc_resp, encode_branch_table_rpc_req,
            encode_branch_table_rpc_resp,
        };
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

        impl BranchTableClient {
            pub fn call<'a>(&self, req: impl Into<BranchTableRpcReqRef<'a>>) -> Result<BranchTableRpcResp> {
                let req = req.into();
                self.target.call_binary(
                    PATH_BRANCH_TABLE_CALL,
                    &req,
                    MAX_EXT_RPC_WIRE_BYTES,
                    |r| encode_branch_table_rpc_req(*r),
                    BranchTableService::decode_resp,
                )
            }
        }
    }
    all(feature = "object", feature = "block") => {
        use crate::client::shard_key;
        use std::collections::{BTreeMap, btree_map::Entry};
        use contracts::{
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
        };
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
            BranchClient,
            BranchService,
            BranchRpcReq,
            BranchRpcResp,
            encode_branch_rpc_req,
            decode_branch_rpc_req,
            encode_branch_rpc_resp,
            decode_branch_rpc_resp
        );

        impl BranchClient {
            pub fn call(&self, req: &BranchRpcReq) -> Result<BranchRpcResp> {
                match req {
                    BranchRpcReq::ListBranches { .. } => {
                        let mut by_id = BTreeMap::new();
                        for items in fanout_pages!(self, req, BranchRpcResp::Branches, "Branches") {
                            for item in items? {
                                // Partitioned forks can report different local generations
                                // and overlay counts, but must agree on identity.
                                match by_id.entry(item.branch_id.clone()) {
                                    Entry::Vacant(slot) => {
                                        slot.insert(item);
                                    }
                                    Entry::Occupied(slot) => {
                                        let p = slot.get();
                                        if p.owner != item.owner
                                            || p.scope != item.scope
                                            || p.parent_branch != item.parent_branch
                                            || p.created_at_ms != item.created_at_ms
                                            || p.status != item.status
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
                        for items in fanout_pages!(self, req, BranchRpcResp::BlockVolumes, "BlockVolumes") {
                            for item in items? {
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
                BranchRpcReq::GetBranch(id) => shard_key(&[b"branch", id.as_bytes()]),
                BranchRpcReq::CreateBranch(r) => shard_key(&[b"branch", r.branch_id.as_bytes()]),
                BranchRpcReq::DiffBranches(r) => shard_key(&[b"branch", r.source_branch.as_bytes()]),
                BranchRpcReq::MergeBranch(r) => shard_key(&[b"branch", r.source_branch.as_bytes()]),
                BranchRpcReq::DeleteBranch(r) => shard_key(&[b"branch", r.branch_id.as_bytes()]),
                BranchRpcReq::GetBlockVolume(vol) => shard_key(&[b"block", vol.to_hex().as_bytes()]),
                BranchRpcReq::CreateBlockSnapshot(r) => {
                    shard_key(&[b"block", r.source_volume.to_hex().as_bytes()])
                }
                BranchRpcReq::RestoreBlockSnapshot(r) => shard_key(&[b"block", r.volume_id.as_bytes()]),
                BranchRpcReq::ListBranches { .. }
                | BranchRpcReq::ListBlockVolumes
                | BranchRpcReq::ResolveAsOf(_) => Vec::new(),
            }
        }
    }
    feature = "files" => {
        mod projection;
        pub use projection::{ProjectionClient, ProjectionService};
    }
    feature = "table" => {
        mod autorag;
        pub mod stack;
        pub use autorag::{AutoRagClient, AutoRagService};
        pub use contracts::auto_rag::rpc::{PATH_AUTORAG_ADMIN, PATH_AUTORAG_EVENT, PATH_AUTORAG_READ};
    }
}

pub fn unexpected_rpc_reply(expected: &'static str) -> Error {
    Error::Corruption(format!("unexpected RPC reply variant: expected {expected}").into())
}
