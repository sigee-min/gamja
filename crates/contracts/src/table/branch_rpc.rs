#![forbid(unsafe_code)]
//! Binary `:7000` RPC wire contract for branch-qualified table & vector operations
//! exchanged between `gamja-gw-table` / `gamja-console` / `gamja-controller` and `gamja-agent`.

use super::{
    DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp,
    MultiVectorQueryReq, MultiVectorQueryResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
    ScanReq, ScanResp, TableBranchContext, TableSchema, UpdateItemReq, UpdateItemResp,
    VectorQueryReq, VectorQueryResp,
};
use crate::rpc_wire::{decode_rpc_wire, encode_rpc_wire};
use model::{Error, ErrorKind, Result, binary::Magic};
use serde::{Deserialize, Serialize};

/// Canonical `:7000` multiplexed RPC path for branch-qualified Table & Vector operations.
pub const PATH_BRANCH_TABLE_CALL: &str = "/v1/branch/table";

/// A fork is common across groups, while generations are owner-local.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchGsiPin {
    pub fork_ms: u64,
    pub created_ms: u64,
    pub base: u64,
    pub overlay: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BranchGsiRequest {
    pub table: super::TableId,
    pub schema: u64,
    pub selector: crate::branch::BranchSelector,
    pub group: super::ReplicaGroupId,
    pub epoch: u64,
    pub op: BranchGsiOp,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum BranchGsiOp {
    Pin,
    Delta { query: Box<QueryReq>, limit: usize },
    Rows(Vec<super::TableKey>),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BranchGsiReply {
    pub group: super::ReplicaGroupId,
    pub pin: BranchGsiPin,
    pub data: BranchGsiData,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum BranchGsiData {
    Pin,
    /// Physical secondary + base key and live membership (false masks inherited).
    Delta {
        entries: Vec<(Vec<u8>, bool)>,
        exhausted: bool,
    },
    Rows(Vec<Option<super::Item>>),
}

/// Agent-only catalog operations for the physical owners of a table fork.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TableForkRequest {
    pub hold: super::decision::BranchReservation,
    pub target: super::decision::DecisionAuthority,
    pub epoch: u64,
    pub revision: u64,
    pub op: TableForkOp,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum TableForkOp {
    Create(crate::branch::CreateBranchReq),
    Verify(crate::branch::CreateBranchReq),
    Release(crate::branch::DeleteBranchReq),
}

/// Typed branch-qualified table RPC operation derived from the single branch RPC declaration.
pub trait BranchTableOp {
    /// Operation name for diagnostic error messages.
    const NAME: &'static str;
    /// Typed response payload paired with this request.
    type Resp;

    /// Borrow this request alongside `ctx` as a zero-copy [`BranchTableRpcReqRef`].
    fn as_branch_rpc_req<'a>(&'a self, ctx: &'a TableBranchContext) -> BranchTableRpcReqRef<'a>;

    /// Extract the paired response payload or fail closed on variant mismatch.
    fn decode_branch_rpc_resp(resp: BranchTableRpcResp) -> Result<Self::Resp>;
}

macro_rules! define_branch_table_rpc {
    (
        ctx { $( $cvar:ident => $cty:ty => $crty:ty, )* }
        extra {
            DescribeTable { ctx: TableBranchContext, table_name: String },
            $( $evar:ident => $ety:ty, )*
        }
    ) => {
        /// Wire request routed to [`PATH_BRANCH_TABLE_CALL`].
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        pub enum BranchTableRpcReq {
            $( $cvar { req: $cty, ctx: TableBranchContext }, )*
            DescribeTable { ctx: TableBranchContext, table_name: String },
            $( $evar(Box<$ety>), )*
        }

        /// Borrowed wire request view routed to [`PATH_BRANCH_TABLE_CALL`].
        ///
        /// Serializes bit-for-bit identically to [`BranchTableRpcReq`] without cloning
        /// the underlying request or branch context payloads.
        #[derive(Clone, Copy, Debug, PartialEq, Serialize)]
        pub enum BranchTableRpcReqRef<'a> {
            $( $cvar { req: &'a $cty, ctx: &'a TableBranchContext }, )*
            DescribeTable { ctx: &'a TableBranchContext, table_name: &'a String },
            $( $evar(&'a $ety), )*
        }

        /// Wire response tunneled over `/v1/branch/table`.
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        pub enum BranchTableRpcResp {
            $( $cvar($crty), )*
            Err(BranchRpcError),
            TableSchema(Box<TableSchema>),
            Gsi(BranchGsiReply),
            Fork,
        }

        impl BranchTableRpcReq {
            /// Canonical `:7000` RPC route path for branch-qualified table operations.
            pub const fn rpc_path(&self) -> &'static str {
                PATH_BRANCH_TABLE_CALL
            }

            /// Borrow this owned wire request as a zero-copy [`BranchTableRpcReqRef`].
            pub fn as_ref(&self) -> BranchTableRpcReqRef<'_> {
                match self {
                    $( Self::$cvar { req, ctx } => BranchTableRpcReqRef::$cvar { req, ctx }, )*
                    Self::DescribeTable { ctx, table_name } => {
                        BranchTableRpcReqRef::DescribeTable { ctx, table_name }
                    }
                    $( Self::$evar(req) => BranchTableRpcReqRef::$evar(req), )*
                }
            }
        }

        $(
            impl BranchTableOp for $cty {
                const NAME: &'static str = stringify!($cvar);
                type Resp = $crty;

                fn as_branch_rpc_req<'a>(
                    &'a self,
                    ctx: &'a TableBranchContext,
                ) -> BranchTableRpcReqRef<'a> {
                    BranchTableRpcReqRef::$cvar { req: self, ctx }
                }

                fn decode_branch_rpc_resp(resp: BranchTableRpcResp) -> Result<Self::Resp> {
                    match resp {
                        BranchTableRpcResp::$cvar(r) => Ok(r),
                        BranchTableRpcResp::Err(err) => Err(err.into_model()),
                        _ => Err(Error::backend_message(concat!(
                            "unexpected branch ",
                            stringify!($cvar),
                            " response"
                        ))),
                    }
                }
            }
        )*
    };
}

define_branch_table_rpc! {
    ctx {
        PutItem => PutItemReq => PutItemResp,
        GetItem => GetItemReq => GetItemResp,
        UpdateItem => UpdateItemReq => UpdateItemResp,
        DeleteItem => DeleteItemReq => DeleteItemResp,
        Query => QueryReq => QueryResp,
        Scan => ScanReq => ScanResp,
        VectorQuery => VectorQueryReq => VectorQueryResp,
        HybridQuery => HybridQueryReq => HybridQueryResp,
        MultiVectorQuery => MultiVectorQueryReq => MultiVectorQueryResp,
    }
    extra {
        DescribeTable { ctx: TableBranchContext, table_name: String },
        Gsi => BranchGsiRequest,
        Fork => TableForkRequest,
    }
}

impl<'a> From<&'a BranchTableRpcReq> for BranchTableRpcReqRef<'a> {
    fn from(req: &'a BranchTableRpcReq) -> Self {
        req.as_ref()
    }
}

impl<'a> From<&BranchTableRpcReqRef<'a>> for BranchTableRpcReqRef<'a> {
    fn from(req: &BranchTableRpcReqRef<'a>) -> Self {
        *req
    }
}

/// Structured wire error preserving [`model::Error`] classification across the state channel.
///
/// `kind` is [`ErrorKind::code`] and `message` is the bare detail ([`Error::message`], or the Display
/// text for kinds without one).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchRpcError {
    pub kind: String,
    pub message: String,
}

impl BranchRpcError {
    /// Encode a domain [`model::Error`] for the wire.
    pub fn from_model(err: &Error) -> Self {
        Self {
            kind: err.kind().code().to_owned(),
            message: err.message().map_or_else(|| err.to_string(), str::to_owned),
        }
    }

    /// Decode back into the domain error. Unknown kinds decode as [`ErrorKind::Backend`].
    pub fn into_model(self) -> Error {
        let kind = ErrorKind::from_code(&self.kind).unwrap_or(ErrorKind::Backend);
        Error::from_kind(kind, self.message)
    }
}

pub fn encode_branch_table_rpc_req<'a>(
    req: impl Into<BranchTableRpcReqRef<'a>>,
) -> Result<Vec<u8>> {
    let req = req.into();
    encode_rpc_wire(Magic::BranchTableRpcWire, &req)
}

pub fn decode_branch_table_rpc_req(bytes: &[u8]) -> Result<BranchTableRpcReq> {
    decode_rpc_wire(Magic::BranchTableRpcWire, bytes)
}

pub fn encode_branch_table_rpc_resp(resp: &BranchTableRpcResp) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::BranchTableRpcWire, resp)
}

pub fn decode_branch_table_rpc_resp(bytes: &[u8]) -> Result<BranchTableRpcResp> {
    decode_rpc_wire(Magic::BranchTableRpcWire, bytes)
}
