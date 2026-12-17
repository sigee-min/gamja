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

/// Wire request routed to [`PATH_BRANCH_TABLE_CALL`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum BranchTableRpcReq {
    PutItem {
        req: PutItemReq,
        ctx: TableBranchContext,
    },
    GetItem {
        req: GetItemReq,
        ctx: TableBranchContext,
    },
    UpdateItem {
        req: UpdateItemReq,
        ctx: TableBranchContext,
    },
    DeleteItem {
        req: DeleteItemReq,
        ctx: TableBranchContext,
    },
    Query {
        req: QueryReq,
        ctx: TableBranchContext,
    },
    Scan {
        req: ScanReq,
        ctx: TableBranchContext,
    },
    VectorQuery {
        req: VectorQueryReq,
        ctx: TableBranchContext,
    },
    HybridQuery {
        req: HybridQueryReq,
        ctx: TableBranchContext,
    },
    MultiVectorQuery {
        req: MultiVectorQueryReq,
        ctx: TableBranchContext,
    },
    DescribeTable {
        ctx: TableBranchContext,
        table_name: String,
    },
    Gsi(Box<BranchGsiRequest>),
    Fork(Box<TableForkRequest>),
}

/// Borrowed wire request view routed to [`PATH_BRANCH_TABLE_CALL`].
///
/// Serializes bit-for-bit identically to [`BranchTableRpcReq`] without cloning
/// the underlying request or branch context payloads.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub enum BranchTableRpcReqRef<'a> {
    PutItem {
        req: &'a PutItemReq,
        ctx: &'a TableBranchContext,
    },
    GetItem {
        req: &'a GetItemReq,
        ctx: &'a TableBranchContext,
    },
    UpdateItem {
        req: &'a UpdateItemReq,
        ctx: &'a TableBranchContext,
    },
    DeleteItem {
        req: &'a DeleteItemReq,
        ctx: &'a TableBranchContext,
    },
    Query {
        req: &'a QueryReq,
        ctx: &'a TableBranchContext,
    },
    Scan {
        req: &'a ScanReq,
        ctx: &'a TableBranchContext,
    },
    VectorQuery {
        req: &'a VectorQueryReq,
        ctx: &'a TableBranchContext,
    },
    HybridQuery {
        req: &'a HybridQueryReq,
        ctx: &'a TableBranchContext,
    },
    MultiVectorQuery {
        req: &'a MultiVectorQueryReq,
        ctx: &'a TableBranchContext,
    },
    DescribeTable {
        ctx: &'a TableBranchContext,
        table_name: &'a String,
    },
    Gsi(&'a BranchGsiRequest),
    Fork(&'a TableForkRequest),
}

impl BranchTableRpcReq {
    /// Canonical `:7000` RPC route path for branch-qualified table operations.
    pub const fn rpc_path(&self) -> &'static str {
        PATH_BRANCH_TABLE_CALL
    }

    /// Borrow this owned wire request as a zero-copy [`BranchTableRpcReqRef`].
    pub fn as_ref(&self) -> BranchTableRpcReqRef<'_> {
        match self {
            Self::Fork(req) => BranchTableRpcReqRef::Fork(req),
            Self::Gsi(req) => BranchTableRpcReqRef::Gsi(req),
            Self::PutItem { req, ctx } => BranchTableRpcReqRef::PutItem { req, ctx },
            Self::GetItem { req, ctx } => BranchTableRpcReqRef::GetItem { req, ctx },
            Self::UpdateItem { req, ctx } => BranchTableRpcReqRef::UpdateItem { req, ctx },
            Self::DeleteItem { req, ctx } => BranchTableRpcReqRef::DeleteItem { req, ctx },
            Self::Query { req, ctx } => BranchTableRpcReqRef::Query { req, ctx },
            Self::Scan { req, ctx } => BranchTableRpcReqRef::Scan { req, ctx },
            Self::VectorQuery { req, ctx } => BranchTableRpcReqRef::VectorQuery { req, ctx },
            Self::HybridQuery { req, ctx } => BranchTableRpcReqRef::HybridQuery { req, ctx },
            Self::MultiVectorQuery { req, ctx } => {
                BranchTableRpcReqRef::MultiVectorQuery { req, ctx }
            }
            Self::DescribeTable { ctx, table_name } => {
                BranchTableRpcReqRef::DescribeTable { ctx, table_name }
            }
        }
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

/// Wire response tunneled over `/v1/branch/table`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum BranchTableRpcResp {
    PutItem(PutItemResp),
    GetItem(GetItemResp),
    UpdateItem(UpdateItemResp),
    DeleteItem(DeleteItemResp),
    Query(QueryResp),
    Scan(ScanResp),
    VectorQuery(VectorQueryResp),
    HybridQuery(HybridQueryResp),
    MultiVectorQuery(MultiVectorQueryResp),
    Err(BranchRpcError),
    TableSchema(Box<TableSchema>),
    Gsi(BranchGsiReply),
    Fork,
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

