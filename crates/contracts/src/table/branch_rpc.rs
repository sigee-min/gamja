#![forbid(unsafe_code)]
//! Binary `:7000` RPC wire contract for branch-qualified table & vector operations
//! exchanged between `gamja-gw-table` / `gamja-console` / `gamja-controller` and `gamja-agent`.

use super::{QueryReq, TableBranchContext, TableSchema};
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

/// Single contract for the nine contextual branch-qualified table operations.
///
/// Format: `(Variant, port_method, ReqTy, RespTy, exec_mode)`.
#[macro_export]
macro_rules! for_each_branch_table_op {
    ($cb:ident $(, $($args:tt)*)?) => {
        $cb! {
            $($($args)*;)?
            (PutItem, put_item_branch, $crate::table::PutItemReq, $crate::table::PutItemResp, write),
            (GetItem, get_item_branch, $crate::table::GetItemReq, $crate::table::GetItemResp, read),
            (UpdateItem, update_item_branch, $crate::table::UpdateItemReq, $crate::table::UpdateItemResp, write),
            (DeleteItem, delete_item_branch, $crate::table::DeleteItemReq, $crate::table::DeleteItemResp, write),
            (Query, query_branch, $crate::table::QueryReq, $crate::table::QueryResp, read),
            (Scan, scan_branch, $crate::table::ScanReq, $crate::table::ScanResp, read),
            (VectorQuery, vector_query_branch, $crate::table::VectorQueryReq, $crate::table::VectorQueryResp, vector),
            (HybridQuery, hybrid_query_branch, $crate::table::HybridQueryReq, $crate::table::HybridQueryResp, vector),
            (MultiVectorQuery, multi_vector_query_branch, $crate::table::MultiVectorQueryReq, $crate::table::MultiVectorQueryResp, vector),
        }
    };
}

macro_rules! define_branch_table_rpc {
    ($(($var:ident, $method:ident, $req_ty:ty, $resp_ty:ty, $mode:ident),)+) => {
        /// Wire request routed to [`PATH_BRANCH_TABLE_CALL`].
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        pub enum BranchTableRpcReq {
            $($var { req: $req_ty, ctx: TableBranchContext },)+
            DescribeTable { ctx: TableBranchContext, table_name: String },
            Gsi(Box<BranchGsiRequest>),
            Fork(Box<TableForkRequest>),
        }

        /// Borrowed wire request view routed to [`PATH_BRANCH_TABLE_CALL`].
        ///
        /// Serializes bit-for-bit identically to [`BranchTableRpcReq`] without cloning
        /// the underlying request or branch context payloads.
        #[derive(Clone, Copy, Debug, PartialEq, Serialize)]
        pub enum BranchTableRpcReqRef<'a> {
            $($var { req: &'a $req_ty, ctx: &'a TableBranchContext },)+
            DescribeTable { ctx: &'a TableBranchContext, table_name: &'a String },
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
                    $(Self::$var { req, ctx } => BranchTableRpcReqRef::$var { req, ctx },)+
                    Self::DescribeTable { ctx, table_name } => {
                        BranchTableRpcReqRef::DescribeTable { ctx, table_name }
                    }
                    Self::Gsi(req) => BranchTableRpcReqRef::Gsi(req),
                    Self::Fork(req) => BranchTableRpcReqRef::Fork(req),
                }
            }
        }

        /// Wire response tunneled over `/v1/branch/table`.
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        pub enum BranchTableRpcResp {
            $($var($resp_ty),)+
            Err(BranchRpcError),
            TableSchema(Box<TableSchema>),
            Gsi(BranchGsiReply),
            Fork,
        }

        /// Request-to-reply pairing for the nine contextual branch-qualified table operations.
        pub trait BranchTableOp {
            type Response: TryFrom<BranchTableRpcResp, Error = Error>;

            fn as_branch_rpc<'a>(&'a self, ctx: &'a TableBranchContext) -> BranchTableRpcReqRef<'a>;
        }

        $(
            impl BranchTableOp for $req_ty {
                type Response = $resp_ty;

                fn as_branch_rpc<'a>(
                    &'a self,
                    ctx: &'a TableBranchContext,
                ) -> BranchTableRpcReqRef<'a> {
                    BranchTableRpcReqRef::$var { req: self, ctx }
                }
            }

            impl TryFrom<BranchTableRpcResp> for $resp_ty {
                type Error = Error;

                fn try_from(resp: BranchTableRpcResp) -> Result<Self> {
                    match resp {
                        BranchTableRpcResp::$var(r) => Ok(r),
                        BranchTableRpcResp::Err(err) => Err(err.into_model()),
                        _ => Err(Error::backend_message(concat!(
                            "unexpected branch ",
                            stringify!($var),
                            " response"
                        ))),
                    }
                }
            }
        )+
    };
}

for_each_branch_table_op!(define_branch_table_rpc);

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_table_op_wire_identity_and_reply_pairing() {
        let ctx = TableBranchContext {
            branch_name: Some("br-1".into()),
            as_of_ms: None,
        };
        const CASES: &str = r#"PutItem|{"table_id":7,"item":{},"condition":null,"return_values":"None"}|{"attributes":null}
GetItem|{"table_id":7,"key":{"pk":{"String":"p"},"sk":null},"consistent_read":false,"projection_expr":null,"expr_attr_names":{}}|{"item":null}
UpdateItem|{"table_id":7,"key":{"pk":{"String":"p"},"sk":null},"update":{"expression":"","expr_attr_names":{},"expr_attr_values":{}},"condition":null,"return_values":"None"}|{"attributes":null}
DeleteItem|{"table_id":7,"key":{"pk":{"String":"p"},"sk":null},"condition":null,"return_values":"None"}|{"attributes":null}
Query|{"table_id":7,"index_name":null,"key_condition":{"expression":"","expr_attr_names":{},"expr_attr_values":{}},"filter":null,"projection_expr":null,"expr_attr_names":{},"consistent_read":false,"scan_index_forward":true,"limit":1,"exclusive_start_key":null}|{"items":[],"last_evaluated_key":null,"scanned_count":0}
Scan|{"table_id":7,"index_name":null,"filter":null,"projection_expr":null,"expr_attr_names":{},"consistent_read":false,"segment":0,"total_segments":1,"limit":1,"exclusive_start_key":null}|{"items":[],"last_evaluated_key":null,"scanned_count":0}
VectorQuery|{"table_id":7,"index_name":"","partition_key":null,"vector":[],"top_k":1,"nprobe":null,"oversample":null,"filter":null,"consistent_read":false,"include_vector":false,"include_item":false}|{"hits":[],"probed_lists":0}
HybridQuery|{"table_id":7}|{"items":[],"plan":null}
MultiVectorQuery|{"table_id":7,"index_name":"","query_vectors":[]}|{"items":[],"plan":null}"#;
        let rows: Vec<Vec<&str>> = CASES.lines().map(|l| l.split('|').collect()).collect();
        macro_rules! check_all {
            ($(($var:ident, $method:ident, $req_ty:ty, $resp_ty:ty, $mode:ident),)+) => {
                $(
                    let r = rows.iter().find(|r| r[0] == stringify!($var)).unwrap();
                    let req: $req_ty = serde_json::from_str(r[1]).unwrap();
                    let resp: $resp_ty = serde_json::from_str(r[2]).unwrap();
                    let owned = BranchTableRpcReq::$var { req: req.clone(), ctx: ctx.clone() };
                    assert_eq!(encode_branch_table_rpc_req(req.as_branch_rpc(&ctx)).unwrap(), encode_branch_table_rpc_req(owned.as_ref()).unwrap());
                    assert_eq!(<$resp_ty>::try_from(BranchTableRpcResp::$var(resp.clone())).unwrap(), resp);
                    let err = <$resp_ty>::try_from(BranchTableRpcResp::Fork).unwrap_err();
                    assert!(matches!(err, Error::Backend(ref b) if b.to_string() == concat!("unexpected branch ", stringify!($var), " response")));
                    let dom = <$resp_ty>::try_from(BranchTableRpcResp::Err(BranchRpcError::from_model(&Error::NotFound))).unwrap_err();
                    assert!(matches!(dom, Error::NotFound));
                )+
            };
        }
        for_each_branch_table_op!(check_all);
    }
}
