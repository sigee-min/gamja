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

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(wire: &BranchRpcError) -> model::Result<BranchRpcError> {
        let json = serde_json::to_vec(&BranchTableRpcResp::Err(wire.clone()))
            .map_err(|e| Error::OutcomeUnknown(e.to_string().into()))?;
        match serde_json::from_slice(&json)
            .map_err(|e| Error::OutcomeUnknown(e.to_string().into()))?
        {
            BranchTableRpcResp::Err(decoded) => Ok(decoded),
            other => Err(Error::corruption(format!("unexpected {other:?}"))),
        }
    }

    #[test]
    fn branch_rpc_error_uses_the_error_kind_table_and_round_trips() -> model::Result<()> {
        let cases = [
            Error::InvalidArgument("bad".into()),
            Error::invalid_input("parse", "bad"),
            Error::NotFound,
            Error::Conflict("conditional put check failed".into()),
            Error::Unauthorized,
            Error::ResourceExhausted("full".into()),
            Error::Corruption("crc".into()),
            Error::OutcomeUnknown("timeout".into()),
            Error::Io(std::io::Error::other("io")),
            Error::backend_message("boom"),
        ];
        for err in cases {
            let wire = BranchRpcError::from_model(&err);
            assert_eq!(wire.kind, err.kind().code());
            assert_eq!(
                wire.message,
                err.message().map_or_else(|| err.to_string(), str::to_owned)
            );
            let decoded = round_trip(&wire)?;
            assert_eq!(decoded, wire);
            let back = decoded.into_model();
            assert_eq!(back.kind(), err.kind(), "{err:?}");
            assert_eq!(back.to_string(), err.to_string(), "{err:?}");
        }
        for kind in ErrorKind::ALL {
            let wire = BranchRpcError::from_model(&Error::from_kind(kind, "m"));
            assert_eq!(wire.into_model().kind(), kind);
        }
        Ok(())
    }

    #[test]
    fn canonical_payload_preserves_kind_and_detail() -> model::Result<()> {
        let wire =
            BranchRpcError::from_model(&Error::Conflict("conditional put check failed".into()));
        let value =
            serde_json::to_value(&wire).map_err(|e| Error::OutcomeUnknown(e.to_string().into()))?;
        assert_eq!(value["kind"], "conflict");
        assert_eq!(value["message"], "conditional put check failed");
        Ok(())
    }

    #[test]
    fn branch_table_rpc_req_ref_is_zero_copy_and_wire_identical_for_all_ten_ops()
    -> model::Result<()> {
        use crate::table::{
            AttributeValue, ConditionExpr, FilterExpr, FusionStrategy, Item, KeyCondition,
            KeyScalar, ReturnValues, TableId, TableKey, UpdateExpr,
        };
        use std::collections::BTreeMap;

        // Stack-only borrowed view: discriminant + two references (<= 3 words).
        assert!(
            std::mem::size_of::<BranchTableRpcReqRef<'_>>() <= 3 * std::mem::size_of::<usize>()
        );

        let ctx = TableBranchContext {
            branch_name: Some("feat-zero-copy".into()),
            as_of_ms: Some(1_700_000_000_123),
        };
        let key = TableKey {
            pk: KeyScalar::String("pk-1".into()),
            sk: Some(KeyScalar::Number("42".into())),
        };
        let mut item = Item::new();
        item.insert("pk".into(), AttributeValue::S("pk-1".into()));
        item.insert("sk".into(), AttributeValue::N("42".into()));
        item.insert("blob".into(), AttributeValue::B(vec![0xAB; 4096]));

        let mut names = BTreeMap::new();
        names.insert("#v".into(), "val".into());
        let mut values = BTreeMap::new();
        values.insert(":v".into(), AttributeValue::S("updated".into()));

        let put_req = PutItemReq {
            table_id: TableId(7),
            item,
            condition: Some(ConditionExpr {
                expression: "attribute_not_exists(#v)".into(),
                expr_attr_names: names.clone(),
                expr_attr_values: BTreeMap::new(),
            }),
            return_values: ReturnValues::AllOld,
        };
        let get_req = GetItemReq {
            table_id: TableId(7),
            key: key.clone(),
            consistent_read: true,
            projection_expr: Some("#v".into()),
            expr_attr_names: names.clone(),
        };
        let update_req = UpdateItemReq {
            table_id: TableId(7),
            key: key.clone(),
            update: UpdateExpr {
                expression: "SET #v = :v".into(),
                expr_attr_names: names.clone(),
                expr_attr_values: values.clone(),
            },
            condition: None,
            return_values: ReturnValues::AllNew,
        };
        let delete_req = DeleteItemReq {
            table_id: TableId(7),
            key: key.clone(),
            condition: None,
            return_values: ReturnValues::AllOld,
        };
        let query_req = QueryReq {
            table_id: TableId(7),
            index_name: Some("idx-1".into()),
            key_condition: KeyCondition {
                expression: "pk = :v".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: values.clone(),
            },
            filter: Some(FilterExpr {
                expression: "#v = :v".into(),
                expr_attr_names: names.clone(),
                expr_attr_values: values.clone(),
            }),
            projection_expr: Some("#v".into()),
            expr_attr_names: names.clone(),
            consistent_read: false,
            scan_index_forward: true,
            limit: 50,
            exclusive_start_key: Some(key.clone()),
        };
        let scan_req = ScanReq {
            table_id: TableId(7),
            index_name: None,
            filter: None,
            projection_expr: Some("#v".into()),
            expr_attr_names: names,
            consistent_read: false,
            segment: 0,
            total_segments: 4,
            limit: 100,
            exclusive_start_key: Some(key),
        };
        let vector_req = VectorQueryReq {
            table_id: TableId(7),
            index_name: "vec-idx".into(),
            partition_key: Some(AttributeValue::S("pk-1".into())),
            vector: vec![0.25, 0.5, 0.75, 1.0],
            top_k: 10,
            nprobe: Some(4),
            oversample: Some(2),
            filter: None,
            consistent_read: false,
            include_vector: true,
            include_item: true,
        };
        let hybrid_req = HybridQueryReq {
            table_id: TableId(7),
            dense_index: Some("vec-idx".into()),
            dense_vector: Some(vec![0.1, 0.2, 0.3, 0.4]),
            sparse_index: Some("bm25-idx".into()),
            sparse_vector: Some(vec![(1, 0.9), (42, 0.4)]),
            text_query: Some("zero copy branch rpc".into()),
            fusion: FusionStrategy::Rrf { k: 60 },
            payload_filter: None,
            top_k: 10,
            nprobe: Some(2),
            ef_search: Some(32),
            consistent_read: false,
            include_item: true,
            explain: true,
        };
        let multi_vector_req = MultiVectorQueryReq {
            table_id: TableId(7),
            index_name: "mv-idx".into(),
            query_vectors: vec![vec![1.0, 0.0], vec![0.0, 1.0]],
            payload_filter: None,
            top_k: 5,
            consistent_read: false,
            include_item: true,
            explain: false,
        };

        let table_name = String::from("orders");
        let cases: [(BranchTableRpcReqRef<'_>, BranchTableRpcReq); 10] = [
            (
                BranchTableRpcReqRef::PutItem {
                    req: &put_req,
                    ctx: &ctx,
                },
                BranchTableRpcReq::PutItem {
                    req: put_req.clone(),
                    ctx: ctx.clone(),
                },
            ),
            (
                BranchTableRpcReqRef::GetItem {
                    req: &get_req,
                    ctx: &ctx,
                },
                BranchTableRpcReq::GetItem {
                    req: get_req.clone(),
                    ctx: ctx.clone(),
                },
            ),
            (
                BranchTableRpcReqRef::UpdateItem {
                    req: &update_req,
                    ctx: &ctx,
                },
                BranchTableRpcReq::UpdateItem {
                    req: update_req.clone(),
                    ctx: ctx.clone(),
                },
            ),
            (
                BranchTableRpcReqRef::DeleteItem {
                    req: &delete_req,
                    ctx: &ctx,
                },
                BranchTableRpcReq::DeleteItem {
                    req: delete_req.clone(),
                    ctx: ctx.clone(),
                },
            ),
            (
                BranchTableRpcReqRef::Query {
                    req: &query_req,
                    ctx: &ctx,
                },
                BranchTableRpcReq::Query {
                    req: query_req.clone(),
                    ctx: ctx.clone(),
                },
            ),
            (
                BranchTableRpcReqRef::Scan {
                    req: &scan_req,
                    ctx: &ctx,
                },
                BranchTableRpcReq::Scan {
                    req: scan_req.clone(),
                    ctx: ctx.clone(),
                },
            ),
            (
                BranchTableRpcReqRef::VectorQuery {
                    req: &vector_req,
                    ctx: &ctx,
                },
                BranchTableRpcReq::VectorQuery {
                    req: vector_req.clone(),
                    ctx: ctx.clone(),
                },
            ),
            (
                BranchTableRpcReqRef::HybridQuery {
                    req: &hybrid_req,
                    ctx: &ctx,
                },
                BranchTableRpcReq::HybridQuery {
                    req: hybrid_req.clone(),
                    ctx: ctx.clone(),
                },
            ),
            (
                BranchTableRpcReqRef::MultiVectorQuery {
                    req: &multi_vector_req,
                    ctx: &ctx,
                },
                BranchTableRpcReq::MultiVectorQuery {
                    req: multi_vector_req.clone(),
                    ctx: ctx.clone(),
                },
            ),
            (
                BranchTableRpcReqRef::DescribeTable {
                    ctx: &ctx,
                    table_name: &table_name,
                },
                BranchTableRpcReq::DescribeTable {
                    ctx: ctx.clone(),
                    table_name: table_name.clone(),
                },
            ),
        ];

        // Verify pointer identity: every borrowed view points directly at the caller's
        // original request & context without copying any request-owned collections.
        match cases[0].0 {
            BranchTableRpcReqRef::PutItem { req, ctx: c } => {
                assert!(std::ptr::eq(req, &put_req));
                assert!(std::ptr::eq(c, &ctx));
            }
            _ => unreachable!(),
        }
        match cases[1].0 {
            BranchTableRpcReqRef::GetItem { req, ctx: c } => {
                assert!(std::ptr::eq(req, &get_req));
                assert!(std::ptr::eq(c, &ctx));
            }
            _ => unreachable!(),
        }
        match cases[2].0 {
            BranchTableRpcReqRef::UpdateItem { req, ctx: c } => {
                assert!(std::ptr::eq(req, &update_req));
                assert!(std::ptr::eq(c, &ctx));
            }
            _ => unreachable!(),
        }
        match cases[3].0 {
            BranchTableRpcReqRef::DeleteItem { req, ctx: c } => {
                assert!(std::ptr::eq(req, &delete_req));
                assert!(std::ptr::eq(c, &ctx));
            }
            _ => unreachable!(),
        }
        match cases[4].0 {
            BranchTableRpcReqRef::Query { req, ctx: c } => {
                assert!(std::ptr::eq(req, &query_req));
                assert!(std::ptr::eq(c, &ctx));
            }
            _ => unreachable!(),
        }
        match cases[5].0 {
            BranchTableRpcReqRef::Scan { req, ctx: c } => {
                assert!(std::ptr::eq(req, &scan_req));
                assert!(std::ptr::eq(c, &ctx));
            }
            _ => unreachable!(),
        }
        match cases[6].0 {
            BranchTableRpcReqRef::VectorQuery { req, ctx: c } => {
                assert!(std::ptr::eq(req, &vector_req));
                assert!(std::ptr::eq(c, &ctx));
            }
            _ => unreachable!(),
        }
        match cases[7].0 {
            BranchTableRpcReqRef::HybridQuery { req, ctx: c } => {
                assert!(std::ptr::eq(req, &hybrid_req));
                assert!(std::ptr::eq(c, &ctx));
            }
            _ => unreachable!(),
        }
        match cases[8].0 {
            BranchTableRpcReqRef::MultiVectorQuery { req, ctx: c } => {
                assert!(std::ptr::eq(req, &multi_vector_req));
                assert!(std::ptr::eq(c, &ctx));
            }
            _ => unreachable!(),
        }

        match cases[9].0 {
            BranchTableRpcReqRef::DescribeTable {
                ctx: c,
                table_name: n,
            } => {
                assert!(std::ptr::eq(c, &ctx));
                assert!(std::ptr::eq(n, &table_name));
            }
            _ => unreachable!(),
        }

        for (borrowed, owned) in cases {
            let direct_owned_wire = encode_rpc_wire(Magic::BranchTableRpcWire, &owned)?;
            let borrowed_wire = encode_branch_table_rpc_req(borrowed)?;
            let from_owned_ref_wire = encode_branch_table_rpc_req(&owned)?;
            let as_ref_wire = encode_branch_table_rpc_req(owned.as_ref())?;

            assert_eq!(borrowed_wire, direct_owned_wire);
            assert_eq!(from_owned_ref_wire, direct_owned_wire);
            assert_eq!(as_ref_wire, direct_owned_wire);

            let decoded = decode_branch_table_rpc_req(&borrowed_wire)?;
            assert_eq!(decoded, owned);
        }
        let schema =
            crate::table::platform_specs::csi_volumes_spec().to_table_schema(TableId(7), 1)?;
        let response = BranchTableRpcResp::TableSchema(Box::new(schema));
        let wire = encode_branch_table_rpc_resp(&response)?;
        assert_eq!(decode_branch_table_rpc_resp(&wire)?, response);
        Ok(())
    }
}
