//! Bidirectional binary wire layouts for Table RPC request and response payloads
//! (CRUD, Query/Scan, Batch, 2PC, Vector, Hybrid/Multi-Vector, CDC, Metrics, and GSI).

use super::{
    Reader, Writer,
    batch::WireSink,
    frame::{WireCodec, wire_enum, wire_struct, wire_tag_enum},
};
use crate::table::{
    dto::{
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchGetTableItems, BatchGetTableKeys,
        BatchWriteOp, BatchWriteReq, BatchWriteResp, BatchWriteTableOps, CdcEventKind,
        CommitTransactReq, CompactVectorsReq, CompactVectorsResp, MAX_BATCH_GET_ITEMS,
        MAX_BATCH_WRITE_ITEMS, MAX_CDC_POLL_LIMIT, MAX_TRANSACT_WRITE_ITEMS, MAX_VECTOR_TOP_K,
        PollCdcReq, PollCdcResp, PrepareTransactReq, PrepareTransactResp, TableMetricsSnapshot,
        TableStreamRecord, TransactWriteAction, TransactWriteReq, TransactWriteResp,
        VectorQueryReq, VectorQueryResp, VectorSearchHit,
    },
    dto_gsi::{ApplyGsiBatchReq, GsiMutation, MAX_GSI_MUTATIONS_PER_BATCH},
    dto_hybrid::{
        ExecutionPath, FusionStrategy, HybridQueryReq, HybridQueryResp, HybridScoredItem,
        MAX_PAYLOAD_LIST_LEN, MAX_PAYLOAD_PREDICATE_DEPTH, MAX_PAYLOAD_STR_BYTES,
        MAX_TEXT_QUERY_BYTES, MultiVectorQueryReq, MultiVectorQueryResp, PayloadPredicate,
        PayloadValue, QueryPlanInfo,
    },
    expr::{
        ConditionExpr, DeleteItemReq, DeleteItemResp, FilterExpr, GetItemReq, GetItemResp,
        KeyCondition, MAX_EXPR_ATTR_NAMES, MAX_EXPR_ATTR_VALUES, MAX_QUERY_LIMIT, PutItemReq,
        PutItemResp, QueryReq, QueryResp, ReturnValues, ScanReq, ScanResp, UpdateExpr,
        UpdateItemReq, UpdateItemResp,
    },
    item::{
        AttributeValue, MAX_MULTI_VECTOR_DIM, MAX_MULTI_VECTOR_TOKENS, MAX_PLATFORM_ITEM_BYTES,
        MAX_SPARSE_TERMS,
    },
    schema::{MAX_STREAM_GENERATIONS, MAX_VECTOR_DIMENSION, StreamGeneration},
};
use model::{Error, Result};
use std::collections::BTreeMap;

// -- Shared expression & batch helpers ---------------------------------------

impl<B: WireSink> Writer<'_, B> {
    pub(crate) fn write_names_map(&mut self, map: &BTreeMap<String, String>) -> Result<()> {
        self.len_u32(map.len(), "expression attribute names")?;
        for (k, v) in map {
            self.str(k)?;
            self.str(v)?;
        }
        Ok(())
    }

    pub(super) fn write_batch_entry(
        &mut self,
        entry: &BatchGetTableKeys,
        keys: &[crate::table::TableKey],
    ) -> Result<()> {
        entry.table_id.wire_encode(self)?;
        self.vec(keys, |w, k| k.wire_encode(w))?;
        self.bool(entry.consistent_read);
        self.opt(entry.projection_expr.as_deref(), |w, s| w.str(s))?;
        self.write_names_map(&entry.expr_attr_names)
    }

    fn write_expr_parts(
        &mut self,
        expr: &str,
        names: &BTreeMap<String, String>,
        values: &BTreeMap<String, AttributeValue>,
    ) -> Result<()> {
        self.str(expr)?;
        self.write_names_map(names)?;
        self.len_u32(values.len(), "expression attribute values")?;
        for (k, v) in values {
            self.str(k)?;
            self.write_attr(v, 0)?;
        }
        Ok(())
    }
}

type ExprParts = (
    String,
    BTreeMap<String, String>,
    BTreeMap<String, AttributeValue>,
);

impl Reader<'_> {
    pub(crate) fn read_names_map(&mut self) -> Result<BTreeMap<String, String>> {
        let len = self.u32()? as usize;
        if len > MAX_EXPR_ATTR_NAMES || len > self.buf.len() {
            return Err(Error::corruption("expression attr names map exceeds bound"));
        }
        let mut map = BTreeMap::new();
        for _ in 0..len {
            let (k, v) = (self.str(255)?, self.str(255)?);
            if map.insert(k, v).is_some() {
                return Err(Error::corruption("duplicate expression attr name key"));
            }
        }
        Ok(map)
    }

    fn read_expr_parts(&mut self) -> Result<ExprParts> {
        let expression = self.str(4096)?;
        let names = self.read_names_map()?;
        let vlen = self.u32()? as usize;
        if vlen > MAX_EXPR_ATTR_VALUES || vlen > self.buf.len() {
            return Err(Error::corruption(
                "expression attr values map exceeds bound",
            ));
        }
        let mut values = BTreeMap::new();
        for _ in 0..vlen {
            let k = self.str(255)?;
            let v = self.read_attr(0)?;
            if values.insert(k, v).is_some() {
                return Err(Error::corruption("duplicate expression attr value key"));
            }
        }
        Ok((expression, names, values))
    }
}

macro_rules! impl_expr_codec {
    ($ty:ty, $dec_check:expr) => {
        impl WireCodec for $ty {
            fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
                w.write_expr_parts(
                    &self.expression,
                    &self.expr_attr_names,
                    &self.expr_attr_values,
                )
            }
            fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
                let (expression, expr_attr_names, expr_attr_values) = r.read_expr_parts()?;
                let val = Self {
                    expression,
                    expr_attr_names,
                    expr_attr_values,
                };
                ($dec_check)(&val, r.max_item_bytes)?;
                Ok(val)
            }
        }
    };
}

impl_expr_codec!(ConditionExpr, |v: &ConditionExpr, lim| v
    .validate_with_limit(lim));
impl_expr_codec!(FilterExpr, |v: &FilterExpr, _| v.validate());
impl_expr_codec!(UpdateExpr, |v: &UpdateExpr, lim| v.validate_with_limit(lim));
impl_expr_codec!(KeyCondition, |_: &KeyCondition, _| Ok::<(), Error>(()));

// -- CRUD, Query & Scan ------------------------------------------------------

wire_tag_enum!(ReturnValues, "unknown return values tag" {
    0 => None, 1 => AllOld, 2 => AllNew, 3 => UpdatedOld, 4 => UpdatedNew,
});

wire_struct!(PutItemReq [validate_limit] { table_id, item: item, condition, return_values });
wire_struct!(PutItemResp {
    attributes: opt_item
});

wire_struct!(GetItemReq [validate] {
    table_id, key, consistent_read, projection_expr: opt_str(4096), expr_attr_names: names_map,
});
wire_struct!(GetItemResp { item: opt_item });

wire_struct!(UpdateItemReq [validate_limit] { table_id, key, update, condition, return_values });
wire_struct!(UpdateItemResp {
    attributes: opt_item
});

wire_struct!(DeleteItemReq [validate] { table_id, key, condition, return_values });
wire_struct!(DeleteItemResp {
    attributes: opt_item
});

wire_struct!(QueryReq [validate] {
    table_id, index_name: opt_str(255), key_condition, filter,
    projection_expr: opt_str(4096), expr_attr_names: names_map,
    consistent_read, scan_index_forward, limit: usize_u32, exclusive_start_key: query_cursor,
});
wire_struct!(QueryResp {
    items: vec_item(MAX_QUERY_LIMIT),
    last_evaluated_key: query_cursor,
    scanned_count: usize_u32,
});

wire_struct!(ScanReq [validate] {
    table_id, index_name: opt_str(255), filter,
    projection_expr: opt_str(4096), expr_attr_names: names_map,
    consistent_read, segment, total_segments, limit: usize_u32, exclusive_start_key,
});
wire_struct!(ScanResp {
    items: vec_item(MAX_QUERY_LIMIT),
    last_evaluated_key,
    scanned_count: usize_u32,
});

// -- Batch & Transactions ----------------------------------------------------

impl WireCodec for BatchGetTableKeys {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        w.write_batch_entry(self, &self.keys)
    }
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            table_id: WireCodec::wire_decode(r)?,
            keys: r.vec(MAX_BATCH_GET_ITEMS, WireCodec::wire_decode)?,
            consistent_read: r.bool()?,
            projection_expr: r.opt(|r| r.str(4096))?,
            expr_attr_names: r.read_names_map()?,
        })
    }
}
wire_struct!(BatchGetReq [validate] { page_bytes, tables: vec(MAX_BATCH_GET_ITEMS) });
wire_struct!(BatchGetTableItems {
    table_id,
    items: vec_item(MAX_BATCH_GET_ITEMS),
    unprocessed_keys: vec(MAX_BATCH_GET_ITEMS),
});
wire_struct!(BatchGetResp {
    tables: vec(MAX_BATCH_GET_ITEMS)
});

wire_enum!(BatchWriteOp, "unknown batch write op tag" {
    0 => Put(item: item),
    1 => Delete(key),
});
wire_struct!(BatchWriteTableOps {
    table_id,
    ops: vec(MAX_BATCH_WRITE_ITEMS)
});
wire_struct!(BatchWriteReq [validate_limit] { tables: vec(MAX_BATCH_WRITE_ITEMS) });
wire_struct!(BatchWriteResp {
    unprocessed: vec(MAX_BATCH_WRITE_ITEMS)
});

wire_enum!(TransactWriteAction, "unknown transact write action tag" [decode_validate_limit] {
    0 => ConditionCheck { table_id, key, condition },
    1 => Put { table_id, item: item, condition },
    2 => Update { table_id, key, update, condition },
    3 => Delete { table_id, key, condition },
});
wire_struct!(TransactWriteReq [validate_limit] {
    client_request_token: opt_str(64), items: vec(MAX_TRANSACT_WRITE_ITEMS),
});
wire_struct!(TransactWriteResp { committed_at_ms });
wire_struct!(PrepareTransactReq [validate_limit] { decision_id, tx_id, partition_id, action });
wire_struct!(PrepareTransactResp { prepared });
wire_struct!(CommitTransactReq [validate] { decision_id, table_id, tx_id, partition_id });
wire_struct!(AbortTransactReq [validate] { decision_id, table_id, tx_id, partition_id });

// -- Vector, CDC, Metrics & GSI ----------------------------------------------

wire_struct!(VectorQueryReq [validate] {
    table_id, index_name: str(255), partition_key,
    vector: vec(MAX_VECTOR_DIMENSION as usize), top_k: usize_u32,
    nprobe: opt_usize_u32, oversample: opt_usize_u32, filter,
    consistent_read, include_vector, include_item,
});
wire_struct!(VectorSearchHit {
    key,
    item: opt_item,
    score
});
wire_struct!(VectorQueryResp {
    hits: vec(MAX_VECTOR_TOP_K),
    probed_lists: usize_u32
});
wire_struct!(CompactVectorsReq [validate] { table_id, index_name: str(255), partition_id });
wire_struct!(CompactVectorsResp {
    compacted_vectors,
    segment_bytes
});

wire_struct!(PollCdcReq [validate] { table_id, partition_id, after_sequence, limit: usize_u32 });
wire_tag_enum!(CdcEventKind, "unknown CDC event kind tag" {
    0 => Insert, 1 => Modify, 2 => Remove,
});
wire_struct!(TableStreamRecord {
    table_id,
    partition_id,
    sequence,
    timestamp_ms,
    kind,
    key,
    old_image: opt_item,
    new_image: opt_item,
});
wire_struct!(StreamGeneration [validate] {
    label_ms, view_type, enabled, activation_seq, closure_seq,
});
wire_struct!(PollCdcResp {
    records: vec(MAX_CDC_POLL_LIMIT),
    high_watermark,
    stream_generations: vec(MAX_STREAM_GENERATIONS),
});

/// Returns the exact encoded wire length of one `TableStreamRecord` in `PollCdcResp`.
pub fn encoded_cdc_record_wire_bytes(rec: &TableStreamRecord) -> Result<usize> {
    let mut len = 0usize;
    rec.wire_encode(&mut Writer::into_sink(&mut len, MAX_PLATFORM_ITEM_BYTES))?;
    Ok(len)
}

wire_struct!(TableMetricsSnapshot {
    table_id,
    item_count,
    total_bytes,
    read_ops_total,
    write_ops_total,
    vector_queries_total,
    cdc_events_pending,
    captured_at_ms,
});

wire_enum!(GsiMutation, "unknown gsi mutation tag" {
    0 => Put { index_name: str(255), gsi_pk, gsi_sk, base_key, projected_item: item },
    1 => Delete { index_name: str(255), gsi_pk, gsi_sk, base_key },
});
// Wire order puts directory_epoch before table_id.
wire_struct!(ApplyGsiBatchReq [validate_limit] {
    directory_epoch, table_id, partition_id, mutations: vec(MAX_GSI_MUTATIONS_PER_BATCH),
});

// -- Hybrid & Multi-Vector ---------------------------------------------------

wire_enum!(PayloadValue, "unknown payload value tag" [decode_validate] {
    0 => Keyword(s: str(MAX_PAYLOAD_STR_BYTES)),
    1 => Int(i),
    2 => Float(f),
    3 => Bool(b),
    4 => TagSet(tags: vec_str(MAX_PAYLOAD_LIST_LEN, MAX_PAYLOAD_STR_BYTES)),
});

wire_enum!(PayloadPredicate, "unknown payload predicate tag" [decode_validate] {
    0 => Eq { attribute: str(255), value },
    1 => In { attribute: str(255), values: vec(MAX_PAYLOAD_LIST_LEN) },
    2 => Range { attribute: str(255), min, max },
    3 => BoolEq { attribute: str(255), value },
    4 => TagContainsAny { attribute: str(255), tags: vec_str(MAX_PAYLOAD_LIST_LEN, MAX_PAYLOAD_STR_BYTES) },
    5 => And(preds: custom(
        |w: &mut Writer<'_, _>, p: &Vec<PayloadPredicate>| w.vec(p, |w, e| e.wire_encode(w)),
        |r: &mut Reader<'_>| r.with_depth(
            MAX_PAYLOAD_PREDICATE_DEPTH - 1,
            "payload predicate depth exceeds 16",
            |r| r.vec(MAX_PAYLOAD_LIST_LEN, PayloadPredicate::wire_decode),
        )
    )),
    6 => Or(preds: custom(
        |w: &mut Writer<'_, _>, p: &Vec<PayloadPredicate>| w.vec(p, |w, e| e.wire_encode(w)),
        |r: &mut Reader<'_>| r.with_depth(
            MAX_PAYLOAD_PREDICATE_DEPTH - 1,
            "payload predicate depth exceeds 16",
            |r| r.vec(MAX_PAYLOAD_LIST_LEN, PayloadPredicate::wire_decode),
        )
    )),
    7 => RangeBounds { attribute: str(255), min, min_inclusive, max, max_inclusive },
    8 => TagContainsAll { attribute: str(255), tags: vec_str(MAX_PAYLOAD_LIST_LEN, MAX_PAYLOAD_STR_BYTES) },
});

wire_enum!(FusionStrategy, "unknown fusion strategy tag" [decode_validate] {
    0 => Rrf { k },
    1 => WeightedLinear { dense_weight, sparse_weight },
});

wire_struct!(HybridQueryReq [validate] {
    table_id,
    dense_index: opt_str(255),
    dense_vector: opt_vec(MAX_VECTOR_DIMENSION as usize),
    sparse_index: opt_str(255),
    sparse_vector: opt_vec(MAX_SPARSE_TERMS),
    text_query: opt_str(MAX_TEXT_QUERY_BYTES),
    fusion,
    payload_filter,
    top_k: usize_u32,
    nprobe: opt_usize_u32,
    ef_search: opt_usize_u32,
    consistent_read,
    include_item,
    explain,
});

wire_struct!(MultiVectorQueryReq [validate] {
    table_id,
    index_name: str(255),
    query_vectors: custom(
        |w: &mut Writer<'_, _>, v: &Vec<Vec<f32>>| w.vec(v, |w, tok| w.vec(tok, |w, &f| w.f32(f))),
        |r: &mut Reader<'_>| r.vec(MAX_MULTI_VECTOR_TOKENS, |r| r.vec(MAX_MULTI_VECTOR_DIM, Reader::f32))
    ),
    payload_filter,
    top_k: usize_u32,
    consistent_read,
    include_item,
    explain,
});

wire_tag_enum!(ExecutionPath, "unknown query execution path tag" {
    0 => DenseOnly, 1 => SparseWand, 2 => HybridRrf, 3 => HybridLinear,
    4 => PayloadPreFilterExact, 5 => PostFilterIvfBitmap, 6 => MultiVectorMaxSim,
});
wire_struct!(QueryPlanInfo [validate] { execution_path, estimated_candidates, selectivity_bps });
wire_struct!(HybridScoredItem {
    key,
    item: opt_item,
    score,
    dense_rank,
    sparse_rank
});
wire_struct!(HybridQueryResp {
    items: vec(MAX_VECTOR_TOP_K),
    plan
});
wire_struct!(MultiVectorQueryResp {
    items: vec(MAX_VECTOR_TOP_K),
    plan
});
