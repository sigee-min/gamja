//! Bounded Serde binary wire layouts for Table RPC request and response payloads
//! (CRUD, Query/Scan, Batch, 2PC, Vector, Hybrid/Multi-Vector, CDC, Metrics, and GSI).

use super::{Writer, batch::WireSink, frame::serde_wire_codec};
use crate::table::{
    dto::{
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchGetTableKeys, BatchWriteReq,
        BatchWriteResp, CommitTransactReq, CompactVectorsReq, CompactVectorsResp,
        MAX_BATCH_GET_ITEMS, MAX_BATCH_WRITE_ITEMS, MAX_CDC_POLL_LIMIT, MAX_VECTOR_TOP_K,
        PollCdcReq, PollCdcResp, PrepareTransactReq, PrepareTransactResp, TableMetricsSnapshot,
        TableStreamRecord, TransactWriteAction, TransactWriteReq, TransactWriteResp,
        VectorQueryReq, VectorQueryResp,
    },
    dto_gsi::ApplyGsiBatchReq,
    dto_hybrid::{
        HybridQueryReq, HybridQueryResp, MultiVectorQueryReq, MultiVectorQueryResp, QueryPlanInfo,
    },
    expr::{
        DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, MAX_QUERY_LIMIT, PutItemReq,
        PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp, UpdateItemReq, UpdateItemResp,
    },
    item::{Item, MAX_PLATFORM_ITEM_BYTES, TableKey, validate_item_with_limit},
    schema::MAX_STREAM_GENERATIONS,
};
use model::{Error, Result};

impl<B: WireSink> Writer<'_, B> {
    pub(super) fn write_batch_entry(
        &mut self,
        entry: &BatchGetTableKeys,
        keys: &[TableKey],
    ) -> Result<()> {
        self.write_serde(&(
            entry.table_id,
            keys,
            entry.consistent_read,
            &entry.projection_expr,
            &entry.expr_attr_names,
        ))
    }
}

/// Returns the exact encoded wire length of one `TableStreamRecord` in `PollCdcResp`.
pub fn encoded_cdc_record_wire_bytes(rec: &TableStreamRecord) -> Result<usize> {
    let mut len = 0usize;
    Writer::into_sink(&mut len, MAX_PLATFORM_ITEM_BYTES).write_serde(rec)?;
    Ok(len)
}

fn check_opt_item(item: &Option<Item>, limit: usize) -> Result<()> {
    item.as_ref()
        .map_or(Ok(()), |i| validate_item_with_limit(i, limit))
}

fn check_len(len: usize, max: usize, msg: &'static str) -> Result<()> {
    if len > max {
        Err(Error::corruption(msg))
    } else {
        Ok(())
    }
}

fn check_items(items: &[Item], max: usize, limit: usize) -> Result<()> {
    check_len(items.len(), max, "response items exceed bound")?;
    items
        .iter()
        .try_for_each(|i| validate_item_with_limit(i, limit))
}

fn check_scored<'a>(
    items: impl ExactSizeIterator<Item = (&'a TableKey, &'a Option<Item>)>,
    plan: &Option<QueryPlanInfo>,
    lim: usize,
) -> Result<()> {
    check_len(
        items.len(),
        MAX_VECTOR_TOP_K,
        "vector response items exceed bound",
    )?;
    for (k, item) in items {
        k.validate()?;
        check_opt_item(item, lim)?;
    }
    plan.as_ref().map_or(Ok(()), QueryPlanInfo::validate)
}

serde_wire_codec!(
    PutItemReq => validate_with_limit(max_item_bytes),
    GetItemReq => validate,
    UpdateItemReq => validate_with_limit(max_item_bytes),
    DeleteItemReq => validate,
    QueryReq => validate,
    ScanReq => validate,
    BatchGetReq => validate,
    BatchWriteReq => validate_with_limit(max_item_bytes),
    TransactWriteAction |v, lim| v.validate_with_limit(lim),
    TransactWriteReq => validate_with_limit(max_item_bytes),
    TransactWriteResp,
    PrepareTransactReq => validate_with_limit(max_item_bytes),
    PrepareTransactResp,
    CommitTransactReq => validate,
    AbortTransactReq => validate,
    VectorQueryReq => validate,
    CompactVectorsReq => validate,
    CompactVectorsResp,
    PollCdcReq => validate,
    TableMetricsSnapshot,
    ApplyGsiBatchReq => validate_with_limit(max_item_bytes),
    HybridQueryReq => validate,
    MultiVectorQueryReq => validate,
    PutItemResp |v, lim| check_opt_item(&v.attributes, lim),
    GetItemResp |v, lim| check_opt_item(&v.item, lim),
    UpdateItemResp |v, lim| check_opt_item(&v.attributes, lim),
    DeleteItemResp |v, lim| check_opt_item(&v.attributes, lim),
    QueryResp |v, lim| {
        check_items(&v.items, MAX_QUERY_LIMIT, lim)?;
        v.last_evaluated_key.as_ref().map_or(Ok(()), TableKey::validate_query_cursor)
    },
    ScanResp |v, lim| {
        check_items(&v.items, MAX_QUERY_LIMIT, lim)?;
        v.last_evaluated_key.as_ref().map_or(Ok(()), TableKey::validate)
    },
    BatchGetResp |v, lim| {
        check_len(v.tables.len(), MAX_BATCH_GET_ITEMS, "batch get response tables exceed bound")?;
        for t in &v.tables {
            check_items(&t.items, MAX_BATCH_GET_ITEMS, lim)?;
            check_len(t.unprocessed_keys.len(), MAX_BATCH_GET_ITEMS, "batch get unprocessed keys exceed bound")?;
            t.unprocessed_keys.iter().try_for_each(TableKey::validate)?;
        }
        Ok(())
    },
    BatchWriteResp |v, lim| {
        check_len(v.unprocessed.len(), MAX_BATCH_WRITE_ITEMS, "batch write response tables exceed bound")?;
        for t in &v.unprocessed {
            check_len(t.ops.len(), MAX_BATCH_WRITE_ITEMS, "batch write response ops exceed bound")?;
            t.ops.iter().try_for_each(|op| op.validate_with_limit(lim))?;
        }
        Ok(())
    },
    VectorQueryResp |v, lim| check_scored(v.hits.iter().map(|h| (&h.key, &h.item)), &None, lim),
    PollCdcResp |v, lim| {
        check_len(v.records.len(), MAX_CDC_POLL_LIMIT, "poll cdc response exceeds bound")?;
        check_len(v.stream_generations.len(), MAX_STREAM_GENERATIONS, "poll cdc response exceeds bound")?;
        for rec in &v.records {
            rec.key.validate()?;
            check_opt_item(&rec.old_image, lim)?;
            check_opt_item(&rec.new_image, lim)?;
        }
        v.stream_generations.iter().try_for_each(|sg| sg.validate())
    },
    HybridQueryResp |v, lim| check_scored(v.items.iter().map(|h| (&h.key, &h.item)), &v.plan, lim),
    MultiVectorQueryResp |v, lim| check_scored(v.items.iter().map(|h| (&h.key, &h.item)), &v.plan, lim),
);
