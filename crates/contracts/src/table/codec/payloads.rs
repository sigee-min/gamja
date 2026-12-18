//! Bounded Serde binary wire layouts for Table RPC request and response payloads
//! (CRUD, Query/Scan, Batch, 2PC, Vector, Hybrid/Multi-Vector, CDC, Metrics, and GSI).

use super::{
    Reader, Writer,
    batch::WireSink,
    frame::{WireCodec, serde_wire_codec},
};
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

fn check_items(items: &[Item], max: usize, limit: usize) -> Result<()> {
    if items.len() > max {
        return Err(Error::corruption("response items exceed bound"));
    }
    items
        .iter()
        .try_for_each(|i| validate_item_with_limit(i, limit))
}

fn check_scored<'a>(
    items: impl ExactSizeIterator<Item = (&'a TableKey, &'a Option<Item>)>,
    plan: &Option<QueryPlanInfo>,
    lim: usize,
) -> Result<()> {
    if items.len() > MAX_VECTOR_TOP_K {
        return Err(Error::corruption("vector response items exceed bound"));
    }
    for (k, item) in items {
        k.validate()?;
        check_opt_item(item, lim)?;
    }
    plan.as_ref().map_or(Ok(()), QueryPlanInfo::validate)
}

serde_wire_codec!(PutItemReq, validate_limit);
serde_wire_codec!(GetItemReq, validate);
serde_wire_codec!(UpdateItemReq, validate_limit);
serde_wire_codec!(DeleteItemReq, validate);
serde_wire_codec!(QueryReq, validate);
serde_wire_codec!(ScanReq, validate);
serde_wire_codec!(BatchGetReq, validate);
serde_wire_codec!(BatchWriteReq, validate_limit);
serde_wire_codec!(TransactWriteAction, decode_validate_limit);
serde_wire_codec!(TransactWriteReq, validate_limit);
serde_wire_codec!(TransactWriteResp);
serde_wire_codec!(PrepareTransactReq, validate_limit);
serde_wire_codec!(PrepareTransactResp);
serde_wire_codec!(CommitTransactReq, validate);
serde_wire_codec!(AbortTransactReq, validate);
serde_wire_codec!(VectorQueryReq, validate);
serde_wire_codec!(CompactVectorsReq, validate);
serde_wire_codec!(CompactVectorsResp);
serde_wire_codec!(PollCdcReq, validate);
serde_wire_codec!(TableMetricsSnapshot);
serde_wire_codec!(ApplyGsiBatchReq, validate_limit);
serde_wire_codec!(HybridQueryReq, validate);
serde_wire_codec!(MultiVectorQueryReq, validate);

macro_rules! serde_resp_codec {
    ($ty:ty, |$val:ident, $lim:ident| $check:expr) => {
        impl WireCodec for $ty {
            fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
                w.write_serde(self)
            }
            fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
                let $val: Self = r.read_serde()?;
                let $lim = r.max_item_bytes;
                let res: Result<()> = $check;
                res?;
                Ok($val)
            }
        }
    };
}

serde_resp_codec!(PutItemResp, |v, lim| check_opt_item(&v.attributes, lim));
serde_resp_codec!(GetItemResp, |v, lim| check_opt_item(&v.item, lim));
serde_resp_codec!(UpdateItemResp, |v, lim| check_opt_item(&v.attributes, lim));
serde_resp_codec!(DeleteItemResp, |v, lim| check_opt_item(&v.attributes, lim));
serde_resp_codec!(QueryResp, |v, lim| {
    check_items(&v.items, MAX_QUERY_LIMIT, lim)?;
    v.last_evaluated_key
        .as_ref()
        .map_or(Ok(()), TableKey::validate_query_cursor)
});
serde_resp_codec!(ScanResp, |v, lim| {
    check_items(&v.items, MAX_QUERY_LIMIT, lim)?;
    v.last_evaluated_key
        .as_ref()
        .map_or(Ok(()), TableKey::validate)
});
serde_resp_codec!(BatchGetResp, |v, lim| {
    if v.tables.len() > MAX_BATCH_GET_ITEMS {
        return Err(Error::corruption("batch get response tables exceed bound"));
    }
    for t in &v.tables {
        check_items(&t.items, MAX_BATCH_GET_ITEMS, lim)?;
        if t.unprocessed_keys.len() > MAX_BATCH_GET_ITEMS {
            return Err(Error::corruption("batch get unprocessed keys exceed bound"));
        }
        t.unprocessed_keys.iter().try_for_each(TableKey::validate)?;
    }
    Ok(())
});
serde_resp_codec!(BatchWriteResp, |v, lim| {
    if v.unprocessed.len() > MAX_BATCH_WRITE_ITEMS {
        return Err(Error::corruption(
            "batch write response tables exceed bound",
        ));
    }
    for t in &v.unprocessed {
        if t.ops.len() > MAX_BATCH_WRITE_ITEMS {
            return Err(Error::corruption("batch write response ops exceed bound"));
        }
        t.ops
            .iter()
            .try_for_each(|op| op.validate_with_limit(lim))?;
    }
    Ok(())
});
serde_resp_codec!(VectorQueryResp, |v, lim| {
    check_scored(v.hits.iter().map(|h| (&h.key, &h.item)), &None, lim)
});
serde_resp_codec!(PollCdcResp, |v, lim| {
    if v.records.len() > MAX_CDC_POLL_LIMIT || v.stream_generations.len() > MAX_STREAM_GENERATIONS {
        return Err(Error::corruption("poll cdc response exceeds bound"));
    }
    for rec in &v.records {
        rec.key.validate()?;
        check_opt_item(&rec.old_image, lim)?;
        check_opt_item(&rec.new_image, lim)?;
    }
    v.stream_generations.iter().try_for_each(|sg| sg.validate())
});
serde_resp_codec!(HybridQueryResp, |v, lim| {
    check_scored(v.items.iter().map(|h| (&h.key, &h.item)), &v.plan, lim)
});
serde_resp_codec!(MultiVectorQueryResp, |v, lim| {
    check_scored(v.items.iter().map(|h| (&h.key, &h.item)), &v.plan, lim)
});
