//! `TablePort` storage helpers: size preflight, unprocessed retry, CAS conflict
//! handling, durable generation lookup.

use std::collections::BTreeMap;

use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, GetItemReq, Item, KeyCondition,
    MAX_BATCH_GET_ITEMS, MAX_TRANSACT_WRITE_ITEMS, QueryReq, QueryResp, TableKey, TableRpcRequest,
    TransactWriteAction, TransactWriteReq, encode_rpc_request, validate_item,
};
use model::ErrorKind;

use super::schema::{self, ATTR_SK, KeyMeta};
use super::{KvEngine, QuerySkFilter};
use crate::resp::RespValue;

/// Maximum bounded retries for optimistic TablePort write conflicts across concurrent sessions.
pub(crate) const MAX_TX_CONFLICT_RETRIES: usize = 8;

/// Maximum bounded retries for `unprocessed` keys/items returned by `TablePort` batch APIs.
const MAX_UNPROCESSED_RETRIES: usize = 8;

/// Error returned by conditional `TablePort` writes, distinguishing CAS conflicts for retry.
pub(crate) enum WriteErr {
    Conflict,
    Fatal(RespValue),
}

/// Columns required by parse_meta for liveness and conditional writes.
pub(super) fn fence_columns() -> String {
    use schema::{ATTR_EXP_MS, ATTR_INCARNATION, ATTR_REV, ATTR_TYPE, ATTR_VERSION};
    format!("{ATTR_TYPE},{ATTR_VERSION},{ATTR_REV},{ATTR_INCARNATION},{ATTR_EXP_MS}")
}

impl KvEngine {
    pub(crate) fn get_item(&self, key: TableKey) -> Result<Option<Item>, RespValue> {
        self.read_item(key, None)
    }

    pub(super) fn read_item(
        &self,
        key: TableKey,
        projection_expr: Option<String>,
    ) -> Result<Option<Item>, RespValue> {
        let req = GetItemReq {
            table_id: self.table_id,
            key,
            consistent_read: true,
            projection_expr,
            expr_attr_names: BTreeMap::new(),
        };
        self.table
            .get_item(&req)
            .map(|r| r.item)
            .map_err(map_table_err)
    }

    pub(super) fn get_fence(&self, pk: &str) -> Result<Option<KeyMeta>, RespValue> {
        self.root_item(pk, Some(fence_columns()))?
            .map(schema::parse_meta)
            .transpose()
    }

    /// Read the collection length and CAS fence without fetching a string payload.
    pub(super) fn get_collection_meta(&self, pk: &str) -> Result<Option<KeyMeta>, RespValue> {
        let projection = format!("{},{}", fence_columns(), schema::ATTR_LEN);
        self.root_item(pk, Some(projection))?
            .map(schema::parse_meta)
            .transpose()
    }

    /// Batch reads can span multiple snapshots. A no-op has no write CAS, so
    /// validate the original root with a consistent read before returning zero.
    pub(super) fn collection_unchanged(
        &self,
        pk: &str,
        original: Option<&KeyMeta>,
    ) -> Result<bool, RespValue> {
        Ok(self.get_collection_meta(pk)?.as_ref() == original)
    }

    pub(crate) fn get_raw_meta(&self, pk: &str) -> Result<Option<KeyMeta>, RespValue> {
        let Some(item) = self.root_item(pk, None)? else {
            return Ok(None);
        };
        schema::parse_meta(item).map(Some)
    }

    pub(crate) fn get_live_meta(&self, pk: &str) -> Result<Option<KeyMeta>, RespValue> {
        let now = self.now_ms();
        Ok(self.get_raw_meta(pk)?.filter(|m| m.is_live(now)))
    }

    /// BeginsWith gives an exclusive prefix end. Fixed-width hex sorts numerically.
    pub(super) fn highest_retained_version(&self, pk: &str) -> Result<u64, RespValue> {
        let mut highest = 0;
        for prefix in schema::SUBROW_PREFIXES {
            let mut req =
                self.partition_query(pk, QuerySkFilter::BeginsWith(prefix), 1, None, false);
            req.projection_expr = Some(ATTR_SK.into());
            let page = self.table.query(&req).map_err(map_table_err)?;
            match page.items.as_slice() {
                [item] => match item.get(ATTR_SK) {
                    Some(AttributeValue::S(sk)) if sk.starts_with(prefix) => {
                        let version = schema::parse_subrow_version(sk)
                            .ok_or_else(|| RespValue::error("ERR corrupt collection generation"))?;
                        highest = highest.max(version);
                    }
                    _ => return Err(RespValue::error("ERR invalid generation key")),
                },
                [] if page.last_evaluated_key.is_none() && page.scanned_count == 0 => {}
                _ => return Err(RespValue::error("ERR incomplete generation lookup")),
            }
        }
        Ok(highest)
    }

    /// A collection edit and its root revision commit atomically. Only
    /// release buffered children if that revision still names a live root.
    pub(super) fn finish_collection(
        &self,
        pk: &str,
        meta: &KeyMeta,
        reply: RespValue,
    ) -> RespValue {
        if matches!(reply, RespValue::SimpleError(_)) {
            return reply;
        }
        match self.get_fence(pk) {
            Ok(Some(current)) if meta.same_fence(&current) && current.is_live(self.now_ms()) => {
                reply
            }
            Ok(_) => conflict_err(),
            Err(e) => e,
        }
    }

    pub(super) fn batch_get_field_keys(&self, keys: &[TableKey]) -> Result<Vec<Item>, RespValue> {
        self.read_batch(keys, Some(ATTR_SK))
    }

    pub(crate) fn batch_get_chunked(&self, keys: &[TableKey]) -> Result<Vec<Item>, RespValue> {
        self.read_batch(keys, None)
    }

    /// Preserve the projection across every chunk and unprocessed-key retry.
    pub(super) fn read_batch(
        &self,
        keys: &[TableKey],
        projection: Option<&str>,
    ) -> Result<Vec<Item>, RespValue> {
        let mut all = Vec::with_capacity(keys.len());
        for chunk in keys.chunks(MAX_BATCH_GET_ITEMS) {
            let mut pending = chunk.to_vec();
            for _attempt in 0..=MAX_UNPROCESSED_RETRIES {
                let req = BatchGetReq {
                    page_bytes: None,
                    tables: vec![BatchGetTableKeys {
                        table_id: self.table_id,
                        keys: pending,
                        consistent_read: true,
                        projection_expr: projection.map(str::to_owned),
                        expr_attr_names: BTreeMap::new(),
                    }],
                };
                let resp = self.table.batch_get(&req).map_err(map_table_err)?;
                let mut next_pending = Vec::new();
                for t in resp.tables {
                    all.extend(t.items);
                    next_pending.extend(t.unprocessed_keys);
                }
                if next_pending.is_empty() {
                    pending = Vec::new();
                    break;
                }
                pending = next_pending;
            }
            if !pending.is_empty() {
                return Err(RespValue::error(
                    "ERR incomplete batch read: unprocessed keys remain",
                ));
            }
        }
        Ok(all)
    }

    /// Execute an atomic `TransactWriteReq` with preflight item & frame size validation.
    pub(crate) fn transact_write_cond(
        &self,
        actions: Vec<TransactWriteAction>,
    ) -> Result<(), WriteErr> {
        if actions.is_empty() {
            return Ok(());
        }
        if actions.len() > MAX_TRANSACT_WRITE_ITEMS {
            return Err(WriteErr::Fatal(RespValue::error(
                "ERR transaction action limit exceeded",
            )));
        }
        for action in &actions {
            if let TransactWriteAction::Put { item, .. } = action {
                preflight_item(item).map_err(WriteErr::Fatal)?;
            }
        }
        let rpc = TableRpcRequest::TransactWrite(TransactWriteReq::untokenized(actions));
        preflight_rpc(&rpc).map_err(WriteErr::Fatal)?;
        let TableRpcRequest::TransactWrite(req) = &rpc else {
            unreachable!()
        };
        self.table
            .transact_write(req)
            .map(|_| ())
            .map_err(map_write_err)
    }

    /// Execute a bounded `QueryReq` on partition key `pk` in forward order.
    pub(crate) fn query_pk(
        &self,
        pk: &str,
        sk_filter: QuerySkFilter<'_>,
        limit: usize,
        exclusive_start_key: Option<TableKey>,
    ) -> Result<QueryResp, RespValue> {
        self.query_pk_dir(pk, sk_filter, limit, exclusive_start_key, true)
    }

    /// Execute a bounded `QueryReq` on partition key `pk` with explicit scan direction.
    pub(crate) fn query_pk_dir(
        &self,
        pk: &str,
        sk_filter: QuerySkFilter<'_>,
        limit: usize,
        exclusive_start_key: Option<TableKey>,
        scan_index_forward: bool,
    ) -> Result<QueryResp, RespValue> {
        let req = self.partition_query(
            pk,
            sk_filter,
            limit,
            exclusive_start_key,
            scan_index_forward,
        );
        self.table.query(&req).map_err(map_table_err)
    }

    fn partition_query(
        &self,
        pk: &str,
        sk_filter: QuerySkFilter<'_>,
        limit: usize,
        exclusive_start_key: Option<TableKey>,
        scan_index_forward: bool,
    ) -> QueryReq {
        let mut expr_attr_values = BTreeMap::new();
        expr_attr_values.insert(":pk".to_owned(), AttributeValue::S(pk.to_owned()));
        let expression = match sk_filter {
            QuerySkFilter::All => "pk = :pk".to_owned(),
            QuerySkFilter::BeginsWith(prefix) => {
                expr_attr_values.insert(":pfx".to_owned(), AttributeValue::S(prefix.to_owned()));
                "pk = :pk AND begins_with(sk, :pfx)".to_owned()
            }
            QuerySkFilter::Between(lo, hi) => {
                expr_attr_values.insert(":lo".to_owned(), AttributeValue::S(lo.to_owned()));
                expr_attr_values.insert(":hi".to_owned(), AttributeValue::S(hi.to_owned()));
                "pk = :pk AND sk BETWEEN :lo AND :hi".to_owned()
            }
        };
        QueryReq {
            table_id: self.table_id,
            index_name: None,
            key_condition: KeyCondition {
                expression,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward,
            limit,
            exclusive_start_key,
        }
    }
}

pub(crate) fn preflight_item(item: &Item) -> Result<(), RespValue> {
    validate_item(item)
        .map_err(|e| RespValue::error(format!("ERR value exceeds storage limit: {e}")))
}

fn preflight_rpc(req: &TableRpcRequest) -> Result<(), RespValue> {
    encode_rpc_request(req)
        .map(|_| ())
        .map_err(|e| RespValue::error(format!("ERR request exceeds TablePort frame budget: {e}")))
}

pub(crate) fn conflict_err() -> RespValue {
    RespValue::error("ERR concurrent modification conflict; retry command")
}

fn map_table_err(err: model::Error) -> RespValue {
    RespValue::error(format!("ERR backend storage error: {err}"))
}

fn map_write_err(err: model::Error) -> WriteErr {
    if err.kind() == ErrorKind::Conflict {
        WriteErr::Conflict
    } else {
        WriteErr::Fatal(map_table_err(err))
    }
}
