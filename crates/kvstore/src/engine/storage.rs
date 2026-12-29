//! `TablePort` storage helpers: size preflight, unprocessed retry, CAS conflict
//! handling, durable generation lookup.

use std::collections::BTreeMap;

use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetResp, BatchGetTableKeys, GetItemReq, GetItemResp, Item,
    KeyCondition, MAX_BATCH_GET_ITEMS, MAX_QUERY_LIMIT, MAX_TRANSACT_WRITE_ITEMS, QueryReq,
    QueryResp, TableKey, TableRpcRequestRef, TableRpcResponse, TransactWriteAction,
    TransactWriteReq, kv_branch::Read, validate_item,
};
use model::ErrorKind;

use super::schema::{self, ATTR_SK, KeyMeta, KeyType};
use super::{KvEngine, QuerySkFilter, Storage};
use crate::resp::RespValue;

impl Storage {
    fn get_item(&self, req: GetItemReq) -> model::Result<GetItemResp> {
        match self {
            Self::Main(table) => table.get_item(&req),
            Self::Branch(port, b) => match port.read(b, Read::Get(req))? {
                TableRpcResponse::GetItem(resp) => Ok(resp),
                _ => Err(model::Error::Unauthorized),
            },
        }
    }

    fn batch_get(&self, req: BatchGetReq) -> model::Result<BatchGetResp> {
        match self {
            Self::Main(table) => table.batch_get(&req),
            Self::Branch(port, b) => match port.read(b, Read::Batch(req))? {
                TableRpcResponse::BatchGet(resp) => Ok(resp),
                _ => Err(model::Error::Unauthorized),
            },
        }
    }

    fn query(&self, req: QueryReq) -> model::Result<QueryResp> {
        match self {
            Self::Main(table) => table.query(&req),
            Self::Branch(port, b) => match port.read(b, Read::Query(req))? {
                TableRpcResponse::Query(resp) => Ok(resp),
                _ => Err(model::Error::Unauthorized),
            },
        }
    }

    fn transact_write(&self, req: &TransactWriteReq) -> model::Result<()> {
        match self {
            Self::Main(table) => table.transact_write(req).map(|_| ()),
            Self::Branch(port, b) => port.transact(b, req),
        }
    }
}

/// Maximum bounded retries for optimistic TablePort write conflicts across concurrent sessions.
const MAX_TX_CONFLICT_RETRIES: usize = 8;

/// Maximum bounded retries for `unprocessed` keys/items returned by `TablePort` batch APIs.
const MAX_UNPROCESSED_RETRIES: usize = 8;

/// Error returned by conditional `TablePort` writes, distinguishing CAS conflicts for retry.
pub(crate) enum WriteErr {
    Conflict,
    Fatal(RespValue),
}

impl From<RespValue> for WriteErr {
    fn from(err: RespValue) -> Self {
        Self::Fatal(err)
    }
}

/// Outcome of one optimistic write attempt inside [`KvEngine::retry_tx`].
pub(super) enum TxStep<T> {
    Commit(Vec<TransactWriteAction>, T),
    Done(T),
    Retry,
}

/// Columns required by parse_meta for liveness and conditional writes.
pub(super) fn fence_columns() -> String {
    use schema::{
        ATTR_EXP_MS, ATTR_HEAD, ATTR_INCARNATION, ATTR_LEN, ATTR_REV, ATTR_TAIL, ATTR_TYPE,
        ATTR_VERSION,
    };
    format!(
        "{ATTR_TYPE},{ATTR_VERSION},{ATTR_REV},{ATTR_INCARNATION},{ATTR_EXP_MS},{ATTR_LEN},{ATTR_HEAD},{ATTR_TAIL}"
    )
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
            .get_item(req)
            .map(|r| r.item)
            .map_err(map_table_err)
    }

    pub(super) fn get_fence(&self, pk: &str) -> Result<Option<KeyMeta>, RespValue> {
        self.root_item(pk, Some(fence_columns()))?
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
        Ok(self.get_fence(pk)?.as_ref() == original)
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

    /// A missing watermark permits initialization only on a clean partition.
    pub(super) fn require_empty_partition(&self, pk: &str) -> Result<(), RespValue> {
        let mut req = self.partition_query(pk, QuerySkFilter::All, 1, None, false);
        req.selection = contracts::table::QuerySelection::Specific(ATTR_SK.into());
        let page = self.table.query(req).map_err(map_table_err)?;
        if !page.items.is_empty() || page.last_evaluated_key.is_some() || page.scanned_count != 0 {
            return Err(RespValue::error("ERR missing generation watermark"));
        }
        Ok(())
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

    /// Confirm the live root fence before reporting a logical scan count
    /// mismatch so concurrent edits and expiry retain conflict behavior.
    pub(super) fn finish_collection_count(
        &self,
        pk: &str,
        meta: &KeyMeta,
        reply: RespValue,
        actual: usize,
        expected: u64,
    ) -> RespValue {
        let checked = self.finish_collection(pk, meta, reply);
        if matches!(checked, RespValue::SimpleError(_)) || actual as u64 == expected {
            return checked;
        }
        corrupt_count_err(meta.kind)
    }

    /// Reject count underflow before retiring or updating a collection root.
    /// Rechecks the fence on underflow so concurrent root edits retry.
    pub(super) fn checked_remove_len(
        &self,
        pk: &str,
        prev: &KeyMeta,
        removed: u64,
    ) -> Result<Option<u64>, RespValue> {
        if let Some(remaining) = prev.len.checked_sub(removed) {
            return Ok(Some(remaining));
        }
        if !self.collection_unchanged(pk, Some(prev))? {
            return Ok(None);
        }
        Err(corrupt_count_err(prev.kind))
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
                let resp = self.table.batch_get(req).map_err(map_table_err)?;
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

    /// Run an optimistic conditional write transaction with bounded CAS-conflict retries.
    pub(super) fn retry_tx<T>(
        &self,
        mut attempt: impl FnMut() -> Result<TxStep<T>, WriteErr>,
    ) -> Result<T, RespValue> {
        for _ in 0..MAX_TX_CONFLICT_RETRIES {
            match attempt() {
                Ok(TxStep::Done(v)) => return Ok(v),
                Ok(TxStep::Retry) | Err(WriteErr::Conflict) => continue,
                Err(WriteErr::Fatal(e)) => return Err(e),
                Ok(TxStep::Commit(actions, v)) => match self.transact_write_cond(actions) {
                    Ok(()) => return Ok(v),
                    Err(WriteErr::Conflict) => continue,
                    Err(WriteErr::Fatal(e)) => return Err(e),
                },
            }
        }
        Err(conflict_err())
    }

    /// Charge the aggregate header once and scan all matching pages under `budget`.
    pub(super) fn scan_collection_pages(
        &self,
        pk: &str,
        sk_filter: QuerySkFilter<'_>,
        budget: &mut super::ReplyBudget,
        mut on_page: impl FnMut(Vec<Item>, &mut super::ReplyBudget) -> Result<(), RespValue>,
    ) -> Result<(), RespValue> {
        budget.charge(super::aggregate_header_len(0), &[])?;
        let mut start_key = None;
        loop {
            let resp =
                self.query_pk(pk, sk_filter, budget.page_limit(MAX_QUERY_LIMIT), start_key)?;
            on_page(resp.items, budget)?;
            match resp.last_evaluated_key {
                Some(lk) => start_key = Some(lk),
                None => break,
            }
        }
        Ok(())
    }

    /// Execute an atomic `TransactWriteReq` with preflight item & frame size validation.
    fn transact_write_cond(&self, actions: Vec<TransactWriteAction>) -> Result<(), WriteErr> {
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
        let req = TransactWriteReq::untokenized(actions);
        TableRpcRequestRef::TransactWrite(&req)
            .validate(false)
            .map_err(|e| {
                WriteErr::Fatal(RespValue::error(format!(
                    "ERR request exceeds TablePort frame budget: {e}"
                )))
            })?;
        self.table.transact_write(&req).map_err(map_write_err)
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
        self.table.query(req).map_err(map_table_err)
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
            selection: Default::default(),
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

fn corrupt_count_err(kind: KeyType) -> RespValue {
    let kind = match kind {
        KeyType::Set => "set",
        KeyType::Hash => "hash",
        KeyType::List => "list",
        KeyType::ZSet => "sorted set",
        KeyType::String | KeyType::Deleted => "collection",
    };
    RespValue::error(format!("ERR corrupt {kind} count"))
}

pub(crate) fn conflict_err() -> RespValue {
    RespValue::error("ERR concurrent modification conflict; retry command")
}

pub(super) fn map_table_err(err: model::Error) -> RespValue {
    RespValue::error(format!("ERR backend storage error: {err}"))
}

fn map_write_err(err: model::Error) -> WriteErr {
    if err.kind() == ErrorKind::Conflict {
        WriteErr::Conflict
    } else {
        WriteErr::Fatal(map_table_err(err))
    }
}
