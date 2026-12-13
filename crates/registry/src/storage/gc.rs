use super::{extract_val, map_table_err, rev_cond};
use crate::{server::State, wire::Result};
use contracts::table::{
    AttributeValue, ConditionExpr, DeleteItemReq, Item, KeyCondition, KeyScalar, MAX_QUERY_LIMIT,
    PutItemReq, QueryReq, ReturnValues, TableKey, TransactWriteAction,
};
use model::ChunkId;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;

pub(super) const GC_KIND_MANIFEST: &str = "manifest";

pub(super) fn gc_key(sk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(GC_KIND_MANIFEST.to_owned()),
        sk: Some(KeyScalar::String(sk.to_owned())),
    }
}

fn absent() -> ConditionExpr {
    ConditionExpr {
        expression: "attribute_not_exists(gc_kind)".into(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

pub(super) fn enqueue(state: &State, key: &str, bytes: &[u8]) -> Result<TransactWriteAction> {
    Ok(TransactWriteAction::Put {
        table_id: state.tables.gc().map_err(map_table_err)?,
        item: gc_item(key, bytes),
        condition: Some(absent()),
    })
}

fn gc_item(key: &str, bytes: &[u8]) -> Item {
    let rev = ChunkId::from_bytes(bytes);
    BTreeMap::from([
        (
            "gc_kind".to_owned(),
            AttributeValue::S(GC_KIND_MANIFEST.to_owned()),
        ),
        ("task_key".to_owned(), AttributeValue::S(key.to_owned())),
        ("val".to_owned(), AttributeValue::B(bytes.to_vec())),
        ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
    ])
}

pub(crate) fn put_manifest_gc(
    state: &State,
    key: &str,
    bytes: &[u8],
    expected: Option<ChunkId>,
) -> Result<ChunkId> {
    let tid = state.tables.gc().map_err(map_table_err)?;
    state
        .tables
        .client
        .tables()
        .put_item(&PutItemReq {
            table_id: tid,
            item: gc_item(key, bytes),
            condition: Some(expected.map_or_else(absent, rev_cond)),
            return_values: ReturnValues::None,
        })
        .map_err(map_table_err)?;
    Ok(ChunkId::from_bytes(bytes))
}

pub(crate) fn list_manifest_gc<T: DeserializeOwned>(
    state: &State,
    limit: usize,
    after: Option<&str>,
) -> Result<Vec<(String, T, ChunkId)>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let Some(tid) = state.tables.gc_opt().map_err(map_table_err)? else {
        return Ok(Vec::new());
    };
    let (expr, value) = match after {
        Some(key) => ("gc_kind = :k AND task_key > :p", key),
        None => ("gc_kind = :k AND begins_with(task_key, :p)", "manifest-gc/"),
    };
    let resp = state
        .tables
        .client
        .tables()
        .query(&QueryReq {
            table_id: tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: expr.to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([
                    (
                        ":k".to_owned(),
                        AttributeValue::S(GC_KIND_MANIFEST.to_owned()),
                    ),
                    (":p".to_owned(), AttributeValue::S(value.to_owned())),
                ]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: limit.min(MAX_QUERY_LIMIT),
            exclusive_start_key: None,
        })
        .map_err(map_table_err)?;
    let mut out = Vec::with_capacity(resp.items.len());
    for item in resp.items {
        let Some(AttributeValue::S(key)) = item.get("task_key") else {
            continue;
        };
        let (val, rev) = extract_val::<T>(&item)?;
        out.push((key.clone(), val, rev));
    }
    Ok(out)
}

pub(crate) fn delete_manifest_gc(state: &State, key: &str, rev: ChunkId) -> Result<()> {
    let tid = state.tables.gc().map_err(map_table_err)?;
    let mut condition = rev_cond(rev);
    condition
        .expression
        .push_str(" OR attribute_not_exists(gc_kind)");
    state
        .tables
        .client
        .tables()
        .delete_item(&DeleteItemReq {
            table_id: tid,
            key: gc_key(key),
            condition: Some(condition),
            return_values: ReturnValues::None,
        })
        .map_err(map_table_err)?;
    Ok(())
}
