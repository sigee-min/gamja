//! Bounded keyset queries for upload retirement and maintenance.
use super::{Intent, Upload, extract_val, map_table_err, upload};
use crate::{
    server::State,
    storage::RepoRecord,
    wire::{Error, Result},
};
use contracts::table::{
    AttributeValue, Item, KeyCondition, KeyScalar, MAX_QUERY_LIMIT, QueryReq, QueryResp, TableKey,
};
use model::ChunkId;
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
pub(crate) enum CleanupQueue {
    Intent,
    Gc,
    Expiry,
    Blob,
    Credit,
}

/// A deleted boundary is still a valid lower bound. Advance before processing
/// so quarantined rows and transient failures cannot monopolize the worker.
pub(crate) fn cleanup_page(
    state: &State,
    queue: CleanupQueue,
    limit: usize,
) -> Result<Vec<String>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let kind = match queue {
        CleanupQueue::Intent => "intent",
        CleanupQueue::Gc => "gc",
        CleanupQueue::Expiry => "expiry",
        CleanupQueue::Blob => "blob-gc",
        CleanupQueue::Credit => "credit",
    };
    let cursor = &state.tables.upload_after[queue as usize];
    let after = cursor.lock().clone();
    let resp = query_rows(state, kind, after, None, limit)?;
    *cursor.lock() = next_key(resp.last_evaluated_key)?;
    row_keys(kind, resp.items)
}

fn next_key(last: Option<TableKey>) -> Result<Option<String>> {
    match last {
        Some(TableKey {
            sk: Some(KeyScalar::String(sk)),
            ..
        }) => Ok(Some(sk)),
        Some(_) => Err(Error::unknown()),
        None => Ok(None),
    }
}

fn row_keys(kind: &str, items: Vec<Item>) -> Result<Vec<String>> {
    items
        .into_iter()
        .map(|item| match item.get("item_key") {
            Some(AttributeValue::S(sk)) => Ok(format!("{kind}/{sk}")),
            _ => Err(Error::unknown()),
        })
        .collect()
}

fn query_rows(
    state: &State,
    kind: &str,
    after: Option<String>,
    prefix: Option<String>,
    limit: usize,
) -> Result<QueryResp> {
    let mut vals = BTreeMap::from([(":k".to_owned(), AttributeValue::S(kind.to_owned()))]);
    let expression = if let Some(sk) = after {
        vals.insert(":a".into(), AttributeValue::S(sk));
        "record_kind = :k AND item_key > :a"
    } else if let Some(prefix) = prefix {
        vals.insert(":p".into(), AttributeValue::S(prefix));
        "record_kind = :k AND begins_with(item_key, :p)"
    } else {
        "record_kind = :k"
    };
    state
        .tables
        .client
        .tables()
        .query(&QueryReq {
            table_id: state.tables.uploads().map_err(map_table_err)?,
            index_name: None,
            key_condition: KeyCondition {
                expression: expression.into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: vals,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: limit.min(MAX_QUERY_LIMIT),
            exclusive_start_key: None,
        })
        .map_err(map_table_err)
}

pub(crate) fn pending_intents(
    state: &State,
    value: &Upload,
) -> Result<Vec<(String, Intent, ChunkId)>> {
    let prefix = format!("{:020}/{}/", value.expires, value.binding.id);
    let page = query_rows(state, "intent", None, Some(prefix), 32)?;
    page.items
        .iter()
        .map(|item| {
            let Some(AttributeValue::S(sk)) = item.get("item_key") else {
                return Err(Error::unknown());
            };
            let (intent, rev) = extract_val(item)?;
            Ok((format!("intent/{sk}"), intent, rev))
        })
        .collect()
}

// Use the upload partition's sort key as a durable lower bound. Rows for
// other incarnations, including unbound legacy uploads, are never candidates.
pub(crate) fn repo_uploads(
    state: &State,
    repo: &RepoRecord,
    after: Option<String>,
) -> Result<(Vec<upload::Binding>, Option<String>)> {
    let page = query_rows(state, "upload", after, None, 128)?;
    let mut bindings = Vec::new();
    for item in page.items {
        let Ok((binding, _)) = extract_val::<upload::Binding>(&item) else {
            continue;
        };
        if binding.repo == repo.name
            && binding.dataset == Some(repo.dataset)
            && binding.incarnation == repo.incarnation
        {
            if !matches!(item.get("item_key"), Some(AttributeValue::S(id)) if id == &binding.id) {
                return Err(Error::unknown());
            }
            bindings.push(binding);
        }
    }
    Ok((bindings, next_key(page.last_evaluated_key)?))
}
