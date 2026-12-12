use super::{decode, encoded, map_table_err, rev_cond, rev_from_item};
use crate::{
    manifest::Orphan,
    server::State,
    wire,
    wire::{Error, Result},
};
use contracts::table::{
    AttributeValue, ConditionExpr, DeleteItemReq, GetItemReq, Item, KeyCondition, KeyScalar,
    MAX_QUERY_LIMIT, PutItemReq, QueryReq, ReturnValues, TableId, TableKey, TransactWriteAction,
    TransactWriteReq,
};
use model::ChunkId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(super) const REPO_CATALOG_PK: &str = "repos";
const DELETE_BATCH_LIMIT: usize = 25;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ImageTagMutability {
    #[default]
    Mutable,
    Immutable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoRecord {
    pub name: String,
    pub incarnation: String,
    pub dataset: u64,
    #[serde(default)]
    tag_index: TagIndex,
    #[serde(skip_serializing_if = "Option::is_none")]
    delete_operation: Option<String>,
    #[serde(default)]
    pub created_at_secs: u64,
    #[serde(default)]
    pub image_tag_mutability: ImageTagMutability,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum TagIndex {
    #[default]
    Start,
    After(String),
    Ready,
}

impl RepoRecord {
    fn new(
        state: &State,
        name: impl Into<String>,
        created_at_secs: u64,
        mutability: ImageTagMutability,
    ) -> Result<Self> {
        Ok(Self {
            incarnation: wire::id()?,
            dataset: state.config.dataset.0,
            tag_index: TagIndex::Ready,
            delete_operation: None,
            name: name.into(),
            created_at_secs,
            image_tag_mutability: mutability,
        })
    }
}

#[derive(Debug)]
pub(crate) enum RepoError {
    NotFound,
    AlreadyExists,
    NotEmpty,
    Storage(Error),
}

impl From<Error> for RepoError {
    fn from(error: Error) -> Self {
        Self::Storage(error)
    }
}

fn repo_key(repo: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(REPO_CATALOG_PK.to_owned()),
        sk: Some(KeyScalar::String(repo.to_owned())),
    }
}

fn repo_record_item(record: &RepoRecord) -> Result<Item> {
    let val = encoded(record)?;
    let rev = ChunkId::from_bytes(&val);
    Ok(BTreeMap::from([
        (
            "catalog".to_owned(),
            AttributeValue::S(REPO_CATALOG_PK.to_owned()),
        ),
        ("repo".to_owned(), AttributeValue::S(record.name.clone())),
        ("val".to_owned(), AttributeValue::B(val)),
        ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
    ]))
}

mod lifecycle;
pub(super) use lifecycle::guard;
use lifecycle::resolve;
pub(crate) use lifecycle::{
    active_repo, ensure_repo, indexed_repo, load_repo, mark_repo, repo_exists,
};

pub(crate) fn create_repo(
    state: &State,
    repo: &str,
    mutability: ImageTagMutability,
) -> std::result::Result<RepoRecord, RepoError> {
    let tid = state.tables.repos().map_err(map_table_err)?;
    let record = RepoRecord::new(state, repo, super::now(), mutability)?;
    let item = repo_record_item(&record)?;
    match state.tables.client.tables().put_item(&PutItemReq {
        table_id: tid,
        item,
        condition: Some(ConditionExpr {
            expression: "attribute_not_exists(catalog)".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        }),
        return_values: ReturnValues::None,
    }) {
        Ok(_) => Ok(record),
        Err(model::Error::Conflict(_)) => Err(RepoError::AlreadyExists),
        Err(err) => Err(RepoError::Storage(map_table_err(err))),
    }
}

pub(crate) fn create_repo_strict(state: &State, repo: &str) -> Result<()> {
    match create_repo(state, repo, ImageTagMutability::Mutable) {
        Ok(_) => Ok(()),
        Err(RepoError::AlreadyExists) => {
            Err(model::Error::Conflict("repository already exists".into()).into())
        }
        Err(RepoError::Storage(err)) => Err(err),
        Err(RepoError::NotFound | RepoError::NotEmpty) => {
            Err(Error::new(500, "UNKNOWN", "unexpected repository state"))
        }
    }
}

pub(crate) fn list_repo_records(
    state: &State,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<(Vec<RepoRecord>, bool)> {
    if limit == 0 {
        return Ok((Vec::new(), false));
    }
    let (expr, vals) = match after {
        Some(a) => (
            "catalog = :c AND repo > :a".to_owned(),
            BTreeMap::from([
                (
                    ":c".to_owned(),
                    AttributeValue::S(REPO_CATALOG_PK.to_owned()),
                ),
                (":a".to_owned(), AttributeValue::S(a.to_owned())),
            ]),
        ),
        None if !prefix.is_empty() => (
            "catalog = :c AND begins_with(repo, :p)".to_owned(),
            BTreeMap::from([
                (
                    ":c".to_owned(),
                    AttributeValue::S(REPO_CATALOG_PK.to_owned()),
                ),
                (":p".to_owned(), AttributeValue::S(prefix.to_owned())),
            ]),
        ),
        None => (
            "catalog = :c".to_owned(),
            BTreeMap::from([(
                ":c".to_owned(),
                AttributeValue::S(REPO_CATALOG_PK.to_owned()),
            )]),
        ),
    };
    let Some(tid) = state.tables.repos_opt().map_err(map_table_err)? else {
        return Ok((Vec::new(), false));
    };
    let req_limit = limit.saturating_add(1).min(MAX_QUERY_LIMIT);
    let mut req = QueryReq {
        table_id: tid,
        index_name: None,
        key_condition: KeyCondition {
            expression: expr,
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: vals,
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: true,
        scan_index_forward: true,
        limit: req_limit,
        exclusive_start_key: None,
    };
    let mut out = Vec::new();
    loop {
        let resp = super::retry_table_contention(|| state.tables.client.tables().query(&req))
            .map_err(map_table_err)?;
        for item in resp.items {
            let Some((record, _)) = resolve(state, item)? else {
                continue;
            };
            if !record.name.starts_with(prefix) {
                return Ok((out, false));
            }
            if record.delete_operation.is_some() {
                continue;
            }
            if out.len() == limit {
                return Ok((out, true));
            }
            out.push(record);
        }
        if resp.last_evaluated_key.is_none() || !out.is_empty() {
            return Ok((out, resp.last_evaluated_key.is_some()));
        }
        req.exclusive_start_key = resp.last_evaluated_key;
    }
}

pub(crate) fn list_repos(
    state: &State,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<(Vec<String>, bool)> {
    let (records, more) = list_repo_records(state, prefix, after, limit)?;
    Ok((records.into_iter().map(|r| r.name).collect(), more))
}

fn has_any_repo_rows(state: &State, table_id: Option<TableId>, repo: &str) -> Result<bool> {
    let Some(tid) = table_id else {
        return Ok(false);
    };
    let resp = state
        .tables
        .client
        .tables()
        .query(&QueryReq {
            table_id: tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: "repo = :r".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":r".to_owned(),
                    AttributeValue::S(repo.to_owned()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: 1,
            exclusive_start_key: None,
        })
        .map_err(map_table_err)?;
    Ok(!resp.items.is_empty())
}

fn delete_keys_batched(state: &State, table_id: TableId, keys: Vec<TableKey>) -> Result<()> {
    for chunk in keys.chunks(DELETE_BATCH_LIMIT) {
        let items = chunk
            .iter()
            .cloned()
            .map(|key| TransactWriteAction::Delete {
                table_id,
                key,
                condition: None,
            })
            .collect();
        state
            .tables
            .client
            .tables()
            .transact_write(&TransactWriteReq {
                client_request_token: None,
                items,
            })
            .map_err(map_table_err)?;
    }
    Ok(())
}

fn delete_all_repo_tags(state: &State, repo: &str) -> Result<()> {
    let Some(tid) = state.tables.tags_opt().map_err(map_table_err)? else {
        return Ok(());
    };
    loop {
        let resp = state
            .tables
            .client
            .tables()
            .query(&QueryReq {
                table_id: tid,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "repo = :r".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":r".to_owned(),
                        AttributeValue::S(repo.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit: 100,
                exclusive_start_key: None,
            })
            .map_err(map_table_err)?;
        if resp.items.is_empty() {
            break;
        }
        let mut keys = Vec::with_capacity(resp.items.len());
        for item in &resp.items {
            if let Some(AttributeValue::S(sk)) = item.get("tag") {
                keys.push(TableKey {
                    pk: KeyScalar::String(repo.to_owned()),
                    sk: Some(KeyScalar::String(sk.clone())),
                });
            }
        }
        delete_keys_batched(state, tid, keys)?;
    }
    Ok(())
}

fn delete_all_repo_manifests(state: &State, repo: &RepoRecord, marker_rev: ChunkId) -> Result<()> {
    loop {
        let (records, more) = super::list_manifests(state, &repo.name, None, 32)?;
        for (record, rev) in records {
            crate::manifest::retire(state, (repo, marker_rev), &record, rev)?;
        }
        if !more {
            return Ok(());
        }
    }
}

fn delete_repo_gc_markers(state: &State, repo: &str) -> Result<()> {
    let mut after = None;
    loop {
        let page = super::list_manifest_gc::<Orphan>(state, 100, after.as_deref())?;
        let full = page.len() == 100;
        for (key, task, rev) in page {
            if task.repo == repo {
                if task.claimed {
                    crate::manifest::reclaim(state, &key, task, rev)?;
                } else if !task.owns_staging_key() {
                    // A delayed PUT still needs its marker. A mismatched key
                    // grants no authority to delete the referenced object.
                    super::delete_manifest_gc(state, &key, rev)?;
                }
            }
            after = Some(key);
        }
        if !full {
            return Ok(());
        }
    }
}

pub(super) fn marker_check(state: &State, repo: &str, rev: ChunkId) -> Result<TransactWriteAction> {
    Ok(TransactWriteAction::ConditionCheck {
        table_id: state.tables.repos().map_err(map_table_err)?,
        key: repo_key(repo),
        condition: rev_cond(rev),
    })
}

/// Keep private staging ownership intact until terminal settlement.
pub(crate) fn delete_repo(
    state: &State,
    repo: &str,
    force: bool,
    expected: Option<&str>,
    operation: Option<&str>,
) -> std::result::Result<RepoRecord, RepoError> {
    let _guard = state.lock_repository(repo);
    let Some((mut record, mut rev)) = load_repo(state, repo)? else {
        return Err(RepoError::NotFound);
    };
    if expected.is_some_and(|id| id != record.incarnation)
        || operation.is_some_and(|id| expected.is_none() || !wire::valid_id(id))
    {
        return Err(Error::new(409, "NAME_INVALID", "repository delete identity mismatch").into());
    }
    let tid = state.tables.repos().map_err(map_table_err)?;
    // Only the winner of the durable fence may start destructive work.
    // An ambiguous result must never restart a sweep by repository name.
    record.delete_operation = Some(match operation {
        Some(id) => id.to_owned(),
        None => wire::id().map_err(Error::from)?,
    });
    let item = repo_record_item(&record)?;
    state
        .tables
        .client
        .tables()
        .put_item(&PutItemReq {
            table_id: tid,
            item,
            condition: Some(rev_cond(rev)),
            return_values: ReturnValues::None,
        })
        .map_err(map_table_err)?;
    rev = ChunkId::from_bytes(&encoded(&record)?);
    if !force {
        let empty = || -> Result<bool> {
            let tags = state.tables.tags_opt().map_err(map_table_err)?;
            let manifests = state.tables.manifests_opt().map_err(map_table_err)?;
            Ok(!has_any_repo_rows(state, tags, repo)?
                && !has_any_repo_rows(state, manifests, repo)?)
        };
        match empty() {
            Ok(true) => (),
            result => {
                record.delete_operation = None;
                state
                    .tables
                    .client
                    .tables()
                    .put_item(&PutItemReq {
                        table_id: tid,
                        item: repo_record_item(&record)?,
                        condition: Some(rev_cond(rev)),
                        return_values: ReturnValues::None,
                    })
                    .map_err(map_table_err)?;
                result?;
                return Err(RepoError::NotEmpty);
            }
        }
        #[cfg(test)]
        if let Some(hook) = state.tables.before_delete.lock().take() {
            hook();
        }
    } else {
        delete_all_repo_tags(state, repo)?;
        delete_all_repo_manifests(state, &record, rev)?;
        delete_repo_gc_markers(state, repo)?;
    }
    state
        .tables
        .client
        .tables()
        .delete_item(&DeleteItemReq {
            table_id: tid,
            key: repo_key(repo),
            condition: Some(rev_cond(rev)),
            return_values: ReturnValues::None,
        })
        .map_err(map_table_err)?;
    Ok(record)
}

#[cfg(test)]
mod tests;
