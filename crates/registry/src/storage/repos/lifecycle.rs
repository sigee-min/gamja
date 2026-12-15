use super::*;

pub(super) fn read_marker(state: &State, repo: &str) -> Result<Option<Item>> {
    let Some(tid) = state.tables.repos_opt().map_err(map_table_err)? else {
        return Ok(None);
    };
    let req = GetItemReq {
        table_id: tid,
        key: repo_key(repo),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    };
    let resp = super::super::retry_table_contention(|| state.tables.client.tables().get_item(&req))
        .map_err(map_table_err)?;
    Ok(resp.item)
}

pub(super) fn invalid() -> Error {
    Error::new(
        409,
        "NAME_INVALID",
        "repository identity is missing, fenced or changed",
    )
}

pub(super) fn current(state: &State, item: &Item) -> Result<(RepoRecord, ChunkId)> {
    let (record, rev) = extract_val::<RepoRecord>(item).map_err(|_| invalid())?;
    if !matches!(item.get("repo"), Some(AttributeValue::S(name)) if name == &record.name)
        || !wire::valid_id(&record.incarnation)
        || record.dataset != state.config.dataset.0
    {
        return Err(invalid());
    }
    Ok((record, rev))
}

pub(crate) fn load_repo(state: &State, repo: &str) -> Result<Option<(RepoRecord, ChunkId)>> {
    let Some(item) = read_marker(state, repo)? else {
        return Ok(None);
    };
    let (record, rev) = current(state, &item)?;
    if record.delete_operation.is_some() || record.name != repo {
        return Err(invalid());
    }
    Ok(Some((record, rev)))
}

pub(crate) fn repo_exists(state: &State, repo: &str) -> Result<bool> {
    Ok(load_repo(state, repo)?.is_some())
}

pub(crate) fn ensure_repo(state: &State, repo: &str) -> Result<RepoRecord> {
    if let Some((record, _)) = load_repo(state, repo)? {
        return Ok(record);
    }
    match create_repo(state, repo, ImageTagMutability::Mutable) {
        Ok(record) => Ok(record),
        Err(RepoError::AlreadyExists) => Ok(load_repo(state, repo)?.ok_or_else(invalid)?.0),
        Err(RepoError::Storage(e)) => Err(e),
        Err(_) => Err(invalid()),
    }
}

pub(crate) fn active_repo(state: &State, repo: &str, incarnation: &str) -> Result<ChunkId> {
    let (record, rev) = load_repo(state, repo)?.ok_or_else(invalid)?;
    if record.incarnation != incarnation {
        return Err(invalid());
    }
    Ok(rev)
}

pub(in crate::storage) fn guard(
    state: &State,
    repo: &str,
    incarnation: &str,
) -> Result<TransactWriteAction> {
    marker_check(state, repo, active_repo(state, repo, incarnation)?)
}
