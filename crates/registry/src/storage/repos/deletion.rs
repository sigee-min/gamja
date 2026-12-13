use super::*;

/// Keep private staging ownership intact until terminal settlement.
pub(crate) fn delete_repo(
    state: &State,
    repo: &str,
    force: bool,
    expected: Option<&str>,
    operation: Option<&str>,
) -> std::result::Result<RepoRecord, RepoError> {
    let _guard = state.lock_repository(repo);
    let Some(item) = lifecycle::read_marker(state, repo)? else {
        return Err(RepoError::NotFound);
    };
    let Some((record, rev)) = resolve(state, item)? else {
        return Err(RepoError::NotFound);
    };
    let mismatch = || Error::new(409, "NAME_INVALID", "repository delete identity mismatch");
    if record.name != repo
        || expected.is_some_and(|id| id != record.incarnation)
        || operation.is_some_and(|id| expected.is_none() || !wire::valid_id(id))
    {
        return Err(mismatch().into());
    }
    if let Some(pending) = &record.delete_operation {
        // Only a matching non-destructive retry can join an existing fence.
        // In particular never replay a force sweep by name.
        if !force
            && let DeleteOperation::IfEmpty {
                client_operation, ..
            } = pending
            && operation == client_operation.as_deref()
        {
            return finish_if_empty(state, record, rev);
        }
        return Err(mismatch().into());
    }
    let (record, rev) = fence(state, record, rev, force, operation)?;
    if !force {
        return finish_if_empty(state, record, rev);
    }
    delete_all_repo_tags(state, repo)?;
    delete_all_repo_manifests(state, &record, rev)?;
    delete_repo_gc_markers(state, repo)?;
    remove_marker(state, record, rev)
}

pub(super) fn fence(
    state: &State,
    mut record: RepoRecord,
    rev: ChunkId,
    force: bool,
    operation: Option<&str>,
) -> Result<(RepoRecord, ChunkId)> {
    record.delete_operation = Some(if force {
        DeleteOperation::Force(match operation {
            Some(id) => id.to_owned(),
            None => wire::id()?,
        })
    } else {
        DeleteOperation::IfEmpty {
            if_empty: wire::id()?,
            client_operation: operation.map(str::to_owned),
        }
    });
    let tid = state.tables.repos().map_err(map_table_err)?;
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
    let rev = ChunkId::from_bytes(&encoded(&record)?);
    Ok((record, rev))
}

// The marker revision hashes the entire validated identity, including the
// incarnation, mode and unique attempt. Both terminal writes compare it, so
// another gateway winning recovery cannot redirect this work to a new repo.
pub(super) fn finish_if_empty(
    state: &State,
    mut record: RepoRecord,
    rev: ChunkId,
) -> std::result::Result<RepoRecord, RepoError> {
    let Some(DeleteOperation::IfEmpty {
        if_empty,
        client_operation,
    }) = &record.delete_operation
    else {
        return Err(lifecycle::invalid().into());
    };
    if !wire::valid_id(if_empty)
        || client_operation
            .as_deref()
            .is_some_and(|id| !wire::valid_id(id))
        || rev != ChunkId::from_bytes(&encoded(&record)?)
    {
        return Err(lifecycle::invalid().into());
    }
    let repo = &record.name;
    // An inconclusive read leaves the fence intact for the next pass.
    let tags = state.tables.tags_opt().map_err(map_table_err)?;
    let manifests = state.tables.manifests_opt().map_err(map_table_err)?;
    if has_any_repo_rows(state, tags, repo)? || has_any_repo_rows(state, manifests, repo)? {
        record.delete_operation = None;
        state
            .tables
            .client
            .tables()
            .put_item(&PutItemReq {
                table_id: state.tables.repos().map_err(map_table_err)?,
                item: repo_record_item(&record)?,
                condition: Some(rev_cond(rev)),
                return_values: ReturnValues::None,
            })
            .map_err(map_table_err)?;
        return Err(RepoError::NotEmpty);
    }
    #[cfg(test)]
    if let Some(hook) = state.tables.before_delete.lock().take() {
        hook();
    }
    remove_marker(state, record, rev)
}

fn remove_marker(
    state: &State,
    record: RepoRecord,
    rev: ChunkId,
) -> std::result::Result<RepoRecord, RepoError> {
    let tid = state.tables.repos().map_err(map_table_err)?;
    state
        .tables
        .client
        .tables()
        .delete_item(&DeleteItemReq {
            table_id: tid,
            key: repo_key(&record.name),
            condition: Some(rev_cond(rev)),
            return_values: ReturnValues::None,
        })
        .map_err(map_table_err)?;
    Ok(record)
}

// Visit one bounded catalog page per maintenance tick. Restarting the cursor
// is safe because the fence itself contains all recovery authority.
pub(crate) fn recover_deletes(state: &State, limit: usize) -> Result<()> {
    let Some(tid) = state.tables.repos_opt().map_err(map_table_err)? else {
        return Ok(());
    };
    let mut req = catalog_query(tid, "", None, limit);
    req.exclusive_start_key = state.tables.repo_after.lock().clone();
    let page = state
        .tables
        .client
        .tables()
        .query(&req)
        .map_err(map_table_err)?;
    *state.tables.repo_after.lock() = page.last_evaluated_key;
    for item in page.items {
        let Ok(Some((record, rev))) = lifecycle::current(state, &item) else {
            continue;
        };
        if matches!(
            record.delete_operation,
            Some(DeleteOperation::IfEmpty { .. })
        ) && let Some(_guard) = state.try_lock_repository(&record.name)
        {
            // Failed writes leave the exact fence for the next pass.
            let _ = finish_if_empty(state, record, rev);
        }
    }
    Ok(())
}
