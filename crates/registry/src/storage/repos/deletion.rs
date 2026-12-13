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
    let (record, rev) = match &record.delete_operation {
        None => fence(state, record, rev, force, operation)?,
        Some(DeleteOperation::Force {
            client_operation, ..
        }) if force && operation == client_operation.as_deref() => (record, rev),
        Some(DeleteOperation::IfEmpty {
            client_operation, ..
        }) if !force && operation == client_operation.as_deref() => (record, rev),
        _ => return Err(mismatch().into()),
    };
    finish_delete(state, record, rev)
}

pub(super) fn finish_delete(
    state: &State,
    mut record: RepoRecord,
    mut rev: ChunkId,
) -> std::result::Result<RepoRecord, RepoError> {
    // The marker revision binds incarnation, mode, server attempt and client
    // operation. Every destructive catalog transaction must compare it.
    let (is_force, attempt, client) = match &record.delete_operation {
        Some(DeleteOperation::Force {
            force,
            client_operation,
            ..
        }) => (true, force, client_operation),
        Some(DeleteOperation::IfEmpty {
            if_empty,
            client_operation,
        }) => (false, if_empty, client_operation),
        _ => return Err(lifecycle::invalid().into()),
    };
    if !wire::valid_id(attempt)
        || client.as_deref().is_some_and(|id| !wire::valid_id(id))
        || rev != ChunkId::from_bytes(&encoded(&record)?)
    {
        return Err(lifecycle::invalid().into());
    }
    if is_force {
        rev = retire_uploads(state, &mut record, rev)?;
        delete_all_repo_tags(state, &record.name, rev)?;
        delete_all_repo_manifests(state, &record, rev)?;
        delete_repo_gc_markers(state, &record.name, rev)?;
    } else {
        restore_if_occupied(state, &mut record, rev)?;
    }
    crate::storage::blobs::retire_repo(state, &record, rev)?;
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
        DeleteOperation::Force {
            force: wire::id()?,
            upload_after: None,
            client_operation: operation.map(str::to_owned),
        }
    } else {
        DeleteOperation::IfEmpty {
            if_empty: wire::id()?,
            client_operation: operation.map(str::to_owned),
        }
    });
    let rev = save_fence(state, &record, rev)?;
    Ok((record, rev))
}

// Admission and publication compare the active marker, so this incarnation
// cannot gain uploads behind the cursor. Checkpoint only fully retired pages.
// A crash before checkpoint replays the remaining rows under the same fence.
fn retire_uploads(state: &State, record: &mut RepoRecord, mut rev: ChunkId) -> Result<ChunkId> {
    const PAGES_PER_PASS: usize = 16;
    for _ in 0..PAGES_PER_PASS {
        let Some(DeleteOperation::Force { upload_after, .. }) = &record.delete_operation else {
            return Err(lifecycle::invalid());
        };
        let Some(next) = crate::upload::cleanup::retire_page(state, record, upload_after.clone())?
        else {
            return Ok(rev);
        };
        let Some(DeleteOperation::Force { upload_after, .. }) = &mut record.delete_operation else {
            return Err(lifecycle::invalid());
        };
        *upload_after = Some(next);
        rev = save_fence(state, record, rev)?;
    }
    Err(Error::busy())
}

fn save_fence(state: &State, record: &RepoRecord, rev: ChunkId) -> Result<ChunkId> {
    let tid = state.tables.repos().map_err(map_table_err)?;
    let item = repo_record_item(record)?;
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
    Ok(ChunkId::from_bytes(&encoded(record)?))
}

fn restore_if_occupied(
    state: &State,
    record: &mut RepoRecord,
    rev: ChunkId,
) -> std::result::Result<(), RepoError> {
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
                item: repo_record_item(record)?,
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
    Ok(())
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
        if !record.migrating_blobs
            && matches!(
                record.delete_operation,
                Some(DeleteOperation::IfEmpty { .. } | DeleteOperation::Force { .. })
            )
            && let Some(_guard) = state.try_lock_repository(&record.name)
        {
            // Failed writes leave the exact fence for the next pass.
            let _ = finish_delete(state, record, rev);
        }
    }
    Ok(())
}
