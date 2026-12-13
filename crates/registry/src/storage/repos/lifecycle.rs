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

pub(super) fn current(state: &State, item: &Item) -> Result<Option<(RepoRecord, ChunkId)>> {
    let (Some(AttributeValue::S(name)), Some(AttributeValue::B(raw))) =
        (item.get("repo"), item.get("val"))
    else {
        return Err(invalid());
    };
    if raw == name.as_bytes() {
        return Ok(None);
    }
    let rev = rev_from_item(item, raw);
    let json = decode::<serde_json::Value>(raw)?.0;
    if json["name"].as_str() != Some(name) {
        return Err(invalid());
    }
    if json.get("binding_dataset").is_some() {
        let record = serde_json::from_value::<RepoRecord>(json).map_err(|_| invalid())?;
        if !wire::valid_id(&record.incarnation)
            || record.dataset != state.config.dataset.0
            || rev != ChunkId::from_bytes(raw)
        {
            return Err(invalid());
        }
        return Ok(Some((record, rev)));
    }
    Ok(None)
}

// Upgrade only the exact legacy payload we observed. A concurrent creator,
// migrator or delete wins over our proposal and we read the winner back.
pub(super) fn resolve(state: &State, mut item: Item) -> Result<Option<(RepoRecord, ChunkId)>> {
    for _ in 0..8 {
        let Some(AttributeValue::S(name)) = item.get("repo") else {
            return Err(invalid());
        };
        let Some(AttributeValue::B(raw)) = item.get("val") else {
            return Err(invalid());
        };
        let record = if let Some((mut record, rev)) = current(state, &item)? {
            if !record.migrating_blobs {
                return Ok(Some((record, rev)));
            }
            match crate::storage::blobs::migrate(state, &record, rev) {
                Ok(()) => record.migrating_blobs = false,
                Err(error) => {
                    let Some(latest) = read_marker(state, name)? else {
                        return Ok(None);
                    };
                    if latest == item {
                        return Err(error);
                    }
                    item = latest;
                    continue;
                }
            }
            record
        } else {
            let mut json = if raw == name.as_bytes() {
                serde_json::json!({"name":name})
            } else {
                decode::<serde_json::Value>(raw)?.0
            };
            if let Some(id) = json.get("incarnation") {
                if !id.as_str().is_some_and(wire::valid_id)
                    || json["dataset"].as_u64() != Some(state.config.dataset.0)
                    || rev_from_item(&item, raw) != ChunkId::from_bytes(raw)
                {
                    return Err(invalid());
                }
            } else {
                if json.get("dataset").is_some() || json.get("delete_operation").is_some() {
                    return Err(invalid());
                }
                json["incarnation"] = wire::id()?.into();
            }
            json["binding_dataset"] = state.config.dataset.0.into();
            json["migrating_blobs"] = true.into();
            serde_json::from_value::<RepoRecord>(json).map_err(|_| invalid())?
        };
        let condition = ConditionExpr {
            expression: "val = :old".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":old".into(), AttributeValue::B(raw.clone()))]),
        };
        match state.tables.client.tables().put_item(&PutItemReq {
            table_id: state.tables.repos().map_err(map_table_err)?,
            item: repo_record_item(&record)?,
            condition: Some(condition),
            return_values: ReturnValues::None,
        }) {
            Ok(_) | Err(model::Error::Conflict(_)) => (),
            Err(e) => return Err(map_table_err(e)),
        }
        let Some(current) = read_marker(state, name)? else {
            return Ok(None);
        };
        item = current;
    }
    Err(Error::busy())
}

pub(crate) fn load_repo(state: &State, repo: &str) -> Result<Option<(RepoRecord, ChunkId)>> {
    let Some(item) = read_marker(state, repo)? else {
        return Ok(None);
    };
    let result = resolve(state, item)?;
    if result
        .as_ref()
        .is_some_and(|(record, _)| record.delete_operation.is_some() || record.name != repo)
    {
        return Err(invalid());
    }
    Ok(result)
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

/// Upgrade a bounded page of existing tag projections. The marker and every
/// rewritten row commit together. Concurrent retags invalidate the entire page.
pub(crate) fn indexed_repo(state: &State, name: &str) -> Result<Option<RepoRecord>> {
    let Some((mut repo, rev)) = load_repo(state, name)? else {
        return Ok(None);
    };
    let after = match &repo.tag_index {
        TagIndex::Ready => return Ok(Some(repo)),
        TagIndex::Start => None,
        TagIndex::After(t) => Some(t.as_str()),
    };
    let (tags, more) = crate::storage::list_tags(state, name, after, 16)?;
    let mut items = Vec::with_capacity(tags.len() + 1);
    for (tag, rev) in &tags {
        items.push(TransactWriteAction::Put {
            table_id: state.tables.tags().map_err(map_table_err)?,
            item: crate::storage::tag_index::tag_item(&repo, tag)?,
            condition: Some(rev_cond(*rev)),
        });
    }
    repo.tag_index = if more {
        TagIndex::After(tags.last().ok_or_else(invalid)?.0.name.clone())
    } else {
        TagIndex::Ready
    };
    items.push(TransactWriteAction::Put {
        table_id: state.tables.repos().map_err(map_table_err)?,
        item: repo_record_item(&repo)?,
        condition: Some(rev_cond(rev)),
    });
    state
        .tables
        .client
        .tables()
        .transact_write(&TransactWriteReq::untokenized(items))
        .map_err(map_table_err)?;
    if more {
        return Err(Error::busy());
    }
    Ok(Some(repo))
}
