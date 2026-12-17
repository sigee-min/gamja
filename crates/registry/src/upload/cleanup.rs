use super::*;
use model::ChunkId;

pub(crate) fn cleanup_intent(
    state: &State,
    intent_key: &str,
    intent: &Intent,
    intent_rev: ChunkId,
) -> Result<()> {
    intent.binding.verify(state)?;
    intent.binding.owns(&intent.binding, &intent.key)?;
    let intent_rev = storage::claim_intent(state, intent_key, intent, intent_rev)?;
    remove_private(state, &intent.key, None)?;
    match storage::settle_intent(state, intent_key, intent, intent_rev) {
        Ok(()) => Ok(()),
        Err(error) => {
            if storage::load_upload_kv::<Intent>(state, intent_key)?.is_none() {
                return Ok(());
            }
            if matches!(error.status, 409) {
                return Err(Error::busy());
            }
            Err(error)
        }
    }
}

/// A repository retirement worker can replay this operation for one
/// immutable binding without traversing or reopening the repository.
fn cancel_bound(state: &State, binding: &Binding) -> Result<Option<Upload>> {
    binding.verify(state)?;
    let k = key(&binding.id);
    let Some((mut value, rev)) = storage::load_upload_kv::<Upload>(state, &k)? else {
        return Ok(None);
    };
    if value.binding != *binding {
        return Err(Error::unknown());
    }
    let next = value.phase.cancel();
    if next != value.phase {
        value.phase = next;
        if let Err(error) = storage::terminal_upload_tx(state, &k, rev, &value) {
            let Some((stored, _)) = storage::load_upload_kv::<Upload>(state, &k)? else {
                return Ok(None);
            };
            if stored.binding != *binding
                || stored.owner != value.owner
                || stored.phase.terminal().is_none()
            {
                return Err(error);
            }
            value = stored;
        }
    }
    Ok(Some(value))
}

/// Called with the repository fenced. Foreground requests can hold the
/// upload lock before the repository lock, so never wait in reverse order.
/// A busy upload or an unfinished batch leaves the deletion fence in place.
pub(crate) fn retire_page(
    state: &State,
    repo: &storage::RepoRecord,
    after: Option<String>,
) -> Result<Option<String>> {
    let (bindings, next) = storage::repo_uploads(state, repo, after)?;
    // A dense page must not monopolize the maintenance worker. The retired
    // rows are gone on retry, even when the page cursor cannot yet advance.
    const MAX_RETIREMENTS: usize = 32;
    for (index, binding) in bindings.into_iter().enumerate() {
        if index == MAX_RETIREMENTS {
            return Err(Error::busy());
        }
        let _guard = state.try_lock_upload(&binding.id).ok_or_else(Error::busy)?;
        if !retire(state, &binding)? {
            return Err(Error::busy());
        }
    }
    Ok(next)
}

/// Terminal decisions fence new reservations. Drain the existing ones
/// before dropping the upload and its slot receipt, even before expiry.
fn retire(state: &State, binding: &Binding) -> Result<bool> {
    let Some(mut value) = cancel_bound(state, binding)? else {
        return Ok(true);
    };
    let entries = storage::pending_intents(state, &value)?;
    for (entry, intent, rev) in &entries {
        binding.owns(&intent.binding, &intent.key)?;
        cleanup_intent(state, entry, intent, *rev)?;
    }
    if !entries.is_empty() && !storage::pending_intents(state, &value)?.is_empty() {
        return Ok(false);
    }
    cleanup_parts(state, &mut value, 32)?;
    if value.cleanup != value.parts {
        return Ok(false);
    }
    storage::remove_settled_upload(state, &value)?;
    Ok(true)
}

pub(crate) fn cancel(state: &Arc<State>, repo: &str, id: &str, owner: &str) -> Result<()> {
    let (value, _) = get(state, repo, id, owner)?;
    let Some(mut end) = cancel_bound(state, &value.binding)? else {
        return Ok(());
    };
    if end.phase.terminal() != Some(Terminal::Private) {
        return Err(Error::unknown());
    }
    let _ = cleanup_parts(state, &mut end, 32);
    Ok(())
}

pub(super) fn cleanup_parts(state: &State, value: &mut Upload, limit: u32) -> Result<()> {
    if value.phase.terminal().is_none() {
        return Err(Error::new(
            500,
            "UNKNOWN",
            "cleanup requested for active upload",
        ));
    }
    let id = value.binding.id.clone();
    storage::quota_stripes::drain(state, &id)?;
    let k = key(&id);
    for _ in 0..limit {
        let Some((current, rev)) = storage::load_upload_kv::<Upload>(state, &k)? else {
            return Ok(());
        };
        if current.binding != value.binding
            || current.phase != value.phase
            || current.cleanup > current.parts
        {
            return Err(Error::unknown());
        }
        *value = current;
        if value.cleanup == value.parts {
            storage::clear_gc_marker(state, &format!("gc/{id}"))?;
            return Ok(());
        }
        let index = value.cleanup;
        let pk = part_key(&id, index);
        let Some((part, part_rev)) = storage::load_upload_kv::<Part>(state, &pk)? else {
            if storage::load_upload_kv::<Upload>(state, &k)?
                .is_none_or(|(stored, _)| stored.cleanup > index)
            {
                continue;
            }
            return Err(Error::new(500, "UNKNOWN", "cleanup part record missing"));
        };
        value.binding.verify(state)?;
        value.binding.owns(&part.binding, &part.key)?;
        remove_private(state, &part.key, Some(&part))?;
        let mut next = value.clone();
        next.cleanup += 1;
        if let Err(error) = storage::cleanup_part_tx(state, &k, rev, &next, &pk, part_rev, &part) {
            let Some((stored, _)) = storage::load_upload_kv::<Upload>(state, &k)? else {
                return Ok(());
            };
            if stored.binding != value.binding || stored.cleanup <= index {
                return Err(error);
            }
            next = stored;
        }
        *value = next;
        if value.cleanup == value.parts {
            break;
        }
    }
    Ok(())
}

fn remove_private(state: &State, key: &str, part: Option<&Part>) -> Result<()> {
    let dataset = state.config.dataset;
    let info = match state.objects.head_object(dataset, key) {
        Ok(info) => info,
        Err(model::Error::NotFound) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if info.dataset_id != dataset
        || info.key != key
        || part.is_some_and(|p| {
            p.bytes != info.size || p.object_version != model::hex::encode(&info.version.0)
        })
    {
        return Err(Error::unknown());
    }
    match state
        .objects
        .delete_object(dataset, key, ObjectCondition::Version(info.version))
    {
        Ok(()) | Err(model::Error::NotFound) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

// A PUT can finish after the intent was claimed and removed. Every live
// producer and registered part has an unbroken charge for its unique nonce.
// Skip even uncharged keys until the upload itself has retired.
fn sweep_late_parts(state: &State, limit: usize) -> Result<()> {
    if limit == 0 {
        return Ok(());
    }
    let cursor = &state.tables.part_after;
    let after = cursor.lock().clone();
    let page = state.objects.list_objects(
        state.config.dataset,
        "upload-data/",
        after.as_deref(),
        limit.min(32),
    )?;
    *cursor.lock() = page.next_cursor;
    for info in page.objects {
        let Ok((entry, intent)) =
            serde_json::from_slice::<(String, Intent)>(&info.application_metadata)
        else {
            continue;
        };
        let Ok(expires) = Intent::expiry(&entry) else {
            continue;
        };
        let id = &intent.binding.id;
        if info.dataset_id == state.config.dataset
            && !intent.claimed
            && intent.key == info.key
            && (intent.bytes == 0 || intent.bytes == info.size)
            && intent.binding.verify(state).is_ok()
            && intent.verify_location(&entry, expires).is_ok()
            && storage::load_upload_kv::<Upload>(state, &key(id))?.is_none()
            && !storage::quota_stripes::tracked(state, id, &info.key)?
        {
            state.objects.delete_object(
                info.dataset_id,
                &info.key,
                ObjectCondition::Version(info.version),
            )?;
        }
    }
    Ok(())
}

pub(crate) fn cleanup(state: &Arc<State>, limit: usize) -> Result<()> {
    storage::blobs::cleanup(state, limit)?;
    for entry in storage::cleanup_page(state, storage::CleanupQueue::Intent, limit)? {
        let expiry = Intent::expiry(&entry)?;
        if expiry > storage::now() {
            continue;
        }
        if let Some((intent, rev)) = storage::load_upload_kv::<Intent>(state, &entry)? {
            if intent.binding.verify(state).is_err()
                || intent.verify_location(&entry, expiry).is_err()
            {
                continue;
            }
            let Some(_guard) = state.try_lock_upload(&intent.binding.id) else {
                continue;
            };
            cleanup_intent(state, &entry, &intent, rev)?;
        }
    }

    for entry in storage::cleanup_page(state, storage::CleanupQueue::Gc, limit)? {
        let id = entry.strip_prefix("gc/").ok_or_else(Error::unknown)?;
        let Some(_guard) = state.try_lock_upload(id) else {
            continue;
        };
        if let Some((mut value, _)) = storage::load_upload_kv::<Upload>(state, &key(id))? {
            if value.binding.id != id || value.binding.verify(state).is_err() {
                continue;
            }
            cleanup_parts(state, &mut value, 32)?;
        } else {
            storage::clear_gc_marker(state, &entry)?;
        }
    }

    for entry in storage::cleanup_page(state, storage::CleanupQueue::Expiry, limit)? {
        expire_at(state, &entry, storage::now())?;
    }
    storage::quota_stripes::recover(state, limit)?;
    let _ = sweep_late_parts(state, limit);
    Ok(())
}

pub(crate) fn expire_at(state: &State, entry: &str, now: u64) -> Result<()> {
    let Some((_, tail)) = entry.split_once('/') else {
        return Ok(());
    };
    let Some((expiry, id)) = tail.split_once('/') else {
        return Ok(());
    };
    let expiry = expiry
        .parse::<u64>()
        .map_err(|_| Error::new(500, "UNKNOWN", "invalid upload expiry index"))?;
    if expiry > now {
        return Ok(());
    }
    let Some(_guard) = state.try_lock_upload(id) else {
        return Ok(());
    };
    let Some((value, _)) = storage::load_upload_kv::<Upload>(state, &key(id))? else {
        storage::clear_gc_marker(state, entry)?;
        return Ok(());
    };
    if value.expires != expiry || value.binding.id != id || value.binding.verify(state).is_err() {
        return Ok(());
    }
    retire(state, &value.binding)?;
    Ok(())
}

