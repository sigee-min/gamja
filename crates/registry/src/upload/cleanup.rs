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
    match state
        .objects
        .delete_object(state.config.dataset, &intent.key, ObjectCondition::Any)
    {
        Ok(()) | Err(model::Error::NotFound) => {}
        Err(error) => return Err(error.into()),
    }
    match storage::delete_intent(state, intent_key, intent_rev) {
        Ok(()) => state.release_spool_quota(intent.bytes),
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

pub(super) fn terminal(state: &State, value: &Upload, mut rev: ChunkId) -> Result<()> {
    let _counter = state.lock_counter();
    for _ in 0..8 {
        match storage::terminal_upload_tx(state, &key(&value.binding.id), rev, value) {
            Ok(()) => return Ok(()),
            Err(error) => {
                if let Some((stored, fresh_rev)) =
                    storage::load_upload_kv::<Upload>(state, &key(&value.binding.id))?
                {
                    if stored.binding != value.binding {
                        return Err(Error::unknown());
                    }
                    if stored.phase == value.phase {
                        return Ok(());
                    }
                    if matches!(error.status, 409) {
                        rev = fresh_rev;
                        continue;
                    }
                }
                return Err(error);
            }
        }
    }
    Err(Error::busy())
}

pub(crate) fn cancel(state: &Arc<State>, repo: &str, id: &str, owner: &str) -> Result<()> {
    let (mut value, rev) = get(state, repo, id, owner)?;
    if value.phase == "complete" {
        return Err(Error::unknown());
    }
    if value.phase != "canceled" {
        value.phase = "canceled".into();
        terminal(state, &value, rev)?;
    }
    let _ = cleanup_parts(state, &mut value, 32);
    Ok(())
}

pub(super) fn cleanup_parts(state: &State, value: &mut Upload, limit: u32) -> Result<()> {
    if !matches!(value.phase.as_str(), "complete" | "canceled") {
        return Err(Error::new(
            500,
            "UNKNOWN",
            "cleanup requested for active upload",
        ));
    }
    let complete_at_entry = value.cleanup == value.parts;
    for index in value.cleanup..value.parts.min(value.cleanup + limit) {
        if index < value.cleanup {
            continue;
        }
        let pkey = part_key(&value.binding.id, index);
        let Some((part, part_rev)) = storage::load_upload_kv::<Part>(state, &pkey)? else {
            if let Some((stored, _)) =
                storage::load_upload_kv::<Upload>(state, &key(&value.binding.id))?
                && stored.cleanup > index
            {
                *value = stored;
                continue;
            }
            return Err(Error::new(500, "UNKNOWN", "cleanup part record missing"));
        };
        value.binding.verify(state)?;
        value.binding.owns(&part.binding, &part.key)?;
        match state
            .objects
            .delete_object(state.config.dataset, &part.key, ObjectCondition::Any)
        {
            Ok(()) | Err(model::Error::NotFound) => {}
            Err(error) => return Err(error.into()),
        }
        let mut cur = value.clone();
        let mut cur_rev = storage::load_upload_kv::<Upload>(state, &key(&value.binding.id))?
            .map(|(_, r)| r)
            .unwrap_or_else(|| ChunkId::from_bytes(&encoded(&cur).unwrap_or_default()));
        let mut next = cur.clone();
        next.cleanup = index + 1;
        let mut done = false;
        let mut released_here = false;
        for _ in 0..8 {
            let last = next.cleanup == next.parts;
            match storage::cleanup_part_tx(
                state,
                &key(&value.binding.id),
                cur_rev,
                &next,
                &pkey,
                part_rev,
                last,
            ) {
                Ok(()) => {
                    done = true;
                    released_here = true;
                    break;
                }
                Err(error) => {
                    if let Some((stored, fresh_rev)) =
                        storage::load_upload_kv::<Upload>(state, &key(&value.binding.id))?
                    {
                        if stored.cleanup >= next.cleanup {
                            next = stored;
                            done = true;
                            if !matches!(error.status, 409) {
                                released_here = true;
                            }
                            break;
                        }
                        if matches!(error.status, 409) {
                            cur = stored;
                            cur_rev = fresh_rev;
                            next = cur.clone();
                            next.cleanup = index + 1;
                            continue;
                        }
                    }
                    return Err(error);
                }
            }
        }
        if !done {
            return Err(Error::busy());
        }
        if released_here {
            state.release_spool_quota(part.bytes)?;
        }
        *value = next;
    }
    if complete_at_entry {
        let gc_key = format!("gc/{}", value.binding.id);
        let _ = storage::clear_gc_marker(state, &gc_key);
    }
    Ok(())
}

pub(crate) fn cleanup(state: &Arc<State>, limit: usize) -> Result<()> {
    for entry in storage::list_uploads_prefix(state, "intent/", limit)? {
        let expiry = entry
            .split('/')
            .nth(1)
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| Error::new(500, "UNKNOWN", "invalid intent expiry"))?;
        if expiry > storage::now() {
            continue;
        }
        if let Some((intent, rev)) = storage::load_upload_kv::<Intent>(state, &entry)? {
            if intent.binding.verify(state).is_err() {
                continue;
            }
            let Some(_guard) = state.try_lock_upload(&intent.binding.id) else {
                continue;
            };
            cleanup_intent(state, &entry, &intent, rev)?;
        }
    }

    for entry in storage::list_uploads_prefix(state, "gc/", limit)? {
        let id = entry.strip_prefix("gc/").ok_or_else(Error::unknown)?;
        let Some(_guard) = state.try_lock_upload(id) else {
            continue;
        };
        if let Some((mut value, _)) = storage::load_upload_kv::<Upload>(state, &key(id))? {
            if value.binding.verify(state).is_err() {
                continue;
            }
            cleanup_parts(state, &mut value, 32)?;
        } else {
            storage::clear_gc_marker(state, &entry)?;
        }
    }
    state.flush_spool_lease()?;
    for entry in storage::list_uploads_prefix(state, "expiry/", limit)? {
        let Some((_, tail)) = entry.split_once('/') else {
            continue;
        };
        let Some((expiry, id)) = tail.split_once('/') else {
            continue;
        };
        let expiry = expiry
            .parse::<u64>()
            .map_err(|_| Error::new(500, "UNKNOWN", "invalid upload expiry index"))?;
        if expiry > storage::now() {
            continue;
        }
        let Some(_guard) = state.try_lock_upload(id) else {
            continue;
        };
        let Some((mut value, rev)) = storage::load_upload_kv::<Upload>(state, &key(id))? else {
            storage::clear_gc_marker(state, &entry)?;
            continue;
        };
        if value.binding.verify(state).is_err() {
            continue;
        }
        if matches!(value.phase.as_str(), "active" | "finalizing") {
            // A previous incarnation's reservation remains tracked for settlement.
            // It must not prevent expiry processing for unrelated live repositories.
            if let Err(error) = value.binding.active(state) {
                if error.status == 409 {
                    continue;
                }
                return Err(error);
            }
            value.phase = "canceled".into();
            terminal(state, &value, rev)?;
        }
        cleanup_parts(state, &mut value, 32)?;
        if value.cleanup == value.parts {
            storage::remove_upload_expired(state, &key(id), &entry)?;
        }
    }
    state.flush_spool_lease()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_cleanup_skips_locked_upload_without_blocking_worker() {
        let state = Arc::new(crate::server::test_state());
        let id = "active-cleanup-upload";
        let intent_key = format!("intent/{:020}/{id}/nonce", 0u64);
        let marker = storage::ensure_repo(&state, "shared").unwrap();
        let binding = Binding {
            repo: marker.name,
            dataset: Some(marker.dataset),
            incarnation: marker.incarnation,
            id: id.into(),
        };
        let intent = Intent {
            key: format!("upload-data/{id}/00000000-nonce"),
            bytes: 0,
            binding: binding.clone(),
        };

        let upload = Upload {
            binding: binding.clone(),

            owner: "writer".into(),
            bytes: 0,
            parts: 0,
            phase: "active".into(),
            expires: 0,
            digest: None,
            cleanup: 0,
            sha256_state: None,
        };
        storage::create_upload_tx(&state, &key(id), &upload, state.config.max_uploads).unwrap();
        let (_, rev) = storage::load_upload_kv::<Upload>(&state, &key(id))
            .unwrap()
            .unwrap();
        storage::put_intent(&state, &intent_key, &intent, 0).unwrap();
        let mut completed = upload.clone();
        completed.phase = "complete".into();
        completed.parts = 1;
        storage::terminal_upload_tx(&state, &key(id), rev, &completed).unwrap();
        // Reset parts to 0 so post-unlock cleanup can finish without external object rows.
        let (_, rev) = storage::load_upload_kv::<Upload>(&state, &key(id))
            .unwrap()
            .unwrap();
        completed.parts = 0;
        storage::put_upload_kv_rev(&state, &key(id), rev, &completed, Some(0)).unwrap();

        // Hold the upload lock on this thread: blocking `lock_upload` would self-deadlock
        // immediately, simulating a background worker stalling behind foreground cleanup.
        let guard = state.lock_upload(id);
        cleanup(&state, 16).unwrap();
        assert_eq!(
            storage::list_uploads_prefix(&state, "intent/", 16).unwrap(),
            vec![intent_key.clone()]
        );
        assert_eq!(
            storage::list_uploads_prefix(&state, "gc/", 16).unwrap(),
            vec![format!("gc/{id}")]
        );
        assert_eq!(
            storage::list_uploads_prefix(&state, "expiry/", 16).unwrap(),
            vec![format!("expiry/{:020}/{id}", 0u64)]
        );

        drop(guard);
        cleanup(&state, 16).unwrap();
        assert!(
            storage::list_uploads_prefix(&state, "intent/", 16)
                .unwrap()
                .is_empty()
        );
        assert!(
            storage::list_uploads_prefix(&state, "gc/", 16)
                .unwrap()
                .is_empty()
        );
        assert!(
            storage::list_uploads_prefix(&state, "expiry/", 16)
                .unwrap()
                .is_empty()
        );
    }
}
