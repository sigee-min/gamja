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
    state.flush_spool_lease()?;
    for entry in storage::cleanup_page(state, storage::CleanupQueue::Expiry, limit)? {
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
        if value.expires != expiry || value.binding.id != id || value.binding.verify(state).is_err()
        {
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
        let id = "00000000-0000-4000-8000-000000000000";
        let nonce = wire::id().unwrap();
        let intent_key = format!("intent/{:020}/{id}/{nonce}", 0u64);
        let marker = storage::ensure_repo(&state, "shared").unwrap();
        let binding = Binding {
            repo: marker.name,
            dataset: Some(marker.dataset),
            incarnation: marker.incarnation,
            id: id.into(),
        };
        let intent = Intent {
            claimed: false,
            key: format!("upload-data/{id}/00000000-{nonce}"),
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
        storage::put_upload_kv_rev(&state, &key(id), rev, &completed).unwrap();

        // Hold the upload lock on this thread: blocking `lock_upload` would self-deadlock
        // immediately, simulating a background worker stalling behind foreground cleanup.
        let guard = state.lock_upload(id);
        cleanup(&state, 16).unwrap();
        assert_eq!(
            storage::cleanup_page(&state, storage::CleanupQueue::Intent, 16).unwrap(),
            vec![intent_key.clone()]
        );
        assert_eq!(
            storage::cleanup_page(&state, storage::CleanupQueue::Gc, 16).unwrap(),
            vec![format!("gc/{id}")]
        );
        assert_eq!(
            storage::cleanup_page(&state, storage::CleanupQueue::Expiry, 16).unwrap(),
            vec![format!("expiry/{:020}/{id}", 0u64)]
        );

        drop(guard);
        cleanup(&state, 16).unwrap();
        assert!(
            storage::cleanup_page(&state, storage::CleanupQueue::Intent, 16)
                .unwrap()
                .is_empty()
        );
        assert!(
            storage::cleanup_page(&state, storage::CleanupQueue::Gc, 16)
                .unwrap()
                .is_empty()
        );
        assert!(
            storage::cleanup_page(&state, storage::CleanupQueue::Expiry, 16)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn registration_and_cleanup_have_one_winner() {
        for registration_wins in [true, false] {
            let mut state = crate::server::test_state();
            state.objects = Arc::new(contracts::test_support::MemObjects::new());
            let mut other = crate::server::test_state();
            other.objects = state.objects.clone();
            other.tables = state.tables.clone();
            let mut value = create(&state, "race/app", "writer").unwrap();
            let id = value.binding.id.clone();
            let (_, rev) = get(&state, "race/app", &id, "writer").unwrap();
            let nonce = wire::id().unwrap();
            let ik = format!("intent/{:020}/{id}/{nonce}", value.expires);
            let intent = Intent {
                claimed: false,
                binding: value.binding.clone(),
                key: format!("upload-data/{id}/{nonce}"),
                bytes: 3,
            };
            state.reserve_spool_quota(3).unwrap();
            let ir = storage::put_intent(&state, &ik, &intent, value.expires).unwrap();
            state
                .objects
                .put_object_bytes(
                    state.config.dataset,
                    &intent.key,
                    b"abc",
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();
            value.parts = 1;
            value.bytes = 3;
            let part = Part {
                binding: value.binding.clone(),
                key: intent.key.clone(),
                bytes: 3,
                sha256: String::new(),
                object_version: String::new(),
            };
            let register = || {
                storage::commit_append_part(
                    &state,
                    &storage::AppendPartCommit {
                        upload_k: &key(&id),
                        upload_rev: rev,
                        next: &value,
                        part_k: &part_key(&id, 0),
                        part: &part,
                        intent_k: &ik,
                        intent_rev: ir,
                    },
                )
            };
            if registration_wins {
                register().unwrap();
                assert!(cleanup_intent(&other, &ik, &intent, ir).is_err());
            } else {
                storage::claim_intent(&other, &ik, &intent, ir).unwrap();
                assert!(register().is_err());
                let (claimed, cr) = storage::load_upload_kv::<Intent>(&state, &ik)
                    .unwrap()
                    .unwrap();
                assert!(claimed.claimed);
                assert!(
                    storage::bind_reservation(&state, &ik, &intent, value.expires, cr).is_err()
                );
                cleanup_intent(&state, &ik, &claimed, cr).unwrap();
            }
            assert!(
                storage::load_upload_kv::<Intent>(&state, &ik)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                storage::load_upload_kv::<Part>(&state, &part_key(&id, 0))
                    .unwrap()
                    .is_some(),
                registration_wins
            );
            assert_eq!(
                state
                    .objects
                    .head_object(state.config.dataset, &intent.key)
                    .is_ok(),
                registration_wins
            );
        }
    }

    fn ordered_id(index: usize) -> String {
        format!("00000000-0000-4000-8000-{index:012}")
    }

    fn expired(state: &State, name: &str, id: &str) -> Upload {
        let marker = storage::ensure_repo(state, name).unwrap();
        let value = Upload {
            binding: Binding {
                id: id.into(),
                repo: name.into(),
                incarnation: marker.incarnation,
                dataset: Some(marker.dataset),
            },
            owner: "writer".into(),
            bytes: 0,
            parts: 0,
            phase: "active".into(),
            expires: 0,
            digest: None,
            cleanup: 0,
            sha256_state: None,
        };
        storage::create_upload_tx(state, &key(id), &value, state.config.max_uploads).unwrap();
        value
    }

    #[test]
    fn retained_page_does_not_starve_unrelated_upload() {
        let state = Arc::new(crate::server::test_state());
        let mut guards = Vec::new();
        let nonce = wire::id().unwrap();
        for i in 0..17 {
            let id = ordered_id(i);
            let name = if i < 16 { "retained" } else { "live" };
            let mut value = expired(&state, name, &id);
            let intent = Intent {
                claimed: false,
                key: format!("upload-data/{id}/{nonce}"),
                bytes: 0,
                binding: value.binding.clone(),
            };
            storage::put_intent(
                &state,
                &format!("intent/{:020}/{id}/{nonce}", 0),
                &intent,
                0,
            )
            .unwrap();
            if i < 16 {
                let (_, rev) = storage::load_upload_kv::<Upload>(&state, &key(&id))
                    .unwrap()
                    .unwrap();
                value.phase = "complete".into();
                value.parts = 1;
                storage::terminal_upload_tx(&state, &key(&id), rev, &value).unwrap();
                guards.push(state.lock_upload(&id));
            }
        }
        // A GC row beyond the locked page whose upload has already gone.
        let garbage = "gc/ffffffff-ffff-4fff-8fff-ffffffffffff";
        let orphan_id = "ffffffff-ffff-4fff-8fff-ffffffffffff";
        let mut orphan = expired(&state, "live", orphan_id);
        let (_, rev) = storage::load_upload_kv::<Upload>(&state, &key(orphan_id))
            .unwrap()
            .unwrap();
        orphan.phase = "complete".into();
        orphan.parts = 1;
        storage::terminal_upload_tx(&state, &key(orphan_id), rev, &orphan).unwrap();
        storage::remove_upload_expired(
            &state,
            &key(orphan_id),
            &format!("expiry/{:020}/{orphan_id}", 0),
        )
        .unwrap();
        cleanup(&state, 16).unwrap();
        assert_eq!(storage::counters(&state).unwrap().uploads, 1);
        cleanup(&state, 16).unwrap();
        assert_eq!(storage::counters(&state).unwrap().uploads, 0);
        let gc = storage::cleanup_page(&state, storage::CleanupQueue::Gc, 32).unwrap();
        assert_eq!(gc.len(), 16);
        assert!(!gc.iter().any(|entry| entry == garbage));
        let last = ordered_id(16);
        assert!(
            storage::load_upload_kv::<Upload>(&state, &key(&last))
                .unwrap()
                .is_none()
        );
        assert!(
            storage::load_upload_kv::<Intent>(&state, &format!("intent/{:020}/{last}/{nonce}", 0))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            storage::cleanup_page(&state, storage::CleanupQueue::Expiry, 16)
                .unwrap()
                .len(),
            16
        );
    }

    #[test]
    fn stale_expiry_page_does_not_block_quota_release() {
        let state = Arc::new(crate::server::test_state());
        for i in 0..17 {
            let id = ordered_id(i);
            let name = if i < 16 { "stale" } else { "live" };
            expired(&state, name, &id);
        }
        storage::delete_repo(&state, "stale", true, None, None).unwrap();
        storage::ensure_repo(&state, "stale").unwrap();
        cleanup(&state, 16).unwrap();
        assert_eq!(storage::counters(&state).unwrap().uploads, 17);
        cleanup(&state, 16).unwrap();
        assert_eq!(storage::counters(&state).unwrap().uploads, 16);
        assert!(
            storage::load_upload_kv::<Upload>(&state, &key(&ordered_id(16)))
                .unwrap()
                .is_none()
        );
    }
}
