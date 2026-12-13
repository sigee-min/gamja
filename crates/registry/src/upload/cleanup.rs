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
pub(crate) enum TerminalStatus {
    Canceled(Upload),
    Complete(Upload),
    Retired,
}

pub(crate) fn cancel_bound(state: &State, binding: &Binding) -> Result<TerminalStatus> {
    binding.verify(state)?;
    let k = key(&binding.id);
    let Some((mut value, rev)) = storage::load_upload_kv::<Upload>(state, &k)? else {
        return Ok(TerminalStatus::Retired);
    };
    if value.binding != *binding {
        return Err(Error::unknown());
    }
    if matches!(value.phase.as_str(), "active" | "finalizing") {
        value.phase = "canceled".into();
        if let Err(error) = storage::terminal_upload_tx(state, &k, rev, &value) {
            let Some((stored, _)) = storage::load_upload_kv::<Upload>(state, &k)? else {
                return Ok(TerminalStatus::Retired);
            };
            if stored.binding != *binding
                || stored.owner != value.owner
                || !matches!(stored.phase.as_str(), "canceled" | "complete")
            {
                return Err(error);
            }
            value = stored;
        }
    }
    match value.phase.as_str() {
        "canceled" => Ok(TerminalStatus::Canceled(value)),
        "complete" => Ok(TerminalStatus::Complete(value)),
        _ => Err(Error::unknown()),
    }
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
    let mut value = match cancel_bound(state, binding)? {
        TerminalStatus::Complete(value) | TerminalStatus::Canceled(value) => value,
        TerminalStatus::Retired => return Ok(true),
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
    match cancel_bound(state, &value.binding)? {
        TerminalStatus::Complete(_) => Err(Error::unknown()),
        TerminalStatus::Retired => Ok(()),
        TerminalStatus::Canceled(mut end) => {
            let _ = cleanup_parts(state, &mut end, 32);
            Ok(())
        }
    }
}

pub(super) fn cleanup_parts(state: &State, value: &mut Upload, limit: u32) -> Result<()> {
    if !matches!(value.phase.as_str(), "complete" | "canceled") {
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
        let Some((value, _)) = storage::load_upload_kv::<Upload>(state, &key(id))? else {
            storage::clear_gc_marker(state, &entry)?;
            continue;
        };
        if value.expires != expiry || value.binding.id != id || value.binding.verify(state).is_err()
        {
            continue;
        }
        retire(state, &value.binding)?;
    }
    storage::quota_stripes::recover(state, limit)?;
    let _ = sweep_late_parts(state, limit);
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
            generation: None,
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
            generation: None,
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
        // An incomplete decision cannot be dropped by the expiry path.
        assert!(storage::remove_settled_upload(&state, &orphan).is_err());
        let (_, rev) = storage::load_upload_kv::<Upload>(&state, &key(orphan_id))
            .unwrap()
            .unwrap();
        orphan.cleanup = orphan.parts;
        storage::put_upload_kv_rev(&state, &key(orphan_id), rev, &orphan).unwrap();
        storage::remove_settled_upload(&state, &orphan).unwrap();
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
        storage::delete_repo(&state, "stale", false, None, None).unwrap();
        storage::ensure_repo(&state, "stale").unwrap();
        cleanup(&state, 16).unwrap();
        assert_eq!(storage::counters(&state).unwrap().uploads, 1);
        cleanup(&state, 16).unwrap();
        assert_eq!(storage::counters(&state).unwrap().uploads, 0);
        assert!(
            storage::load_upload_kv::<Upload>(&state, &key(&ordered_id(16)))
                .unwrap()
                .is_none()
        );
    }
}
