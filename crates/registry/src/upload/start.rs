use super::*;

pub(crate) fn get(
    state: &State,
    repo: &str,
    id: &str,
    owner: &str,
) -> Result<(Upload, model::ChunkId)> {
    if !wire::valid_id(id) {
        return Err(Error::unknown());
    }
    let (value, rev) =
        storage::load_upload_kv::<Upload>(state, &key(id))?.ok_or_else(Error::unknown)?;
    if value.binding.repo != repo
        || value.owner != owner
        || value.binding.id != id
        || value.parts > 4096
        || value.bytes > state.config.max_blob_bytes
        || value.expires < storage::now()
    {
        return Err(Error::unknown());
    }
    value.binding.active(state)?;
    Ok((value, rev))
}

pub(crate) fn create(state: &State, repo: &str, owner: &str) -> Result<Upload> {
    let marker = storage::ensure_repo(state, repo)?;
    let _counter = state.lock_counter();
    for _ in 0..8 {
        let counters = storage::counters(state)?;
        if counters.uploads >= state.config.max_uploads {
            return Err(Error::busy());
        }
        let id = wire::id()?;
        let value = Upload {
            binding: Binding {
                id: id.clone(),
                repo: repo.into(),
                incarnation: marker.incarnation.clone(),
                dataset: Some(marker.dataset),
            },
            owner: owner.into(),
            bytes: 0,
            parts: 0,
            phase: "active".into(),
            expires: storage::now() + state.config.upload_ttl.as_secs(),
            digest: None,
            generation: None,
            cleanup: 0,
            sha256_state: Some(Sha256Checkpoint::new()),
        };
        match storage::create_upload_tx(state, &key(&id), &value, state.config.max_uploads) {
            Ok(()) => return Ok(value),
            Err(error) if matches!(error.status, 409) => {
                if storage::counters(state)?.uploads >= state.config.max_uploads {
                    return Err(Error::busy());
                }
            }
            Err(error) => return Err(error),
        }
    }
    Err(Error::busy())
}
