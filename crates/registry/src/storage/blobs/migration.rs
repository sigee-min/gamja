use super::*;
pub(crate) fn mount(state: &State, from: &str, to: &str, digest: &str) -> Result<()> {
    let source = resolve(state, from, digest)?;
    if from == to {
        return Ok(());
    }
    let repo = ensure_repo(state, to)?;
    let mut stage = Stage::new(
        &repo,
        digest,
        source.size,
        now().saturating_add(state.config.upload_ttl.as_secs()),
    )?;
    let clone = state
        .objects
        .durable_cloning()
        .filter(|cap| source.size <= cap.max_bytes() && !source.binding.stage.segmented());
    if clone.is_some() {
        stage.segment_bytes = source.size.max(1);
    }
    stage.reserve(state, vec![repos::guard(state, to, &repo.incarnation)?])?;
    let binding = if let Some(cap) = clone {
        stage.require_pending(state)?;
        let object = cap.clone_object(
            cap.domain_id(),
            &source.object,
            &stage.key(),
            ObjectCondition::Missing,
            digest.as_bytes(),
        )?;
        stage.bind(&object)?
    } else {
        let object = stage.copy(state, |writer| {
            // A range service may hold its read lock until copy returns.
            // Never flush a destination PUT from inside that callback.
            let mut offset = 0;
            let mut bytes = Vec::new();
            while offset < source.size {
                let count = (source.size - offset).min(stage.segment_bytes);
                bytes.clear();
                source.open(state)?.body.copy(offset, count, &mut bytes)?;
                if bytes.len() as u64 != count {
                    return Err(Error::unknown());
                }
                writer.write_all(&bytes)?;
                offset += count;
            }
            Ok(())
        })?;
        stage.bind(&object)?
    };
    #[cfg(test)]
    let before_lookup = state.tables.before_blob_commit.lock().take();
    #[cfg(test)]
    if let Some(hook) = before_lookup {
        hook();
    }
    let (winner, mut actions) = publication(state, &binding, lookup(state, &repo, digest)?)?;
    let origin = &source.binding.stage;
    actions.extend([
        repos::guard(state, from, &origin.incarnation)?,
        repos::guard(state, to, &repo.incarnation)?,
        Action::ConditionCheck {
            table_id: state.tables.uploads()?,
            key: upload_key(&origin.address()),
            condition: rev_cond(source.rev),
        },
    ]);
    let result = state.tables.transact_upload(actions);
    #[cfg(test)]
    let result = result.and_then(|outcome| {
        if let Some(hook) = state.tables.after_blob_commit.lock().take() {
            hook();
            return Err(model::Error::OutcomeUnknown("lost mount commit".into()));
        }
        Ok(outcome)
    });
    if let Err(err) = result {
        // An existing destination alone cannot prove the source guards
        // passed. A duplicate also needs proof of the reservation transfer.
        if winner != binding.stage.nonce {
            let expected = ChunkId::from_bytes(&encoded(&Obligation::Duplicate(binding.clone()))?);
            if !matches!(load_upload_kv::<Obligation>(state, &binding.stage.entry())?,
                Some((Obligation::Duplicate(_), rev)) if rev == expected)
            {
                return Err(err.into());
            }
        }
        if resolve(state, to, digest)?.binding.stage.nonce != winner {
            return Err(err.into());
        }
    }
    Ok(())
}

// While the catalog marker is fenced no resolver can observe a partial page.
// Each copied generation commits with the same marker CAS, so another worker
// can finish an interrupted migration without replacing a winner.
pub(in crate::storage) fn migrate(state: &State, repo: &RepoRecord, marker: ChunkId) -> Result<()> {
    let prefix = wire::blob_key(&repo.name, "");
    let mut after = None;
    loop {
        let page =
            state
                .objects
                .list_objects(state.config.dataset, &prefix, after.as_deref(), 32)?;
        for object in page.objects {
            let hex = object
                .key
                .strip_prefix(&prefix)
                .ok_or_else(Error::unknown)?;
            let digest = wire::digest(&format!("sha256:{hex}"))?;
            if lookup(state, repo, &digest)?.is_none() {
                let stage = Stage::new(
                    repo,
                    &digest,
                    object.size,
                    now().saturating_add(state.config.upload_ttl.as_secs()),
                )?;
                stage.reserve(state, vec![repos::marker_check(state, &repo.name, marker)?])?;
                let root = stage.copy_sources(state, std::slice::from_ref(&object))?;
                let binding = stage.bind(&root)?;
                let (_, mut actions) = publication(state, &binding, None)?;
                actions.push(repos::marker_check(state, &repo.name, marker)?);
                state.tables.transact_upload(actions)?;
            }
            match state.objects.delete_object(
                state.config.dataset,
                &object.key,
                ObjectCondition::Version(object.version),
            ) {
                Ok(()) | Err(model::Error::NotFound) => (),
                Err(err) => return Err(err.into()),
            }
        }
        after = page.next_cursor;
        if after.is_none() {
            return Ok(());
        }
    }
}
