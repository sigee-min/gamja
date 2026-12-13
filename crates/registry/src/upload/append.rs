use super::*;
use model::ChunkId;
use sha2::Digest;

pub(crate) fn append(
    state: &Arc<State>,
    repo: &str,
    id: &str,
    owner: &str,
    staged: &mut StagedBody,
    range: Option<&str>,
    finalizing: bool,
) -> Result<Upload> {
    let (value, rev) = get(state, repo, id, owner)?;
    if value.phase != "active" {
        return Err(Error::unknown());
    }
    validate_append(
        &value,
        range,
        Some(staged.bytes),
        state.config.max_blob_bytes,
    )?;
    if staged.bytes == 0 {
        return Ok(value);
    }
    match staged.take_payload() {
        StagedPayload::Empty => Ok(value),
        StagedPayload::Inline(bytes) => append_inline(state, id, value, rev, &bytes, finalizing),
        StagedPayload::Object(obj) => append_staged_object(
            state,
            &AppendStageReq {
                repo,
                id,
                owner,
                range,
                finalizing,
                expires: value.expires,
            },
            staged,
            obj,
        ),
        StagedPayload::Committed => Err(Error::new(
            500,
            "UNKNOWN",
            "staged upload body already consumed",
        )),
    }
}

pub(crate) fn append_inline(
    state: &Arc<State>,
    id: &str,
    value: Upload,
    rev: ChunkId,
    bytes: &[u8],
    finalizing: bool,
) -> Result<Upload> {
    let byte_len = bytes.len() as u64;
    let nonce = wire::id()?;
    let object_key = format!("upload-data/{id}/{:08}-{nonce}", value.parts);
    let intent = Intent {
        claimed: false,
        key: object_key.clone(),
        bytes: byte_len,
        binding: value.binding.clone(),
    };
    let intent_key = format!("intent/{:020}/{id}/{nonce}", value.expires);
    let mut next = value.clone();
    next.bytes += byte_len;
    next.parts += 1;
    next.sha256_state = value
        .sha256_state
        .as_ref()
        .filter(|cp| cp.total_bytes == value.bytes)
        .and_then(|cp| cp.advance(bytes));
    if finalizing {
        next.phase = "finalizing".into();
    }
    state.reserve_spool_quota(byte_len)?;
    let intent_rev = match storage::put_intent(state, &intent_key, &intent, value.expires) {
        Ok(r) => r,
        Err(error) if matches!(error.status, 503 | 500) => {
            if let Some((existing, existing_rev)) =
                storage::load_upload_kv::<Intent>(state, &intent_key)?
            {
                if existing.claimed
                    || existing.binding != intent.binding
                    || existing.key != intent.key
                    || existing.bytes != intent.bytes
                {
                    return Err(error);
                }
                existing_rev
            } else {
                return Err(error);
            }
        }
        Err(error) => {
            let _ = state.release_spool_quota(byte_len);
            return Err(error);
        }
    };
    let uploaded = match state.objects.put_object_bytes(
        state.config.dataset,
        &object_key,
        bytes,
        ObjectCondition::Missing,
        &[],
    ) {
        Ok(info) => info.into_info(),
        Err(error) => {
            if !matches!(error, model::Error::OutcomeUnknown(_)) {
                let _ = cleanup_intent(state, &intent_key, &intent, intent_rev);
            }
            return Err(error.into());
        }
    };
    if uploaded.size != byte_len {
        let _ = cleanup_intent(state, &intent_key, &intent, intent_rev);
        return Err(Error::new(500, "UNKNOWN", "uploaded part size mismatch"));
    }
    let part = Part {
        binding: value.binding.clone(),
        key: object_key.clone(),
        bytes: byte_len,
        sha256: format!(
            "sha256:{}",
            model::hex::encode(&sha2::Sha256::digest(bytes))
        ),
        object_version: model::hex::encode(&uploaded.version.0),
    };
    match storage::commit_append_part(
        state,
        &storage::AppendPartCommit {
            upload_k: &key(id),
            upload_rev: rev,
            next: &next,
            part_k: &part_key(id, value.parts),
            part: &part,
            intent_k: &intent_key,
            intent_rev,
        },
    ) {
        Ok(()) => Ok(next),
        Err(error) => {
            if storage::load_upload_kv::<Part>(state, &part_key(id, value.parts))?.is_some_and(
                |(stored, _)| stored.binding == value.binding && stored.key == object_key,
            ) {
                Ok(next)
            } else {
                if error.status < 500 {
                    let _ = cleanup_intent(state, &intent_key, &intent, intent_rev);
                }
                Err(error)
            }
        }
    }
}

struct AppendStageReq<'a> {
    repo: &'a str,
    id: &'a str,
    owner: &'a str,
    range: Option<&'a str>,
    finalizing: bool,
    expires: u64,
}

fn advance_staged_object_checkpoint(
    state: &State,
    value: &Upload,
    obj: &StagedObject,
) -> Option<Sha256Checkpoint> {
    struct HashWrite(sha2::Sha256, u64);
    impl Write for HashWrite {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.update(buf);
            self.1 = self.1.saturating_add(buf.len() as u64);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let cp = value
        .sha256_state
        .as_ref()
        .filter(|cp| cp.total_bytes == value.bytes)?;
    let hasher = cp.to_hasher()?;
    let object = state
        .objects
        .head_object(state.config.dataset, &obj.object_key)
        .ok()?;
    let mut writer = HashWrite(hasher, 0);
    state
        .objects
        .get_range(&object, 0, object.size, &mut writer)
        .ok()?;
    if writer.1 != object.size {
        return None;
    }
    Some(Sha256Checkpoint::from_hasher(
        value.bytes.checked_add(object.size)?,
        &writer.0,
    ))
}

fn append_staged_object(
    state: &Arc<State>,
    req: &AppendStageReq<'_>,
    staged: &mut StagedBody,
    mut obj: Box<StagedObject>,
) -> Result<Upload> {
    let staged_bytes = staged.bytes;
    if obj.intent.key != obj.object_key {
        return Err(Error::unknown());
    }
    if let Err(err) = state.reserve_spool_quota(staged_bytes) {
        staged.restore_object(obj);
        return Err(err);
    }
    obj.intent.bytes = staged_bytes;

    match storage::bind_reservation(
        state,
        &obj.intent_key,
        &obj.intent,
        req.expires,
        obj.intent_rev,
    ) {
        Ok(rev) => obj.intent_rev = rev,
        Err(err) => {
            if err.status < 500 {
                let _ = state.release_spool_quota(staged_bytes);
                obj.intent.bytes = 0;
                staged.restore_object(obj);
            }
            return Err(err);
        }
    }
    for _ in 0..8 {
        let (value, rev) = match get(state, req.repo, req.id, req.owner) {
            Ok(loaded) => loaded,
            Err(err) => {
                staged.restore_object(obj);
                return Err(err);
            }
        };
        if value
            .binding
            .owns(&obj.intent.binding, &obj.object_key)
            .is_err()
            || value.phase != "active"
        {
            staged.restore_object(obj);
            return Err(Error::unknown());
        }
        if let Err(err) = validate_append(
            &value,
            req.range,
            Some(staged_bytes),
            state.config.max_blob_bytes,
        ) {
            staged.restore_object(obj);
            return Err(err);
        }

        let part = Part {
            binding: value.binding.clone(),
            key: obj.object_key.clone(),
            bytes: staged_bytes,
            sha256: obj.sha256.clone(),
            object_version: obj.object_version.clone(),
        };
        let mut next = value.clone();
        next.bytes += staged_bytes;
        next.parts += 1;
        next.sha256_state = obj
            .cumulative_sha256
            .as_ref()
            .filter(|(before, _)| *before == value.bytes)
            .map(|(_, cp)| cp.clone())
            .or_else(|| advance_staged_object_checkpoint(state, &value, &obj));
        if req.finalizing {
            next.phase = "finalizing".into();
        }
        match storage::commit_append_part(
            state,
            &storage::AppendPartCommit {
                upload_k: &key(req.id),
                upload_rev: rev,
                next: &next,
                part_k: &part_key(req.id, value.parts),
                part: &part,
                intent_k: &obj.intent_key,
                intent_rev: obj.intent_rev,
            },
        ) {
            Ok(()) => return Ok(next),
            Err(error) if matches!(error.status, 409) => continue,
            Err(error) => {
                if storage::load_upload_kv::<Part>(state, &part_key(req.id, value.parts))?
                    .is_some_and(|(stored, _)| {
                        stored.binding == value.binding && stored.key == obj.object_key
                    })
                {
                    return Ok(next);
                }
                if error.status < 500 {
                    staged.restore_object(obj);
                }
                return Err(error);
            }
        }
    }

    staged.restore_object(obj);
    Err(Error::busy())
}
