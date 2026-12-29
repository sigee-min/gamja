use super::*;
use model::ChunkId;
use sha2::Digest;

/// Use the revision admitted under the upload lock. The inline part CAS
/// must lose if another gateway changes that row while we store the bytes.
/// Streamed objects revalidate on each registration attempt below.
pub(crate) fn append(
    state: &Arc<State>,
    id: &str,
    value: Upload,
    rev: ChunkId,
    staged: &mut StagedBody,
    range: Option<&str>,
    finalizing: bool,
) -> Result<Upload> {
    if staged.bytes == 0 {
        return Ok(value);
    }
    match staged.take_payload() {
        StagedPayload::Empty => Ok(value),
        StagedPayload::Inline(bytes) => append_inline(state, id, value, rev, &bytes, finalizing),
        StagedPayload::Object(obj) => {
            append_staged_object(state, id, &value, range, finalizing, staged, obj)
        }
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
    let checkpoint = value
        .sha256_state
        .as_ref()
        .filter(|cp| cp.total_bytes == value.bytes)
        .and_then(|cp| cp.advance(bytes));
    let slot = part_key(id, value.parts);
    let next = value.with_part(byte_len, checkpoint, finalizing)?;

    let intent_rev = match storage::put_intent(state, &intent_key, &intent, next.expires) {
        Ok(r) => r,
        Err(error) if matches!(error.status, 503 | 500) => {
            storage::load_upload_kv::<Intent>(state, &intent_key)?
                .filter(|(existing, _)| *existing == intent)
                .map(|(_, rev)| rev)
                .ok_or(error)?
        }
        Err(error) => return Err(error),
    };
    let uploaded = match state.objects.put_object_bytes(
        state.config.dataset,
        &object_key,
        bytes,
        ObjectCondition::Missing,
        &intent.put_metadata(&intent_key, intent_rev)?,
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
        binding: next.binding.clone(),
        key: object_key,
        bytes: byte_len,
        sha256: format!(
            "sha256:{}",
            model::hex::encode(&sha2::Sha256::digest(bytes))
        ),
        object_version: model::hex::encode(&uploaded.version.0),
    };
    if let Err(error) = storage::commit_append_part(
        state,
        id,
        rev,
        &next,
        (&slot, &part),
        (&intent_key, intent_rev),
    ) && !part.is_stored(state, &slot)?
    {
        if error.status < 500 {
            let _ = cleanup_intent(state, &intent_key, &intent, intent_rev);
        }
        return Err(error);
    }
    Ok(next)
}

impl Upload {
    fn with_part(
        self,
        bytes: u64,
        checkpoint: Option<Sha256Checkpoint>,
        finalizing: bool,
    ) -> Result<Self> {
        Ok(Self {
            bytes: self.bytes + bytes,
            parts: self.parts + 1,
            sha256_state: checkpoint,
            phase: self.phase.append(finalizing)?,
            ..self
        })
    }
}

impl Part {
    fn is_stored(&self, state: &State, slot: &str) -> Result<bool> {
        Ok(storage::load_upload_kv::<Self>(state, slot)?
            .is_some_and(|(stored, _)| stored.binding == self.binding && stored.key == self.key))
    }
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
    id: &str,
    admitted: &Upload,
    range: Option<&str>,
    finalizing: bool,
    staged: &mut StagedBody,
    mut obj: Box<StagedObject>,
) -> Result<Upload> {
    let staged_bytes = staged.bytes;
    if obj.intent.key != obj.object_key {
        return Err(Error::unknown());
    }
    obj.intent.bytes = staged_bytes;

    match storage::bind_reservation(
        state,
        &obj.intent_key,
        &obj.intent,
        admitted.expires,
        obj.intent_rev,
    ) {
        Ok(rev) => obj.intent_rev = rev,
        Err(err) => {
            if err.status < 500 {
                obj.intent.bytes = 0;
                staged.restore_object(obj);
            }
            return Err(err);
        }
    }
    for _ in 0..8 {
        let (value, rev) = match get(state, &admitted.binding.repo, id, &admitted.owner) {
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
        {
            staged.restore_object(obj);
            return Err(Error::unknown());
        }
        if let Err(err) =
            value.validate_append(range, Some(staged_bytes), state.config.max_blob_bytes)
        {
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
        let checkpoint = obj
            .cumulative_sha256
            .as_ref()
            .filter(|(before, _)| *before == value.bytes)
            .map(|(_, cp)| cp.clone())
            .or_else(|| advance_staged_object_checkpoint(state, &value, &obj));
        let slot = part_key(id, value.parts);
        let next = value.with_part(staged_bytes, checkpoint, finalizing)?;
        match storage::commit_append_part(
            state,
            id,
            rev,
            &next,
            (&slot, &part),
            (&obj.intent_key, obj.intent_rev),
        ) {
            Ok(()) => return Ok(next),
            Err(error) if error.status == 409 => continue,
            Err(_) if part.is_stored(state, &slot)? => return Ok(next),
            Err(error) => {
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
