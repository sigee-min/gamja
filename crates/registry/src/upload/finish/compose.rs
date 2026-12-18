use super::super::*;

pub(super) fn try_compose(
    state: &State,
    value: &Upload,
    rev: model::ChunkId,
    digest: &str,
) -> Result<Option<(storage::blobs::Stage, model::ObjectInfo)>> {
    if value.parts <= 1 {
        return Ok(None);
    }

    let mut sources = Vec::with_capacity(value.parts as usize);
    let mut versions_match = true;
    for idx in 0..value.parts {
        let (part, _) = storage::load_upload_kv::<Part>(state, &part_key(&value.binding.id, idx))?
            .ok_or_else(|| Error::new(500, "UNKNOWN", "upload part metadata missing"))?;
        value.binding.owns(&part.binding, &part.key)?;
        let object = state.objects.head_object(state.config.dataset, &part.key)?;
        if object.size != part.bytes {
            return Err(Error::new(500, "UNKNOWN", "upload part size mismatch"));
        }
        if model::hex::decode_array_lower::<32>(&part.object_version, "").ok()
            != Some(object.version.0)
        {
            versions_match = false;
        }
        sources.push(object);
    }

    if versions_match
        && let Some(cp) = value
            .sha256_state
            .as_ref()
            .filter(|cp| cp.total_bytes == value.bytes)
        && let Some(computed) = cp.finish_digest()
    {
        if computed != digest {
            return Err(Error::new(
                400,
                "DIGEST_INVALID",
                "uploaded bytes do not match digest",
            ));
        }
    } else {
        super::verify_sources_digest(
            state,
            &sources,
            value.bytes,
            digest,
            (
                "compose source exceeded expected length",
                "compose source reader panicked",
                "compose source was truncated",
            ),
        )?;
    }

    let stage = storage::blobs::begin(state, value, rev, digest)?;
    let object = stage.materialize(state, &sources)?;
    Ok(Some((stage, object)))
}
