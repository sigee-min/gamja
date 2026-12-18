use super::super::*;

pub(super) fn verified_source(
    state: &State,
    value: &Upload,
    digest: &str,
) -> Result<Option<model::ObjectInfo>> {
    if value.parts != 1 {
        return Ok(None);
    }

    let (part, _) = storage::load_upload_kv::<Part>(state, &part_key(&value.binding.id, 0))?
        .ok_or_else(|| Error::new(500, "UNKNOWN", "clone part metadata missing"))?;
    value.binding.owns(&part.binding, &part.key)?;
    let source = state.objects.head_object(state.config.dataset, &part.key)?;
    if source.size != part.bytes || source.size != value.bytes {
        return Err(Error::new(500, "UNKNOWN", "clone part length differs"));
    }
    // Fast path: ingress already computed SHA-256 while persisting this exact object version,
    // and `ObjectCloning::clone_object` atomically rechecks `source.version` on the server.
    if model::hex::decode_array_lower::<32>(&part.object_version, "").ok() == Some(source.version.0)
    {
        if part.sha256 != digest {
            return Err(Error::new(
                400,
                "DIGEST_INVALID",
                "uploaded bytes do not match digest",
            ));
        }
        return Ok(Some(source));
    }
    super::verify_sources_digest(
        state,
        std::slice::from_ref(&source),
        source.size,
        digest,
        (
            "clone source exceeded expected length",
            "clone source reader panicked",
            "clone source was truncated",
        ),
    )?;
    Ok(Some(source))
}
