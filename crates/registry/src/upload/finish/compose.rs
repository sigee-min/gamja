use super::super::*;
use sha2::Digest;

struct Verify {
    hash: sha2::Sha256,
    bytes: u64,
    expected: u64,
}

impl Write for Verify {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        self.bytes = self
            .bytes
            .checked_add(input.len() as u64)
            .filter(|bytes| *bytes <= self.expected)
            .ok_or_else(|| std::io::Error::other("compose source exceeded expected length"))?;
        self.hash.update(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) fn try_compose(
    state: &State,
    value: &Upload,
    repo: &str,
    digest: &str,
) -> Result<Option<model::ObjectInfo>> {
    let capability = state.objects.cloning().ok_or_else(Error::busy)?;
    if value.parts <= 1 {
        return Ok(None);
    }
    if value.bytes > capability.max_bytes() {
        return Err(Error::new(
            413,
            "SIZE_INVALID",
            "upload exceeds cloning limit",
        ));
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
        let mut verify = Verify {
            hash: sha2::Sha256::new(),
            bytes: 0,
            expected: value.bytes,
        };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            for source in &sources {
                state
                    .objects
                    .get_range(source, 0, source.size, &mut verify)?;
            }
            Ok(())
        }))
        .map_err(|_| Error::new(500, "UNKNOWN", "compose source reader panicked"))??;
        if verify.bytes != value.bytes {
            return Err(Error::new(500, "UNKNOWN", "compose source was truncated"));
        }
        if format!("sha256:{}", model::hex::encode(&verify.hash.finalize())) != digest {
            return Err(Error::new(
                400,
                "DIGEST_INVALID",
                "uploaded bytes do not match digest",
            ));
        }
    }

    let object = capability.compose_objects(
        capability.domain_id(),
        &sources,
        &wire::blob_key(repo, digest),
        ObjectCondition::Any,
        digest.as_bytes(),
    )?;
    Ok(Some(object))
}
