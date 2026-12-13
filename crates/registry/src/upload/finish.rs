use super::*;
use model::ChunkId;
use sha2::Digest;
mod clone;
mod compose;
fn digest_failure(state: &State, value: &mut Upload, rev: ChunkId) -> Result<Error> {
    value.phase = "active".into();
    let _ = storage::put_upload_kv_rev(
        state,
        &key(&value.binding.id),
        rev,
        value,
        Some(value.expires),
    );
    Ok(Error::new(
        400,
        "DIGEST_INVALID",
        "uploaded bytes do not match digest",
    ))
}
pub(crate) fn finish(
    state: &Arc<State>,
    repo: &str,
    id: &str,
    owner: &str,
    digest: &str,
) -> Result<Upload> {
    let (mut value, mut rev) = get(state, repo, id, owner)?;
    if value.phase == "complete" {
        if value.digest.as_deref() == Some(digest)
            && state
                .objects
                .head_object(state.config.dataset, &wire::blob_key(repo, digest))
                .is_ok()
        {
            return Ok(value);
        }
        return Err(Error::unknown());
    }
    if !matches!(value.phase.as_str(), "active" | "finalizing") {
        return Err(Error::unknown());
    }
    if value.phase == "active" {
        value.phase = "finalizing".into();
        rev = storage::put_upload_kv_rev(state, &key(id), rev, &value, Some(value.expires))?;
    }
    let _repo = state.lock_repository(repo);
    value.binding.active(state)?;
    let object = if value.parts == 0 {
        if value.bytes != 0 {
            return Err(Error::new(
                500,
                "UNKNOWN",
                "empty upload has non-zero byte count",
            ));
        }
        let empty_digest = format!("sha256:{}", model::hex::encode(&sha2::Sha256::digest(b"")));
        if digest != empty_digest {
            return Err(digest_failure(state, &mut value, rev)?);
        }
        state
            .objects
            .put_object_bytes(
                state.config.dataset,
                &wire::blob_key(repo, digest),
                &[],
                ObjectCondition::Any,
                digest.as_bytes(),
            )?
            .into_info()
    } else if value.parts == 1 {
        let source = match clone::verified_source(state, &value, digest) {
            Err(error) if error.code == "DIGEST_INVALID" => {
                return Err(digest_failure(state, &mut value, rev)?);
            }
            result => result?,
        }
        .ok_or_else(Error::busy)?;
        let capability = state.objects.cloning().ok_or_else(Error::busy)?;
        capability.clone_object(
            capability.domain_id(),
            &source,
            &wire::blob_key(repo, digest),
            ObjectCondition::Any,
            digest.as_bytes(),
        )?
    } else {
        let composed = match compose::try_compose(state, &value, repo, digest) {
            Err(error) if error.code == "DIGEST_INVALID" => {
                return Err(digest_failure(state, &mut value, rev)?);
            }
            result => result?,
        };
        composed.ok_or_else(Error::busy)?
    };
    if object.size != value.bytes {
        return Err(Error::new(500, "UNKNOWN", "published blob size mismatch"));
    }
    value.phase = "complete".into();
    value.digest = Some(digest.into());
    terminal(state, &value, rev)?;
    // Namespace and repository publication are durable. Private cleanup stays
    // under the upload guard, without holding up other repository operations.
    drop(_repo);
    let _ = cleanup_parts(state, &mut value, 16);
    Ok(value)
}
