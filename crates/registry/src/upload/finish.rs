use super::*;
use model::ChunkId;
use sha2::Digest;
mod clone;
mod compose;
fn digest_failure(state: &State, value: &mut Upload, rev: ChunkId) -> Result<Error> {
    value.phase = "active".into();
    let _ = storage::put_upload_kv_rev(state, &key(&value.binding.id), rev, value);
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
        return storage::blobs::decision(state, value, digest);
    }
    if !matches!(value.phase.as_str(), "active" | "finalizing") {
        return Err(Error::unknown());
    }
    if value.phase == "active" {
        value.phase = "finalizing".into();
        rev = storage::put_upload_kv_rev(state, &key(id), rev, &value)?;
    }

    value.binding.active(state)?;
    let (stage, object) = if value.parts == 0 {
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
        let stage = storage::blobs::begin(state, &value, rev, digest)?;
        let object = state
            .objects
            .put_object_bytes(
                state.config.dataset,
                &stage.key(),
                &[],
                ObjectCondition::Missing,
                digest.as_bytes(),
            )?
            .into_info();
        (stage, object)
    } else if value.parts == 1 {
        let source = match clone::verified_source(state, &value, digest) {
            Err(error) if error.code == "DIGEST_INVALID" => {
                return Err(digest_failure(state, &mut value, rev)?);
            }
            result => result?,
        }
        .ok_or_else(Error::busy)?;
        let stage = storage::blobs::begin(state, &value, rev, digest)?;
        let object = stage.materialize(state, &[source])?;
        (stage, object)
    } else {
        let composed = match compose::try_compose(state, &value, rev, digest) {
            Err(error) if error.code == "DIGEST_INVALID" => {
                return Err(digest_failure(state, &mut value, rev)?);
            }
            result => result?,
        };
        composed.ok_or_else(Error::busy)?
    };
    let mut value = storage::blobs::publish(state, value, rev, stage, &object)?;
    let _ = cleanup_parts(state, &mut value, 16);
    Ok(value)
}
