use super::*;
use model::ChunkId;
use sha2::Digest;
mod clone;
mod compose;
fn digest_failure(state: &State, value: &mut Upload, rev: ChunkId) -> Result<Error> {
    value.phase = value.phase.reset()?;
    let _ = storage::put_upload_kv_rev(state, &key(&value.binding.id), rev, value);
    Ok(Error::new(
        400,
        "DIGEST_INVALID",
        "uploaded bytes do not match digest",
    ))
}

struct Verify {
    hash: sha2::Sha256,
    bytes: u64,
    expected: u64,
    exceeded: &'static str,
}

impl Write for Verify {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        self.bytes = self
            .bytes
            .checked_add(input.len() as u64)
            .filter(|bytes| *bytes <= self.expected)
            .ok_or_else(|| std::io::Error::other(self.exceeded))?;
        self.hash.update(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn verify_sources_digest(
    state: &State,
    sources: &[model::ObjectInfo],
    expected_bytes: u64,
    digest: &str,
    (exceeded, panicked, truncated): (&'static str, &'static str, &'static str),
) -> Result<()> {
    let mut verify = Verify {
        hash: sha2::Sha256::new(),
        bytes: 0,
        expected: expected_bytes,
        exceeded,
    };
    // Keep a faulty producer panic outside the caller's upload mutex unwind scope.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
        for source in sources {
            state
                .objects
                .get_range(source, 0, source.size, &mut verify)?;
        }
        Ok(())
    }))
    .map_err(|_| Error::new(500, "UNKNOWN", panicked))??;
    if verify.bytes != expected_bytes {
        return Err(Error::new(500, "UNKNOWN", truncated));
    }
    if format!("sha256:{}", model::hex::encode(&verify.hash.finalize())) != digest {
        return Err(Error::new(
            400,
            "DIGEST_INVALID",
            "uploaded bytes do not match digest",
        ));
    }
    Ok(())
}
pub(crate) fn finish(
    state: &Arc<State>,
    repo: &str,
    id: &str,
    owner: &str,
    digest: &str,
) -> Result<Upload> {
    let (mut value, mut rev) = get(state, repo, id, owner)?;
    match value.close(digest)? {
        Close::Replay => return storage::blobs::decision(state, value, digest),
        Close::Resume => {}
        Close::Begin => {
            value.phase = value.phase.append(true)?;
            rev = storage::put_upload_kv_rev(state, &key(id), rev, &value)?;
        }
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
        let object = stage.materialize(state, &[])?;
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
