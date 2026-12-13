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
            .ok_or_else(|| std::io::Error::other("clone source exceeded expected length"))?;
        self.hash.update(input);
        Ok(input.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
pub(super) fn verified_source(
    state: &State,
    value: &Upload,
    digest: &str,
) -> Result<Option<model::ObjectInfo>> {
    let capability = state.objects.cloning().ok_or_else(Error::busy)?;
    if value.parts != 1 {
        return Ok(None);
    }
    if value.bytes > capability.max_bytes() {
        return Err(Error::new(
            413,
            "SIZE_INVALID",
            "upload exceeds cloning limit",
        ));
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
    let mut verify = Verify {
        hash: sha2::Sha256::new(),
        bytes: 0,
        expected: source.size,
    };
    // Keep a faulty producer panic outside the caller's upload mutex unwind scope.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        state
            .objects
            .get_range(&source, 0, source.size, &mut verify)
    }))
    .map_err(|_| Error::new(500, "UNKNOWN", "clone source reader panicked"))??;
    if verify.bytes != source.size {
        return Err(Error::new(500, "UNKNOWN", "clone source was truncated"));
    }
    if format!("sha256:{}", model::hex::encode(&verify.hash.finalize())) != digest {
        return Err(Error::new(
            400,
            "DIGEST_INVALID",
            "uploaded bytes do not match digest",
        ));
    }
    Ok(Some(source))
}
