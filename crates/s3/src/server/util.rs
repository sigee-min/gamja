//! Pure ID and error helpers shared across S3 protocol modules.

pub(crate) fn internal(_error: impl std::fmt::Display) -> s3s::S3Error {
    s3s::s3_error!(InternalError)
}

pub(crate) fn random_id() -> s3s::S3Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(internal)?;
    Ok(model::hex::encode(&bytes))
}

pub(crate) fn safe_id(id: &str) -> s3s::S3Result<()> {
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(s3s::s3_error!(NoSuchUpload));
    }
    Ok(())
}

