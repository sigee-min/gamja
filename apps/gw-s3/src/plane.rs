//! Bind the live mutation decision to the credentials used to verify the signature.
use model::{Error, Result, crypto::ct_eq};
use s3::SigningCredential;
pub(crate) fn check_binding(signed: &SigningCredential, live: &SigningCredential) -> Result<()> {
    if signed.principal != live.principal
        || !ct_eq(
            signed.secret_key.expose_secret().as_bytes(),
            live.secret_key.expose_secret().as_bytes(),
        )
        || !gateway_kit::sigv4::verify_session_token(
            live.session_token.as_deref(),
            signed.session_token.as_deref(),
        )
        || live
            .expires_at
            .is_some_and(|expiry| expiry <= model::time::now_secs())
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}
