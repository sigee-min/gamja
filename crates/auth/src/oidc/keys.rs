//! JWKS decoding delegated to canonical [`pki::jwks::parse_jwks`].

use super::CachedKey;
use jsonwebtoken::Algorithm;
use model::{Error, Result};

pub(super) fn parse(bytes: &[u8], allowed_algorithms: &[Algorithm]) -> Result<Vec<CachedKey>> {
    pki::jwks::parse_jwks(bytes, allowed_algorithms)
}

/// Strictly parse an administrator-pinned public JWKS document.
///
/// Delegates to [`pki::jwks::parse_jwks`] for size, key-count, duplicate-`kid`,
/// private/symmetric-material, and cryptographic validation, and additionally
/// rejects any document containing skipped, unsupported, or disallowed keys.
pub(super) fn parse_pinned(raw: &str, allowed_algorithms: &[Algorithm]) -> Result<Vec<CachedKey>> {
    let parsed = pki::jwks::parse_jwks(raw.as_bytes(), allowed_algorithms)
        .map_err(|_| Error::InvalidArgument("invalid workload OIDC pinned_jwks".into()))?;
    #[derive(serde::Deserialize)]
    struct RawKeyCount {
        keys: Vec<serde::de::IgnoredAny>,
    }
    let raw_count = serde_json::from_str::<RawKeyCount>(raw)
        .map_err(|_| Error::InvalidArgument("invalid workload OIDC pinned_jwks".into()))?
        .keys
        .len();
    if parsed.len() != raw_count {
        return Err(Error::InvalidArgument(
            "workload OIDC pinned_jwks contains unsupported or disallowed keys".into(),
        ));
    }
    Ok(parsed)
}
