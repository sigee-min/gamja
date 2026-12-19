//! Pure, storage-agnostic IAM principal minting helper for `id-vault`.
//!
//! Keeps `Principal::authenticated` within the canonical `crates/auth/src/authz/` allowlisted
//! boundary while avoiding any `StateStore` dependency.

use contracts::authz::{AuthenticatedPrincipalSpec, Principal};
use model::Result;

/// Mint a validated [`Principal`] from an authenticated principal specification.
pub fn mint_principal(spec: AuthenticatedPrincipalSpec) -> Result<Principal> {
    Principal::authenticated(spec)
}
