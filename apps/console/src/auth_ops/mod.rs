#![forbid(unsafe_code)]
//! Live External Auth (`OIDC / SAML 2.0 / SCIM 2.0`) Console services.
//!
//! Delegates external-auth persistence through [`AuthConfigBackend`]
//! (`ControllerAuthConfigBackend` for Controller Raft persistence vs fail-closed
//! `UnavailableAuthConfigBackend` when no controller is configured). The Controller ->
//! `Authority` runtime sync ([`sync`]) is shared by both binaries; settings administration,
//! OIDC discovery probing, and SCIM token rotation ([`admin`]) are Admin Console only.

#[cfg(feature = "admin")]
mod admin;
mod backend;
pub(crate) mod sync;

#[cfg(feature = "admin")]
pub use admin::ConsoleAuthService;
