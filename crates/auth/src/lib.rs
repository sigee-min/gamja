#![forbid(unsafe_code)]
//! External OIDC/SAML identities, pure role-only IAM authorization, and one recovery-only local admin.
mod access_key;
mod authority;
pub mod authz;
pub mod cache;
mod cas;
mod config;
pub mod external;
pub mod file_settings;
pub mod http;
pub mod identity;
mod live_verify;
pub mod local;
pub mod oidc;
mod records;
pub mod revocation;
pub mod saml;
pub mod scim;
pub mod session;
pub mod sigv4;
pub mod static_key;
pub mod sts;
mod table_store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub mod user;
pub mod webdav;

pub use authority::{Authority, ReadonlyAuthorityOpen, Status};
pub use authz::{Authorizer, AuthzConfig, AuthzStore};
pub use config::{
    AuthBackendPorts, AuthIdentityProviders, AuthNetworkConfig, AuthSessionLimits, Config,
    MemoryReserve,
};
pub use contracts::table::PlatformTableClient;
pub use external::{
    ExternalAuthState, RedactedOidcSnapshot, RedactedSamlSnapshot, RedactedScimSnapshot,
    RedactedSnapshot, parse_saml_idp_metadata_xml,
};
pub use file_settings::{
    AuthFileSettings, OidcFileSettings, OidcVerifierSettings, OriginAuthFileSettings,
    SamlFileSettings, ScimFileSettings, VerifierAuthFileSettings,
};
pub use oidc::OidcConfig;
pub use revocation::{AUTH_REVOCATION_EPOCH_KEY, VerificationFreshness};
pub use saml::{SamlConfig, SamlCore, SamlRequestBinding};
pub use scim::ScimConfig;
pub use session::{ConsoleSession, LoginStart};
pub use sigv4::{SigV4Credentials, SigV4Error, SigV4Request, SigV4Verifier};
pub use sts::{SigningCredential, TemporaryCredentials};

pub(crate) use authority::{digest, now, random};
pub(crate) use config::secure_url;
