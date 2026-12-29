//! Platform-neutral OIDC 1.0 / OAuth 2.1 IdP, directory, mail verification, and MFA/Passkey.

pub(crate) mod crypto_auth;
pub(crate) mod device;
pub(crate) mod directory;
pub(crate) mod domain;
pub(crate) mod jwks;
pub(crate) mod mail;
pub(crate) mod oauth;
pub(crate) mod password_guard;
pub(crate) mod simulate;
pub(crate) mod types;
pub(crate) mod vault_token;
pub(crate) mod verify_email;
pub(crate) mod webauthn;

pub(crate) use directory::DirectoryService;
pub(crate) use jwks::OidcClaims;
#[cfg(any(test, feature = "test-support"))]
pub use mail::InMemoryMailSender;
pub use mail::{MailMessage, MailSender};
pub(crate) use oauth::OidcIdp;
pub(crate) use types::{TokenResponse, UserStatus};
