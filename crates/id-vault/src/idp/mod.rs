//! Platform-neutral OIDC 1.0 / OAuth 2.1 IdP, directory, mail verification, and MFA/Passkey.

pub mod crypto_auth;
pub mod device;
pub mod directory;
pub mod domain;
pub mod jwks;
pub mod mail;
pub mod oauth;
pub mod password_guard;
pub mod simulate;
pub mod types;
pub mod vault_token;
pub mod verify_email;
pub mod webauthn;

pub use directory::DirectoryService;
pub use jwks::{AwsTagsClaim, OidcClaims};
#[cfg(any(test, feature = "test-support"))]
pub use mail::InMemoryMailSender;
pub use mail::{
    EmailSettings, EmailTransportMode, HttpWebhookMailSender, MailMessage, MailSender,
    SmtpTlsSender,
};
pub use oauth::{IssueAuthCodeReq, OidcIdp};
pub use types::{
    DeviceAuthReply, EmailDomainPolicy, GroupMembership, GroupRecord, OAuthClientRecord,
    SimulateTokenReq, SimulateTokenResp, TenantRecord, TokenResponse, UserRecord, UserStatus,
};
