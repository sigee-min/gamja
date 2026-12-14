//! Typed JSON wire DTOs for the id-vault peer RPC routes.

use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::{SecretString, secret::serialize_exposed};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The peer certificate identifies the gateway. No identity claims are trusted on the wire.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssumeRoleWithWebIdentityRequest {
    #[serde(serialize_with = "serialize_exposed")]
    pub token: SecretString,
    pub role_arn: String,
    pub role_session_name: String,
    pub duration_seconds: Option<u64>,
}

/// `AssumeRoleAsService` request. The service principal is never part of the request: id-vault
/// derives it from the caller's verified peer role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssumeRoleAsServiceRequest {
    pub role_arn: String,
    /// Calling workload identity (for `gw-function`, `function-<name>`).
    pub role_session_name: String,
    pub duration_seconds: u64,
    /// Optional inline session policy JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// Optional session tags as `(key, value)` pairs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<(String, String)>,
}

/// STS session minted by id-vault: the same `ASIA...` credential, TTL, and revocation epoch the
/// `_gamja.auth.sessions` record carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceStsCredentials {
    pub access_key_id: String,
    #[serde(serialize_with = "serialize_exposed")]
    pub secret_access_key: SecretString,
    #[serde(serialize_with = "serialize_exposed")]
    pub session_token: SecretString,
    /// Expiry in Unix seconds.
    pub expiration: u64,
    pub principal: String,
    pub assumed_role_id: String,
    pub assumed_role_arn: String,
}

/// `RevokeStsCredential` request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeStsCredentialRequest {
    pub access_key_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Service {
    AutoRag,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveServiceSecretRequest {
    pub account_id: String,
    pub role_arn: String,
    pub secret_arn: String,
    pub service: Service,
}

/// The decrypted secret is zeroized on drop and never displayed through Debug.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedServiceSecret {
    #[serde(
        serialize_with = "serialize_value",
        deserialize_with = "deserialize_value"
    )]
    pub value: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for ResolvedServiceSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ResolvedServiceSecret([REDACTED])")
    }
}

fn serialize_value<S: serde::Serializer>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    let encoded = Zeroizing::new(STANDARD.encode(value));
    serializer.serialize_str(&encoded)
}

fn deserialize_value<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<Vec<u8>>, D::Error> {
    let encoded = Zeroizing::new(String::deserialize(deserializer)?);
    STANDARD
        .decode(encoded.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| serde::de::Error::custom("invalid secret value encoding"))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportAutoRagSecretRequest {
    pub account_id: String,
    pub policy_id: String,
    #[serde(serialize_with = "serialize_exposed")]
    pub api_key: SecretString,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportedAutoRagSecret {
    pub secret_arn: String,
    pub role_arn: String,
}
