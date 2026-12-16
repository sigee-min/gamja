use super::{
    MAX_CERT_DNS_SANS, MAX_CERT_IP_SANS, MAX_ECDSA_P256_SIG_LEN, MAX_JOIN_TOKEN_TTL_SECS,
    MAX_JOIN_TOKEN_USES, P256_UNCOMPRESSED_PUBKEY_LEN, PeerRole, hex16_serde, hex32_serde,
    validate_node_id,
};
use crate::secret::REDACTED;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{fmt, net::IpAddr};

fn validate_sans(dns_names: &[String], ip_addrs: &[String]) -> Result<()> {
    if dns_names.len() > MAX_CERT_DNS_SANS || ip_addrs.len() > MAX_CERT_IP_SANS {
        return Err(Error::InvalidArgument(
            "certificate SAN count exceeds allowed bound".into(),
        ));
    }
    for dns in dns_names {
        if dns.is_empty()
            || dns.len() > 253
            || dns.starts_with('.')
            || dns.ends_with('.')
            || !dns
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err(Error::InvalidArgument("invalid DNS SAN entry".into()));
        }
    }
    for ip in ip_addrs {
        ip.parse::<IpAddr>()
            .map_err(|_| Error::InvalidArgument("invalid IP SAN entry".into()))?;
    }
    Ok(())
}

fn validate_pubkey_and_pop(pubkey_sec1: &[u8], pop_signature: &[u8]) -> Result<()> {
    if pubkey_sec1.len() != P256_UNCOMPRESSED_PUBKEY_LEN || pubkey_sec1[0] != 0x04 {
        return Err(Error::InvalidArgument(
            "public key must be a 65-byte uncompressed P-256 SEC1 point".into(),
        ));
    }
    if pop_signature.is_empty() || pop_signature.len() > MAX_ECDSA_P256_SIG_LEN {
        return Err(Error::InvalidArgument(
            "proof-of-possession signature length out of bounds".into(),
        ));
    }
    Ok(())
}

/// First-boot certificate enrollment request submitted over pinned-CA TLS (`POST /v1/ctrl/enroll`).
///
/// The private key never leaves the enrolling node; only the 65-byte uncompressed P-256
/// public key and a proof-of-possession ECDSA signature are transmitted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollRequest {
    #[serde(with = "hex16_serde")]
    pub token_id: [u8; 16],
    #[serde(with = "hex16_serde")]
    pub secret: [u8; 16],
    pub node_id: String,
    #[serde(default)]
    pub dns_names: Vec<String>,
    #[serde(default)]
    pub ip_addrs: Vec<String>,
    pub pubkey_sec1: Vec<u8>,
    pub pop_signature: Vec<u8>,
}

impl fmt::Debug for EnrollRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollRequest")
            .field("token_id", &self.token_id)
            .field("secret", &REDACTED)
            .field("node_id", &self.node_id)
            .field("dns_names", &self.dns_names)
            .field("ip_addrs", &self.ip_addrs)
            .field("pubkey_sec1", &self.pubkey_sec1)
            .field("pop_signature", &self.pop_signature)
            .finish()
    }
}

impl EnrollRequest {
    pub fn validate(&self) -> Result<()> {
        if self.token_id == [0; 16] || self.secret == [0; 16] {
            return Err(Error::InvalidArgument(
                "join token ID and secret must be nonzero".into(),
            ));
        }
        validate_node_id(&self.node_id)?;
        validate_sans(&self.dns_names, &self.ip_addrs)?;
        validate_pubkey_and_pop(&self.pubkey_sec1, &self.pop_signature)?;
        Ok(())
    }
}

/// Issued certificate bundle returned by `POST /v1/ctrl/enroll`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollReply {
    pub cluster_id: String,
    pub role: PeerRole,
    pub node_id: String,
    pub serial: u64,
    pub ca_cert_pem: String,
    pub cert_pem: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Zero-touch Kubernetes ServiceAccount enrollment request (`POST /v1/ctrl/enroll-k8s`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollK8sRequest {
    pub jwt: String,
    pub node_id: String,
    #[serde(default)]
    pub dns_names: Vec<String>,
    #[serde(default)]
    pub ip_addrs: Vec<String>,
    pub pubkey_sec1: Vec<u8>,
    pub pop_signature: Vec<u8>,
}

impl fmt::Debug for EnrollK8sRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollK8sRequest")
            .field("jwt", &REDACTED)
            .field("node_id", &self.node_id)
            .field("dns_names", &self.dns_names)
            .field("ip_addrs", &self.ip_addrs)
            .field("pubkey_sec1", &self.pubkey_sec1)
            .field("pop_signature", &self.pop_signature)
            .finish()
    }
}

impl EnrollK8sRequest {
    pub fn validate(&self) -> Result<()> {
        if self.jwt.trim().is_empty() || self.jwt.len() > 16 * 1024 {
            return Err(Error::InvalidArgument(
                "Kubernetes ServiceAccount JWT length out of bounds".into(),
            ));
        }
        validate_node_id(&self.node_id)?;
        validate_sans(&self.dns_names, &self.ip_addrs)?;
        validate_pubkey_and_pop(&self.pubkey_sec1, &self.pop_signature)?;
        Ok(())
    }
}

/// Live mTLS certificate renewal request (`POST /v1/ctrl/renew`).
///
/// The controller binds renewal strictly to the caller's already-authenticated mTLS
/// `(role, node_id)` principal while accepting a fresh locally generated P-256 keypair + PoP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewRequest {
    #[serde(default)]
    pub dns_names: Vec<String>,
    #[serde(default)]
    pub ip_addrs: Vec<String>,
    pub pubkey_sec1: Vec<u8>,
    pub pop_signature: Vec<u8>,
}

impl RenewRequest {
    pub fn validate(&self) -> Result<()> {
        validate_sans(&self.dns_names, &self.ip_addrs)?;
        validate_pubkey_and_pop(&self.pubkey_sec1, &self.pop_signature)?;
        Ok(())
    }
}

/// Renewed certificate bundle returned by `POST /v1/ctrl/renew`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewReply {
    pub cluster_id: String,
    pub role: PeerRole,
    pub node_id: String,
    pub serial: u64,
    pub ca_cert_pem: String,
    pub cert_pem: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Specification for issuing a new one-time or bounded-use `GAMJA_JOIN_TOKEN`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinTokenSpec {
    pub role: PeerRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_hint: Option<String>,
    #[serde(default = "default_join_token_ttl_secs")]
    pub ttl_secs: u64,
    #[serde(default = "default_join_token_max_uses")]
    pub max_uses: u32,
}

const fn default_join_token_ttl_secs() -> u64 {
    3_600
}

const fn default_join_token_max_uses() -> u32 {
    1
}

impl JoinTokenSpec {
    pub fn validate(&self) -> Result<()> {
        if self.ttl_secs == 0 || self.ttl_secs > MAX_JOIN_TOKEN_TTL_SECS {
            return Err(Error::InvalidArgument(
                "join token ttl_secs outside 1..=604800s bound".into(),
            ));
        }
        if self.max_uses == 0 || self.max_uses > MAX_JOIN_TOKEN_USES {
            return Err(Error::InvalidArgument(
                "join token max_uses outside 1..=64 bound".into(),
            ));
        }
        if let Some(hint) = &self.node_hint {
            validate_node_id(hint)?;
        }
        Ok(())
    }
}

/// Non-secret metadata for an issued join token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinTokenSummary {
    #[serde(with = "hex16_serde")]
    pub token_id: [u8; 16],
    pub role: PeerRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_hint: Option<String>,
    pub created_by: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub max_uses: u32,
    pub used_count: u32,
    pub revoked: bool,
}

/// Newly issued join token containing the one-time secret string (`gjt1.<id>.<secret>.<pin>`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedJoinToken {
    pub token: String,
    pub summary: JoinTokenSummary,
}

impl fmt::Debug for IssuedJoinToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedJoinToken")
            .field("token", &REDACTED)
            .field("summary", &self.summary)
            .finish()
    }
}

/// Request to revoke an existing join token by ID (`POST /v1/ctrl/tokens/revoke`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeJoinTokenRequest {
    #[serde(with = "hex16_serde")]
    pub token_id: [u8; 16],
}

impl RevokeJoinTokenRequest {
    pub fn validate(&self) -> Result<()> {
        if self.token_id == [0; 16] {
            return Err(Error::InvalidArgument(
                "join token ID must be nonzero".into(),
            ));
        }
        Ok(())
    }
}

/// Maximum issued certificate metadata entries returned in one `/v1/ctrl/certs/list` page.
pub const MAX_ISSUED_CERT_LIST_LIMIT: usize = 256;

/// Maximum byte length accepted for an operator-supplied certificate revocation reason.
pub const MAX_REVOKE_REASON_BYTES: usize = 256;

const fn default_cert_list_limit() -> usize {
    64
}

mod option_hex32_serde {
    use model::hex::{decode_array_lower, encode};
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(
        value: &Option<[u8; 32]>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_some(&encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<[u8; 32]>, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        opt.map(|text| {
            decode_array_lower::<32>(&text, "expected 64 lowercase hex digits")
                .map_err(de::Error::custom)
        })
        .transpose()
    }
}

/// Public metadata for one persisted issued peer certificate (zero private key or secret material).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedCertSummary {
    #[serde(with = "hex32_serde")]
    pub issuer_ca_sha256_pin: [u8; 32],
    pub serial: u64,
    #[serde(with = "hex16_serde")]
    pub fingerprint: [u8; 16],
    pub role: PeerRole,
    pub node_id: String,
    #[serde(default)]
    pub dns_names: Vec<String>,
    #[serde(default)]
    pub ip_addrs: Vec<String>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub revoked: bool,
    #[serde(with = "hex32_serde")]
    pub pubkey_sha256: [u8; 32],
}

/// Filter query for listing persisted issued peer certificate metadata (`POST /v1/ctrl/certs/list`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedCertListRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<PeerRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked: Option<bool>,
    #[serde(default)]
    pub after_serial: u64,
    #[serde(default = "default_cert_list_limit")]
    pub limit: usize,
}

impl Default for IssuedCertListRequest {
    fn default() -> Self {
        Self {
            serial: None,
            role: None,
            node_id: None,
            revoked: None,
            after_serial: 0,
            limit: default_cert_list_limit(),
        }
    }
}

impl IssuedCertListRequest {
    pub fn validate(&self) -> Result<()> {
        if self.serial == Some(0) {
            return Err(Error::InvalidArgument(
                "certificate serial must be nonzero".into(),
            ));
        }
        if let Some(node_id) = &self.node_id {
            validate_node_id(node_id)?;
        }
        if self.limit == 0 || self.limit > MAX_ISSUED_CERT_LIST_LIMIT {
            return Err(Error::InvalidArgument(
                "certificate list limit outside 1..=256 bound".into(),
            ));
        }
        Ok(())
    }
}

/// Public issued peer certificate metadata returned by `POST /v1/ctrl/certs/list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedCertListReply {
    #[serde(with = "hex32_serde")]
    pub issuer_ca_sha256_pin: [u8; 32],
    pub certs: Vec<IssuedCertSummary>,
    pub has_more: bool,
}

/// Request to irreversibly revoke one issued peer certificate before expiry
/// (`POST /v1/ctrl/certs/revoke`).
///
/// Requires an exact match against the active cluster CA (`issuer_ca_sha256_pin`)
/// and the persisted issuance record (`serial`, `role`, `node_id`, `fingerprint`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeCertRequest {
    #[serde(with = "hex32_serde")]
    pub issuer_ca_sha256_pin: [u8; 32],
    pub serial: u64,
    pub role: PeerRole,
    pub node_id: String,
    #[serde(with = "hex16_serde")]
    pub fingerprint: [u8; 16],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl RevokeCertRequest {
    pub fn validate(&self) -> Result<()> {
        if self.issuer_ca_sha256_pin == [0; 32] {
            return Err(Error::InvalidArgument(
                "issuer CA SHA-256 pin must be nonzero".into(),
            ));
        }
        if self.serial == 0 {
            return Err(Error::InvalidArgument(
                "certificate serial must be nonzero".into(),
            ));
        }
        if self.fingerprint == [0; 16] {
            return Err(Error::InvalidArgument(
                "certificate fingerprint must be nonzero".into(),
            ));
        }
        validate_node_id(&self.node_id)?;
        if let Some(reason) = &self.reason {
            let trimmed = reason.trim();
            if trimmed.is_empty()
                || reason.len() > MAX_REVOKE_REASON_BYTES
                || reason.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(Error::InvalidArgument(
                    "revocation reason must be 1..=256 printable non-control bytes".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Deterministic state transition outcome for `POST /v1/ctrl/certs/revoke`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevokeCertStatus {
    /// Certificate transitioned from active to revoked in this commit.
    Revoked,
    /// Certificate was already committed as revoked before this request.
    AlreadyRevoked,
}

/// Committed outcome returned by `POST /v1/ctrl/certs/revoke`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeCertReply {
    pub status: RevokeCertStatus,
    pub cert: IssuedCertSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_seq: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "option_hex32_serde"
    )]
    pub audit_hash: Option<[u8; 32]>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pki_debug_redacts_enroll_secret_and_issued_join_token() {
        let req = EnrollRequest {
            token_id: [0x11; 16],
            secret: [0xAB; 16],
            node_id: "node-01".into(),
            dns_names: vec!["node-01.local".into()],
            ip_addrs: vec!["127.0.0.1".into()],
            pubkey_sec1: vec![0x04; 65],
            pop_signature: vec![0x30, 0x06],
        };
        let req_dbg = format!("{req:?}");
        assert!(req_dbg.contains(REDACTED));
        assert!(!req_dbg.contains("171, 171"));

        let secret_tok = "gjt1.1111111111111111.secretpayload9999.pin0000";
        let issued = IssuedJoinToken {
            token: secret_tok.into(),
            summary: JoinTokenSummary {
                token_id: [0x11; 16],
                role: PeerRole::Agent,
                node_hint: Some("node-01".into()),
                created_by: "admin".into(),
                created_at_ms: 1,
                expires_at_ms: 2,
                max_uses: 1,
                used_count: 0,
                revoked: false,
            },
        };
        let issued_dbg = format!("{issued:?}");
        assert!(issued_dbg.contains(REDACTED));
        assert!(!issued_dbg.contains("secretpayload9999"));
        assert!(!issued_dbg.contains(secret_tok));
    }

    #[test]
    fn cert_list_and_revoke_contracts_validate_and_round_trip() {
        let default_list: IssuedCertListRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(default_list, IssuedCertListRequest::default());
        assert_eq!(default_list.limit, 64);
        default_list.validate().unwrap();

        let bad_serial = IssuedCertListRequest {
            serial: Some(0),
            ..Default::default()
        };
        assert!(bad_serial.validate().is_err());
        let bad_limit = IssuedCertListRequest {
            limit: MAX_ISSUED_CERT_LIST_LIMIT + 1,
            ..Default::default()
        };
        assert!(bad_limit.validate().is_err());

        let revoke = RevokeCertRequest {
            issuer_ca_sha256_pin: [0xaa; 32],
            serial: 7,
            role: PeerRole::Agent,
            node_id: "agent-01".into(),
            fingerprint: [0xbb; 16],
            reason: Some("key compromise".into()),
        };
        revoke.validate().unwrap();
        let encoded = serde_json::to_value(&revoke).unwrap();
        assert_eq!(
            serde_json::from_value::<RevokeCertRequest>(encoded.clone()).unwrap(),
            revoke
        );
        let mut with_extra = encoded;
        with_extra
            .as_object_mut()
            .unwrap()
            .insert("unexpected".into(), serde_json::json!(true));
        assert!(serde_json::from_value::<RevokeCertRequest>(with_extra).is_err());

        let bad_cases = [
            RevokeCertRequest {
                issuer_ca_sha256_pin: [0; 32],
                ..revoke.clone()
            },
            RevokeCertRequest {
                serial: 0,
                ..revoke.clone()
            },
            RevokeCertRequest {
                fingerprint: [0; 16],
                ..revoke.clone()
            },
            RevokeCertRequest {
                reason: Some("   ".into()),
                ..revoke.clone()
            },
            RevokeCertRequest {
                reason: Some("line1\nline2".into()),
                ..revoke.clone()
            },
        ];
        for bad in bad_cases {
            assert!(bad.validate().is_err(), "{bad:?}");
        }

        let reply = RevokeCertReply {
            status: RevokeCertStatus::Revoked,
            cert: IssuedCertSummary {
                issuer_ca_sha256_pin: [0xaa; 32],
                serial: 7,
                fingerprint: [0xbb; 16],
                role: PeerRole::Agent,
                node_id: "agent-01".into(),
                dns_names: vec!["agent-01.local".into()],
                ip_addrs: vec!["127.0.0.1".into()],
                issued_at_ms: 1_000,
                expires_at_ms: 2_000,
                revoked: true,
                pubkey_sha256: [0xcc; 32],
            },
            audit_seq: Some(42),
            audit_hash: Some([0xdd; 32]),
        };
        let encoded_reply = serde_json::to_value(&reply).unwrap();
        assert_eq!(encoded_reply["status"], "revoked");
        assert_eq!(
            serde_json::from_value::<RevokeCertReply>(encoded_reply).unwrap(),
            reply
        );
    }
}
