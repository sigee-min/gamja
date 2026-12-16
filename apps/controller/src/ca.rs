//! Embedded ECDSA P-256 CA state, issued certificate records, and join-token validation.

use contracts::controller::{
    EnrollRequest, IssuedCertSummary, JoinTokenSummary, PeerRole, RenewRequest, validate_node_id,
};
use model::{Error, Result};
use pki::{
    CaAuthority, LeafCertSpec, SignedLeafCert, enroll_pop_message, renew_pop_message,
    verify_join_secret, verify_pop,
};
use serde::{Deserialize, Serialize};

/// Quorum-replicated Root CA state stored under `ca_state["root"]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaRootRecord {
    pub cluster_id: String,
    pub root_cert_pem: String,
    pub root_key_pkcs8_der: Vec<u8>,
    pub ski: [u8; 20],
    pub ca_sha256_pin: [u8; 32],
    pub next_serial: u64,
}

impl CaRootRecord {
    pub fn authority(&self) -> Result<CaAuthority> {
        CaAuthority::from_parts(
            self.cluster_id.clone(),
            &self.root_cert_pem,
            &self.root_key_pkcs8_der,
        )
    }
}

/// Compute canonical 32-byte BLAKE3 digest of an uncompressed P-256 SEC1 public key.
pub fn pubkey_sha256(pubkey_sec1: &[u8]) -> [u8; 32] {
    *blake3::hash(pubkey_sec1).as_bytes()
}

/// Quorum-replicated metadata for every issued X.509v3 leaf certificate (`issued_certs[serial]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedCertRecord {
    pub serial: u64,
    pub fingerprint: [u8; 16],
    pub role: PeerRole,
    pub node_id: String,
    pub dns_names: Vec<String>,
    pub ip_addrs: Vec<String>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub revoked: bool,
    pub pubkey_sha256: [u8; 32],
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cert_pem: String,
}

impl IssuedCertRecord {
    /// Project public certificate metadata without raw PEM or any private material.
    pub fn summary(&self, issuer_ca_sha256_pin: [u8; 32]) -> IssuedCertSummary {
        IssuedCertSummary {
            issuer_ca_sha256_pin,
            serial: self.serial,
            fingerprint: self.fingerprint,
            role: self.role,
            node_id: self.node_id.clone(),
            dns_names: self.dns_names.clone(),
            ip_addrs: self.ip_addrs.clone(),
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
            revoked: self.revoked,
            pubkey_sha256: self.pubkey_sha256,
        }
    }
}

/// Persisted enrollment binding for idempotent `(token_id, pubkey_sec1)` retries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinTokenEnrollment {
    pub pubkey_sha256: [u8; 32],
    pub serial: u64,
    pub node_id: String,
}

/// Quorum-replicated join-token record (`join_tokens[token_id]`).
///
/// Composes [`JoinTokenSummary`] (flattened on the wire) with the domain-separated BLAKE3
/// `secret_hash` — never the plaintext secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "JoinTokenRecordWire")]
pub struct JoinTokenRecord {
    #[serde(flatten)]
    pub summary: JoinTokenSummary,
    pub secret_hash: [u8; 32],
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enrollments: Vec<JoinTokenEnrollment>,
}

#[derive(Deserialize)]
struct JoinTokenRecordWire {
    #[serde(flatten)]
    summary: JoinTokenSummary,
    secret_hash: [u8; 32],
    #[serde(default)]
    enrollments: Vec<JoinTokenEnrollment>,
    #[serde(flatten)]
    _deny_unknown: contracts::validation::RejectUnknownFields,
}

impl From<JoinTokenRecordWire> for JoinTokenRecord {
    fn from(w: JoinTokenRecordWire) -> Self {
        Self {
            summary: w.summary,
            secret_hash: w.secret_hash,
            enrollments: w.enrollments,
        }
    }
}

impl JoinTokenRecord {
    pub fn summary(&self) -> JoinTokenSummary {
        self.summary.clone()
    }

    pub fn is_active(&self, now_ms: u64) -> bool {
        !self.summary.revoked
            && self.summary.used_count < self.summary.max_uses
            && now_ms < self.summary.expires_at_ms
    }

    pub fn find_enrollment(&self, pubkey_hash: &[u8; 32]) -> Option<&JoinTokenEnrollment> {
        self.enrollments
            .iter()
            .find(|entry| &entry.pubkey_sha256 == pubkey_hash)
    }
}

/// Validate join-token secret, expiry/revocation, `node_hint`, and PoP signature without
/// rejecting already-consumed tokens so idempotent `(token_id, pubkey_sec1)` retries can proceed.
pub fn verify_enrollment_auth(
    token_record: &JoinTokenRecord,
    req: &EnrollRequest,
    now_ms: u64,
) -> Result<()> {
    req.validate()?;
    if token_record.summary.token_id != req.token_id {
        return Err(Error::Unauthorized);
    }
    if !verify_join_secret(&token_record.secret_hash, &req.secret) {
        return Err(Error::Unauthorized);
    }
    if token_record.summary.revoked {
        return Err(Error::Unauthorized);
    }
    if now_ms >= token_record.summary.expires_at_ms {
        return Err(Error::Unauthorized);
    }
    if let Some(hint) = &token_record.summary.node_hint
        && hint != &req.node_id
    {
        return Err(Error::Unauthorized);
    }
    let pop_msg = enroll_pop_message(&req.token_id, &token_record.secret_hash, &req.pubkey_sec1);
    verify_pop(&req.pubkey_sec1, &pop_msg, &req.pop_signature)?;
    Ok(())
}

/// Validate a live mTLS renewal request PoP against the caller's authenticated SPIFFE identity.
pub fn verify_renewal_request(role: PeerRole, node_id: &str, req: &RenewRequest) -> Result<()> {
    req.validate()?;
    validate_node_id(node_id)?;
    let spiffe_uri = role.spiffe_uri(node_id)?;
    let pop_msg = renew_pop_message(&spiffe_uri, &req.pubkey_sec1);
    verify_pop(&req.pubkey_sec1, &pop_msg, &req.pop_signature)?;
    Ok(())
}

/// Sign a leaf certificate from the persisted Root CA state and build its [`IssuedCertRecord`].
pub fn sign_workload_leaf(
    ca: &CaRootRecord,
    spec: &LeafCertSpec<'_>,
) -> Result<(SignedLeafCert, IssuedCertRecord)> {
    let authority = ca.authority()?;
    let signed = authority.sign_leaf(spec)?;
    let cert_pem = signed.cert_pem.clone();
    let record = IssuedCertRecord {
        serial: signed.serial,
        fingerprint: signed.fingerprint,
        role: spec.role,
        node_id: spec.node_id.to_owned(),
        dns_names: spec.dns_names.to_vec(),
        ip_addrs: spec.ip_addrs.iter().map(ToString::to_string).collect(),
        issued_at_ms: signed.issued_at_ms,
        expires_at_ms: signed.expires_at_ms,
        revoked: false,
        pubkey_sha256: pubkey_sha256(spec.pubkey_sec1),
        cert_pem,
    };
    Ok((signed, record))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issued_certificate_requires_persisted_metadata() {
        contracts::test_support::assert_required_keys(
            &IssuedCertRecord {
                serial: 1,
                fingerprint: [1; 16],
                role: PeerRole::Agent,
                node_id: "agent-1".into(),
                dns_names: vec!["agent.local".into()],
                ip_addrs: vec!["127.0.0.1".into()],
                issued_at_ms: 100,
                expires_at_ms: 200,
                revoked: true,
                pubkey_sha256: [2; 32],
                cert_pem: String::new(),
            },
            &["dns_names", "ip_addrs", "revoked", "pubkey_sha256"],
            &[],
        );
    }

    #[test]
    fn join_token_record_flattens_summary_wire_shape_and_rejects_unknown_fields() {
        let rec = JoinTokenRecord {
            summary: JoinTokenSummary {
                token_id: [0x11; 16],
                role: PeerRole::Agent,
                node_hint: Some("node-01".into()),
                created_by: "admin".into(),
                created_at_ms: 100,
                expires_at_ms: 200,
                max_uses: 2,
                used_count: 1,
                revoked: false,
            },
            secret_hash: [0x22; 32],
            enrollments: Vec::new(),
        };
        let encoded = serde_json::to_value(&rec).unwrap();
        let obj = encoded.as_object().unwrap();
        assert!(obj.get("summary").is_none());
        assert_eq!(obj["token_id"], "11111111111111111111111111111111");
        assert_eq!(obj["role"], "agent");
        assert_eq!(obj["node_hint"], "node-01");
        assert_eq!(obj["created_by"], "admin");
        assert_eq!(obj["created_at_ms"], 100);
        assert_eq!(obj["expires_at_ms"], 200);
        assert_eq!(obj["max_uses"], 2);
        assert_eq!(obj["used_count"], 1);
        assert_eq!(obj["revoked"], false);
        assert_eq!(obj["secret_hash"].as_array().unwrap().len(), 32);

        let decoded: JoinTokenRecord = serde_json::from_value(encoded.clone()).unwrap();
        assert_eq!(decoded, rec);
        assert_eq!(decoded.summary(), rec.summary);
        assert!(decoded.is_active(150));
        assert!(!decoded.is_active(200));

        let mut with_extra = encoded;
        with_extra
            .as_object_mut()
            .unwrap()
            .insert("unexpected".into(), serde_json::json!(true));
        assert!(serde_json::from_value::<JoinTokenRecord>(with_extra).is_err());
    }
}
