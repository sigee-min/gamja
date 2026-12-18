#![forbid(unsafe_code)]
//! Embedded ECDSA P-256 (`SHA256withECDSA`) X.509v3 CA, key-stays-on-node PoP,
//! join-token codec, SPIFFE URI SAN extraction for mTLS RBAC, and `rustls` TLS builders.
//!
//! Every leaf certificate issued for Gamja cluster mTLS carries:
//! - ECDSA P-256 (`prime256v1`) key and `ecdsa-with-SHA256` signature (compatible with
//!   both Rust `rustls` TLS 1.2/1.3 and Linux `apps/csi/drivers/block/connect.c` TLS 1.2 kTLS),
//! - `BasicConstraints(critical, cA=FALSE)`, `KeyUsage(critical, digitalSignature|keyEncipherment)`,
//!   `ExtendedKeyUsage`, `SKI`, `AKI`, and `SubjectAltName` containing all requested `dNSName`,
//!   `iPAddress` (required by `X509_VERIFY_PARAM_set1_ip_asc`), and the canonical SPIFFE URI:
//!   `spiffe://gamja.local/role/<role>/id/<node_id>`.
//!
//! Backward-compatible 16-byte BLAKE3 leaf certificate fingerprints are always
//! computed alongside the parsed SPIFFE principal for Block writer authorization.

mod ca;
pub mod jwks;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub mod tls;
mod token;
mod x509;

#[cfg(test)]
mod tests;

pub use ca::{
    CaAuthority, CaRootMaterial, GeneratedKeypair, LeafCertSpec, SignedLeafCert,
    enroll_k8s_pop_message, enroll_pop_message, generate_keypair_and_pop, generate_root_ca,
    renew_pop_message, verify_pop,
};
pub use contracts::controller::{
    MAX_NODE_ID_BYTES, P256_UNCOMPRESSED_PUBKEY_LEN, PeerRole, SPIFFE_ROLE_PREFIX,
    SPIFFE_TRUST_DOMAIN, validate_cluster_id, validate_node_id,
};
pub use jwks::{
    AudClaim, DecodedJwk, JwkKeyKind, MAX_JWKS_BYTES, MAX_JWKS_KEYS, SUPPORTED_JWKS_ALGORITHMS,
    parse_jwks, verify_jwt_with_jwks,
};
pub use tls::{
    ALPN_H2, ALPN_HTTP11, ClientTlsConfig, client_tls_ca, client_tls_webpki,
    client_tls_webpki_with_extra_ca, client_tls_with, parse_cert_chain, parse_root_cert_store,
    parse_server_name, peer_writer_identity, ring_crypto_provider, ring_signature_algorithms,
};
pub use token::{JoinToken, hash_join_secret, verify_join_secret};
pub use x509::{
    LeafCertIdentity, cert_expiry_secs, cert_not_after_unix_secs, cert_subject_dn_der,
    extract_leaf_cert_identity, extract_peer_principal, leaf_cert_identity, parse_spiffe_uri,
    peer_principal, peer_principal_from_chain,
};

use model::{Error, Result};
use ring::digest::{SHA256, digest};
use rustls::pki_types::{CertificateDer, pem::PemObject};

/// TLS ALPN protocol identifier for `:7000` `GJRPC01` (TCP mux).
pub const ALPN_GJRPC01: &[u8] = b"gamja-gjrpc01";

/// Default Root CA validity period (10 years).
pub const ROOT_CA_TTL_SECS: u64 = 10 * 365 * 86_400;

/// Default leaf certificate validity period (30 days; auto-renew at 20 days).
pub const LEAF_CERT_TTL_SECS: u64 = 30 * 86_400;

/// Default lead time before expiry to trigger background mTLS renewal (10 days -> renew at day 20).
pub const DEFAULT_RENEW_BEFORE_SECS: u64 = 10 * 86_400;

/// Backdate `notBefore` by 5 minutes to tolerate small clock skew across nodes.
pub const CERT_CLOCK_SKEW_SECS: u64 = 300;

/// Prefix of canonical one-time join tokens: `gjt1.<token_id_32hex>.<secret_32hex>.<ca_sha256_pin_64hex>`.
pub const JOIN_TOKEN_PREFIX: &str = "gjt1";

/// Verified mTLS peer identity derived from the leaf X.509v3 certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerPrincipal {
    /// First 16 bytes of `BLAKE3(leaf_cert_der)`, preserving Block writer identity.
    pub fingerprint: [u8; 16],
    pub role: PeerRole,
    pub node_id: String,
}

impl PeerPrincipal {
    /// Authenticated peer `node_id` extracted from the verified mTLS SPIFFE SAN.
    pub fn node_id(&self) -> &str {
        &self.node_id
    }
}

/// Compute the SHA-256 pin digest of a DER-encoded X.509 certificate.
pub fn cert_sha256_pin(cert_der: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, cert_der);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Compute the SHA-256 pin digest of the first certificate in a PEM bundle.
pub fn cert_pem_sha256_pin(cert_pem: &[u8]) -> Result<[u8; 32]> {
    let cert = CertificateDer::from_pem_slice(cert_pem)
        .map_err(|_| Error::InvalidArgument("invalid certificate PEM".into()))?;
    Ok(cert_sha256_pin(cert.as_ref()))
}

/// Current UNIX timestamp in seconds and milliseconds.
pub use model::time::{now_ms, now_secs};
