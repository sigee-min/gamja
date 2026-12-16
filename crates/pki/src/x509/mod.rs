mod der;
mod parse;
mod time;

// Canonical DER OID value bytes (without outer tag/length).
pub(super) const OID_EXT_SKI: &[u8] = &[0x55, 0x1d, 0x0e];
pub(super) const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
pub(super) const OID_EXT_SAN: &[u8] = &[0x55, 0x1d, 0x11];
pub(super) const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
pub(super) const OID_EXT_AKI: &[u8] = &[0x55, 0x1d, 0x23];
pub(super) const OID_EXT_EKU: &[u8] = &[0x55, 0x1d, 0x25];
pub(super) const OID_KP_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
pub(super) const OID_KP_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

pub(super) use der::{
    der_bit_string, der_octet_string, der_oid, der_seq, der_tlv, der_uint_u64, encode_dn,
    encode_extension, encode_san_extension, encode_signed_certificate, encode_tbs_certificate,
};
pub(super) use parse::extract_subject_dn_der;
pub use parse::{
    LeafCertIdentity, cert_expiry_secs, cert_not_after_unix_secs, cert_subject_dn_der,
    extract_leaf_cert_identity, extract_peer_principal, leaf_cert_identity, parse_spiffe_uri,
    peer_principal, peer_principal_from_chain,
};
