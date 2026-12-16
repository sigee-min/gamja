use super::{der::der_seq, time::parse_asn1_time};
use crate::{PeerPrincipal, PeerRole, SPIFFE_ROLE_PREFIX, validate_node_id};
use der::{Decode, Header, Reader, SliceReader, Tag, TagNumber, asn1::ObjectIdentifier};
use model::{Error, Result};
use rustls::pki_types::{CertificateDer, pem::PemObject};

/// `id-ce-subjectAltName` (`2.5.29.17`).
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
/// `id-ce-authorityKeyIdentifier` (`2.5.29.35`).
const OID_AUTHORITY_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");

/// Public X.509v3 leaf identity extracted from a DER-encoded peer certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafCertIdentity {
    pub serial: u64,
    pub issuer_dn_der: Vec<u8>,
    pub aki: Option<[u8; 20]>,
    pub principal: PeerPrincipal,
}

/// Parse `spiffe://gamja.local/role/<role>/id/<node_id>` strictly.
pub fn parse_spiffe_uri(uri: &str) -> Result<(PeerRole, String)> {
    let rest = uri
        .strip_prefix(SPIFFE_ROLE_PREFIX)
        .ok_or(Error::Unauthorized)?;
    let (role_str, tail) = rest.split_once("/id/").ok_or(Error::Unauthorized)?;
    if tail.contains('/') || tail.contains('?') || tail.contains('#') {
        return Err(Error::Unauthorized);
    }
    let role = PeerRole::parse(role_str).ok_or(Error::Unauthorized)?;
    validate_node_id(tail).map_err(|_| Error::Unauthorized)?;
    Ok((role, tail.to_owned()))
}

/// Extract a required [`PeerPrincipal`] from a DER-encoded X.509v3 leaf certificate.
/// Fails closed with `Error::Unauthorized` if no valid Gamja SPIFFE URI SAN is present.
pub fn extract_peer_principal(cert_der: &[u8]) -> Result<PeerPrincipal> {
    Ok(extract_leaf_cert_identity(cert_der)?.principal)
}

/// Extract a required [`LeafCertIdentity`] (serial, issuer DN, AKI, and SPIFFE principal)
/// from a DER-encoded X.509v3 leaf certificate. Fails closed with `Error::Unauthorized`.
pub fn extract_leaf_cert_identity(cert_der: &[u8]) -> Result<LeafCertIdentity> {
    let fingerprint = crate::tls::writer_id(cert_der);
    let parsed = parse_leaf_tbs(cert_der)?;
    let (role, node_id) = parsed.spiffe.ok_or(Error::Unauthorized)?;
    Ok(LeafCertIdentity {
        serial: parsed.serial,
        issuer_dn_der: parsed.issuer_dn_der,
        aki: parsed.aki,
        principal: PeerPrincipal {
            fingerprint,
            role,
            node_id,
        },
    })
}

/// Extract a required [`LeafCertIdentity`] from a PEM-encoded X.509v3 leaf certificate.
pub fn leaf_cert_identity(cert_pem: &[u8]) -> Result<LeafCertIdentity> {
    let cert = CertificateDer::from_pem_slice(cert_pem)
        .map_err(|_| Error::InvalidArgument("invalid peer certificate PEM".into()))?;
    extract_leaf_cert_identity(cert.as_ref())
}

/// Extract the DER-encoded Subject DN (`SEQUENCE`) from a PEM-encoded X.509 certificate.
pub fn cert_subject_dn_der(cert_pem: &[u8]) -> Result<Vec<u8>> {
    let cert = CertificateDer::from_pem_slice(cert_pem)
        .map_err(|_| Error::InvalidArgument("invalid certificate PEM".into()))?;
    extract_subject_dn_der(cert.as_ref())
}

/// Extract a required [`PeerPrincipal`] from a PEM-encoded X.509v3 leaf certificate.
pub fn peer_principal(cert_pem: &[u8]) -> Result<PeerPrincipal> {
    let cert = CertificateDer::from_pem_slice(cert_pem)
        .map_err(|_| Error::InvalidArgument("invalid peer certificate PEM".into()))?;
    extract_peer_principal(cert.as_ref())
}

/// Extract a required [`PeerPrincipal`] from the leaf certificate of a verified peer chain.
/// Fails closed with `Error::Unauthorized` when the chain is absent, empty, or lacks a valid
/// Gamja SPIFFE URI SAN.
pub fn peer_principal_from_chain(chain: Option<&[CertificateDer<'_>]>) -> Result<PeerPrincipal> {
    let leaf = chain
        .and_then(|chain| chain.first())
        .ok_or(Error::Unauthorized)?;
    extract_peer_principal(leaf.as_ref())
}

/// Extract `notAfter` UNIX timestamp (in seconds) from a DER-encoded X.509 certificate.
pub fn cert_not_after_unix_secs(cert_der: &[u8]) -> Result<u64> {
    let mut tbs = tbs_reader(cert_der)?;
    skip_version_and_serial(&mut tbs)?;
    // signature, issuer
    skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    let validity_body = skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    let mut val = SliceReader::new(validity_body).map_err(|_| Error::Unauthorized)?;
    // skip notBefore
    skip_tlv(&mut val, None)?;
    // read notAfter
    let hdr = Header::decode(&mut val).map_err(|_| Error::Unauthorized)?;
    let raw = val
        .read_slice(hdr.length())
        .map_err(|_| Error::Unauthorized)?;
    parse_asn1_time(hdr.tag(), raw)
}

/// Extract `notAfter` UNIX timestamp (in seconds) from a PEM-encoded X.509 certificate.
pub fn cert_expiry_secs(cert_pem: &[u8]) -> Result<u64> {
    let cert = CertificateDer::from_pem_slice(cert_pem)
        .map_err(|_| Error::InvalidArgument("invalid certificate PEM".into()))?;
    cert_not_after_unix_secs(cert.as_ref())
}

pub(crate) fn extract_subject_dn_der(cert_der: &[u8]) -> Result<Vec<u8>> {
    let mut tbs = tbs_reader(cert_der)?;
    skip_version_and_serial(&mut tbs)?;
    // signature, issuer, validity
    for _ in 0..3 {
        skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    }
    let subject_body = skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    Ok(der_seq(subject_body))
}

fn tbs_reader(cert_der: &[u8]) -> Result<SliceReader<'_>> {
    let mut reader = SliceReader::new(cert_der).map_err(|_| Error::Unauthorized)?;
    let cert_header = Header::decode(&mut reader).map_err(|_| Error::Unauthorized)?;
    if cert_header.tag() != Tag::Sequence {
        return Err(Error::Unauthorized);
    }
    let cert_body = reader
        .read_slice(cert_header.length())
        .map_err(|_| Error::Unauthorized)?;
    if !reader.is_finished() {
        return Err(Error::Unauthorized);
    }
    let mut cert_reader = SliceReader::new(cert_body).map_err(|_| Error::Unauthorized)?;
    let tbs_header = Header::decode(&mut cert_reader).map_err(|_| Error::Unauthorized)?;
    if tbs_header.tag() != Tag::Sequence {
        return Err(Error::Unauthorized);
    }
    let tbs_body = cert_reader
        .read_slice(tbs_header.length())
        .map_err(|_| Error::Unauthorized)?;
    SliceReader::new(tbs_body).map_err(|_| Error::Unauthorized)
}

fn read_version_and_serial(tbs: &mut SliceReader<'_>) -> Result<u64> {
    let first = Header::decode(tbs).map_err(|_| Error::Unauthorized)?;
    let serial_bytes = if first.tag()
        == (Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(0),
        }) {
        tbs.read_slice(first.length())
            .map_err(|_| Error::Unauthorized)?;
        skip_tlv(tbs, Some(Tag::Integer))?
    } else if first.tag() == Tag::Integer {
        tbs.read_slice(first.length())
            .map_err(|_| Error::Unauthorized)?
    } else {
        return Err(Error::Unauthorized);
    };
    parse_positive_u64_serial(serial_bytes)
}

fn parse_positive_u64_serial(raw: &[u8]) -> Result<u64> {
    if raw.is_empty() || (raw[0] & 0x80) != 0 {
        return Err(Error::Unauthorized);
    }
    if raw.len() > 1 && raw[0] == 0x00 && (raw[1] & 0x80) == 0 {
        return Err(Error::Unauthorized);
    }
    let unsigned = if raw.len() > 1 && raw[0] == 0x00 {
        &raw[1..]
    } else {
        raw
    };
    if unsigned.is_empty() || unsigned.len() > 8 {
        return Err(Error::Unauthorized);
    }
    let mut serial = 0u64;
    for &b in unsigned {
        serial = (serial << 8) | u64::from(b);
    }
    if serial == 0 {
        return Err(Error::Unauthorized);
    }
    Ok(serial)
}

fn skip_version_and_serial(tbs: &mut SliceReader<'_>) -> Result<()> {
    let _ = read_version_and_serial(tbs)?;
    Ok(())
}

struct ParsedLeafTbs {
    serial: u64,
    issuer_dn_der: Vec<u8>,
    aki: Option<[u8; 20]>,
    spiffe: Option<(PeerRole, String)>,
}

fn parse_leaf_tbs(cert_der: &[u8]) -> Result<ParsedLeafTbs> {
    let mut tbs = tbs_reader(cert_der)?;
    let serial = read_version_and_serial(&mut tbs)?;

    // signature (SEQUENCE), issuer (SEQUENCE), validity (SEQUENCE), subject (SEQUENCE),
    // subjectPublicKeyInfo (SEQUENCE)
    skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    let issuer_body = skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    let issuer_dn_der = der_seq(issuer_body);
    for _ in 0..3 {
        skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    }

    let mut spiffe: Option<(PeerRole, String)> = None;
    let mut aki: Option<[u8; 20]> = None;
    let mut saw_san_ext = false;
    let mut saw_aki_ext = false;
    while !tbs.is_finished() {
        let header = Header::decode(&mut tbs).map_err(|_| Error::Unauthorized)?;
        let body = tbs
            .read_slice(header.length())
            .map_err(|_| Error::Unauthorized)?;
        match header.tag() {
            Tag::ContextSpecific {
                constructed: false,
                number,
            } if number == TagNumber(1) || number == TagNumber(2) => {
                // issuerUniqueID [1] / subjectUniqueID [2]
            }
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(3),
            } => {
                // [3] EXPLICIT Extensions (SEQUENCE OF Extension)
                let mut ext_wrap = SliceReader::new(body).map_err(|_| Error::Unauthorized)?;
                let seq_hdr = Header::decode(&mut ext_wrap).map_err(|_| Error::Unauthorized)?;
                if seq_hdr.tag() != Tag::Sequence {
                    return Err(Error::Unauthorized);
                }
                let exts_body = ext_wrap
                    .read_slice(seq_hdr.length())
                    .map_err(|_| Error::Unauthorized)?;
                if !ext_wrap.is_finished() {
                    return Err(Error::Unauthorized);
                }
                parse_extensions(
                    exts_body,
                    &mut spiffe,
                    &mut aki,
                    &mut saw_san_ext,
                    &mut saw_aki_ext,
                )?;
            }
            _ => return Err(Error::Unauthorized),
        }
    }

    Ok(ParsedLeafTbs {
        serial,
        issuer_dn_der,
        aki,
        spiffe,
    })
}

fn skip_tlv<'a>(reader: &mut SliceReader<'a>, expected: Option<Tag>) -> Result<&'a [u8]> {
    let header = Header::decode(reader).map_err(|_| Error::Unauthorized)?;
    if let Some(tag) = expected
        && header.tag() != tag
    {
        return Err(Error::Unauthorized);
    }
    reader
        .read_slice(header.length())
        .map_err(|_| Error::Unauthorized)
}

fn parse_extensions(
    exts_body: &[u8],
    found_spiffe: &mut Option<(PeerRole, String)>,
    found_aki: &mut Option<[u8; 20]>,
    saw_san_ext: &mut bool,
    saw_aki_ext: &mut bool,
) -> Result<()> {
    let mut exts = SliceReader::new(exts_body).map_err(|_| Error::Unauthorized)?;
    while !exts.is_finished() {
        let ext_body = skip_tlv(&mut exts, Some(Tag::Sequence))?;
        let mut ext = SliceReader::new(ext_body).map_err(|_| Error::Unauthorized)?;
        let oid = ObjectIdentifier::decode(&mut ext).map_err(|_| Error::Unauthorized)?;

        // Optional critical BOOLEAN, followed by extnValue OCTET STRING.
        let mut next = Header::decode(&mut ext).map_err(|_| Error::Unauthorized)?;
        if next.tag() == Tag::Boolean {
            ext.read_slice(next.length())
                .map_err(|_| Error::Unauthorized)?;
            next = Header::decode(&mut ext).map_err(|_| Error::Unauthorized)?;
        }
        if next.tag() != Tag::OctetString {
            return Err(Error::Unauthorized);
        }
        let value = ext
            .read_slice(next.length())
            .map_err(|_| Error::Unauthorized)?;
        if !ext.is_finished() {
            return Err(Error::Unauthorized);
        }

        if oid == OID_SUBJECT_ALT_NAME {
            if *saw_san_ext {
                // RFC 5280 forbids duplicate SAN extensions; fail closed.
                return Err(Error::Unauthorized);
            }
            *saw_san_ext = true;
            parse_san_extension(value, found_spiffe)?;
        } else if oid == OID_AUTHORITY_KEY_IDENTIFIER {
            if *saw_aki_ext {
                return Err(Error::Unauthorized);
            }
            *saw_aki_ext = true;
            parse_aki_extension(value, found_aki)?;
        }
    }
    Ok(())
}

fn parse_aki_extension(aki_der: &[u8], found: &mut Option<[u8; 20]>) -> Result<()> {
    let mut reader = SliceReader::new(aki_der).map_err(|_| Error::Unauthorized)?;
    let seq_body = skip_tlv(&mut reader, Some(Tag::Sequence))?;
    if !reader.is_finished() {
        return Err(Error::Unauthorized);
    }
    let mut fields = SliceReader::new(seq_body).map_err(|_| Error::Unauthorized)?;
    while !fields.is_finished() {
        let header = Header::decode(&mut fields).map_err(|_| Error::Unauthorized)?;
        let value = fields
            .read_slice(header.length())
            .map_err(|_| Error::Unauthorized)?;
        if header.tag()
            == (Tag::ContextSpecific {
                constructed: false,
                number: TagNumber(0),
            })
        {
            if found.is_some() {
                return Err(Error::Unauthorized);
            }
            let key_id: [u8; 20] = value.try_into().map_err(|_| Error::Unauthorized)?;
            *found = Some(key_id);
        }
    }
    Ok(())
}

fn parse_san_extension(san_der: &[u8], found: &mut Option<(PeerRole, String)>) -> Result<()> {
    let mut reader = SliceReader::new(san_der).map_err(|_| Error::Unauthorized)?;
    let seq_body = skip_tlv(&mut reader, Some(Tag::Sequence))?;
    if !reader.is_finished() {
        return Err(Error::Unauthorized);
    }
    let mut names = SliceReader::new(seq_body).map_err(|_| Error::Unauthorized)?;
    while !names.is_finished() {
        let header = Header::decode(&mut names).map_err(|_| Error::Unauthorized)?;
        let value = names
            .read_slice(header.length())
            .map_err(|_| Error::Unauthorized)?;
        // GeneralName::uniformResourceIdentifier is [6] IMPLICIT IA5String (primitive).
        if header.tag()
            == (Tag::ContextSpecific {
                constructed: false,
                number: TagNumber(6),
            })
        {
            let uri = std::str::from_utf8(value).map_err(|_| Error::Unauthorized)?;
            if uri.starts_with("spiffe://") {
                let parsed = parse_spiffe_uri(uri)?;
                if found.is_some() {
                    // Reject ambiguous multiple SPIFFE identities.
                    return Err(Error::Unauthorized);
                }
                *found = Some(parsed);
            }
        }
    }
    Ok(())
}
