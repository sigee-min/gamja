use super::{Element, c14n::canonicalize_exc_c14n};
use base64::{Engine, engine::general_purpose::STANDARD};
use model::{
    Error, Result,
    binary::der::{read_any_der_tlv, read_der_tlv},
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Clone, Debug)]
pub(crate) enum PublicKeyAlgorithm {
    RsaSha256,
    EcdsaP256Sha256,
}

#[derive(Clone, Debug)]
pub(crate) struct CertPublicKey {
    pub alg: PublicKeyAlgorithm,
    pub key_bytes: Vec<u8>,
}

/// Extract public key bytes (`RSAPublicKey` DER or uncompressed P-256 point) from X.509 PEM cert.
pub(crate) fn parse_x509_pem(pem: &str) -> Result<CertPublicKey> {
    let start_marker = "-----BEGIN CERTIFICATE-----";
    let end_marker = "-----END CERTIFICATE-----";
    let start = pem.find(start_marker).ok_or(Error::InvalidArgument(
        "missing PEM certificate header".into(),
    ))?;
    let body_start = start + start_marker.len();
    let end = pem[body_start..]
        .find(end_marker)
        .ok_or(Error::InvalidArgument(
            "missing PEM certificate footer".into(),
        ))?;
    let b64: String = pem[body_start..body_start + end]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if b64.is_empty() || b64.len() > 32 * 1024 {
        return Err(Error::InvalidArgument(
            "invalid PEM certificate size".into(),
        ));
    }
    let der = STANDARD
        .decode(b64)
        .map_err(|_| Error::InvalidArgument("invalid base64 certificate".into()))?;
    let spki_body = certificate_spki(&der)?;
    let (spki_rest, alg_body) = read_der_tlv(spki_body, 0x30)?;
    let (params, oid_bytes) = read_der_tlv(alg_body, 0x06)?;
    let (trailing, bit_string) = read_der_tlv(spki_rest, 0x03)?;
    if !trailing.is_empty() || bit_string.len() < 2 || bit_string[0] != 0 {
        return Err(Error::InvalidArgument("invalid SPKI bit string".into()));
    }
    let key_bytes = bit_string[1..].to_vec();
    // OID 1.2.840.113549.1.1.1 (rsaEncryption)
    const RSA_OID: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
    // OID 1.2.840.10045.2.1 (ecPublicKey)
    const EC_OID: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    let alg = if oid_bytes == RSA_OID {
        PublicKeyAlgorithm::RsaSha256
    } else if oid_bytes == EC_OID {
        // prime256v1 (1.2.840.10045.3.1.7), uncompressed SEC1 point.
        const P256_OID: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
        let (extra, curve) = read_der_tlv(params, 0x06)?;
        if !extra.is_empty() || curve != P256_OID || key_bytes.len() != 65 || key_bytes[0] != 0x04 {
            return Err(Error::InvalidArgument(
                "expected an uncompressed P-256 SAML signing key".into(),
            ));
        }
        PublicKeyAlgorithm::EcdsaP256Sha256
    } else {
        return Err(Error::InvalidArgument(
            "unsupported SAML certificate key algorithm (use RSA or P-256)".into(),
        ));
    };
    Ok(CertPublicKey { alg, key_bytes })
}

/// Check certificate framing without changing trust in the configured pin.
fn certificate_spki(der: &[u8]) -> Result<&[u8]> {
    let (trailing, cert) = read_der_tlv(der, 0x30)?;
    let (fields, tbs) = read_der_tlv(cert, 0x30)?;
    let (fields, algorithm) = read_der_tlv(fields, 0x30)?;
    let (params, oid) = read_der_tlv(algorithm, 0x06)?;
    let (extra, signature) = read_der_tlv(fields, 0x03)?;
    if !trailing.is_empty()
        || !extra.is_empty()
        || oid.is_empty()
        || (!params.is_empty() && !read_any_der_tlv(params)?.0.is_empty())
        || signature.len() < 2
        || signature[0] != 0
    {
        return Err(Error::InvalidArgument(
            "invalid X.509 certificate structure".into(),
        ));
    }

    let mut rest = tbs;
    if rest.first() == Some(&0xA0) {
        rest = read_der_tlv(rest, 0xA0)?.0;
    }
    let (fields, _) = read_der_tlv(rest, 0x02)?; // serialNumber
    let (mut fields, tbs_algorithm) = read_der_tlv(fields, 0x30)?;
    if algorithm != tbs_algorithm {
        return Err(Error::InvalidArgument(
            "inconsistent X.509 signature algorithm".into(),
        ));
    }
    for _ in 0..3 {
        // issuer, validity, subject
        fields = read_der_tlv(fields, 0x30)?.0;
    }
    let (_, spki) = read_der_tlv(fields, 0x30)?;
    Ok(spki)
}

struct SignatureNodes<'a> {
    signature: &'a Element,
    signed_info: &'a Element,
    reference: &'a Element,
    sig_method: &'a str,
}

/// Verify enveloped XMLDSig signature on either an Assertion or an enclosing Response.
pub(crate) fn verify_signed_element(target: &Element, cert_key: &CertPublicKey) -> Result<()> {
    let nodes = locate_signature_nodes(target)?;
    verify_reference_digest(target, nodes.reference)?;
    verify_signature_value(
        nodes.signature,
        nodes.signed_info,
        nodes.sig_method,
        cert_key,
    )
}

fn locate_signature_nodes(target: &Element) -> Result<SignatureNodes<'_>> {
    if target.local == "Signature" || target.count_descendants_local("Signature") != 1 {
        return Err(Error::Unauthorized);
    }
    let signature = target.find_local("Signature").ok_or(Error::Unauthorized)?;
    if signature.count_descendants_local("SignedInfo") != 1 {
        return Err(Error::Unauthorized);
    }
    let signed_info = signature
        .find_local("SignedInfo")
        .ok_or(Error::Unauthorized)?;
    if signed_info.count_children_local("SignatureMethod") != 1 {
        return Err(Error::Unauthorized);
    }
    let sig_method = signed_info
        .find_local("SignatureMethod")
        .and_then(|el| el.attr("Algorithm"))
        .ok_or(Error::Unauthorized)?;
    if signed_info.count_descendants_local("Reference") != 1 {
        return Err(Error::Unauthorized);
    }
    let reference = signed_info
        .find_local("Reference")
        .ok_or(Error::Unauthorized)?;
    let uri = reference.attr("URI").ok_or(Error::Unauthorized)?;
    let target_id = target.attr("ID").ok_or(Error::Unauthorized)?;
    if target_id.is_empty() || uri != format!("#{target_id}") {
        return Err(Error::Unauthorized);
    }
    Ok(SignatureNodes {
        signature,
        signed_info,
        reference,
        sig_method,
    })
}

fn verify_reference_digest(target: &Element, reference: &Element) -> Result<()> {
    let mut inclusive_prefixes = BTreeSet::new();
    let mut enveloped_ok = false;
    if let Some(transforms) = reference.find_local("Transforms") {
        for t in transforms.children_elements() {
            if t.local == "Transform" {
                let alg = t.attr("Algorithm").unwrap_or("");
                if alg == "http://www.w3.org/2000/09/xmldsig#enveloped-signature" {
                    enveloped_ok = true;
                } else if alg == "http://www.w3.org/2001/10/xml-exc-c14n#" {
                    collect_inclusive_prefixes(t, &mut inclusive_prefixes);
                }
            }
        }
    }
    if !enveloped_ok {
        return Err(Error::Unauthorized);
    }

    if reference.count_children_local("DigestMethod") != 1
        || reference.count_children_local("DigestValue") != 1
    {
        return Err(Error::Unauthorized);
    }
    let digest_alg = reference
        .find_local("DigestMethod")
        .and_then(|el| el.attr("Algorithm"))
        .ok_or(Error::Unauthorized)?;
    if digest_alg != "http://www.w3.org/2001/04/xmlenc#sha256" {
        return Err(Error::Unauthorized);
    }
    let digest_el = reference
        .find_local("DigestValue")
        .ok_or(Error::Unauthorized)?;
    let expected_digest = decode_xml_base64(digest_el)?;

    let c14n_target = canonicalize_exc_c14n(target, true, &inclusive_prefixes);
    let actual_digest = Sha256::digest(c14n_target.as_bytes());
    if expected_digest.len() != actual_digest.len()
        || !model::crypto::ct_eq(&expected_digest, actual_digest.as_slice())
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

fn verify_signature_value(
    signature: &Element,
    signed_info: &Element,
    sig_method: &str,
    cert_key: &CertPublicKey,
) -> Result<()> {
    let mut si_prefixes = BTreeSet::new();
    if let Some(c14n) = signed_info.find_local("CanonicalizationMethod") {
        collect_inclusive_prefixes(c14n, &mut si_prefixes);
    }
    let c14n_signed_info = canonicalize_exc_c14n(signed_info, false, &si_prefixes);

    if signature.count_children_local("SignatureValue") != 1 {
        return Err(Error::Unauthorized);
    }
    let sig_el = signature
        .find_local("SignatureValue")
        .ok_or(Error::Unauthorized)?;
    let sig_bytes = decode_xml_base64(sig_el)?;

    let verifier_alg: &dyn ring::signature::VerificationAlgorithm =
        match (&cert_key.alg, sig_method) {
            (
                PublicKeyAlgorithm::RsaSha256,
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            ) => &ring::signature::RSA_PKCS1_2048_8192_SHA256,
            // XMLDSig encodes P-256 r and s as two 32-byte big-endian integers.
            (
                PublicKeyAlgorithm::EcdsaP256Sha256,
                "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
            ) if sig_bytes.len() == 64 => &ring::signature::ECDSA_P256_SHA256_FIXED,
            _ => return Err(Error::Unauthorized),
        };
    let pub_key = ring::signature::UnparsedPublicKey::new(verifier_alg, &cert_key.key_bytes);
    pub_key
        .verify(c14n_signed_info.as_bytes(), &sig_bytes)
        .map_err(|_| Error::Unauthorized)
}

fn collect_inclusive_prefixes(el: &Element, out: &mut BTreeSet<String>) {
    if let Some(inc) = el.find_local("InclusiveNamespaces")
        && let Some(list) = inc.attr("PrefixList")
    {
        for p in list.split_whitespace() {
            out.insert(if p == "#default" {
                String::new()
            } else {
                p.to_owned()
            });
        }
    }
}

fn decode_xml_base64(el: &Element) -> Result<Vec<u8>> {
    let b64: String = el
        .text()
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    STANDARD.decode(b64).map_err(|_| Error::Unauthorized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::saml::xml::parse_xml;

    #[test]
    fn x509_rejects_non_canonical_der_length() {
        // Self-signed P-256 certificate used only to exercise key extraction.
        let canonical = STANDARD
            .decode(concat!(
                "MIIBdTCCARqgAwIBAgIUXf7Z2krn0CeKKVnPq28gfuAqlfEwCgYIKoZIzj0EAwIw",
                "IDEeMBwGA1UEAwwVZ2FtamEtZGVyLWxlbmd0aC10ZXN0MB4XDTI2MTIxMDEwMTkw",
                "OFoXDTI3MTIxMDEwMTkwOFowIDEeMBwGA1UEAwwVZ2FtamEtZGVyLWxlbmd0aC10",
                "ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEFR4/nfk+dBzp1b4i/4tAky5g",
                "2BNj2Fr5kB3RmCmSqZZL9uuAuzSIE8xiDT44yHUhL9UFplFNw1e8MJXowEyqXKMy",
                "MDAwHQYDVR0OBBYEFNkPe038RvltFLrG7s7z1Fb7O8mmMA8GA1UdEwEB/wQFMAMB",
                "Af8wCgYIKoZIzj0EAwIDSQAwRgIhAOEPg2xmU+mln0e5rmf6Uah9fEYxuoKmiKGE",
                "KgkMUQ3KAiEAzfdA9CUHJG20bKavQJlg9w90W6SKS64MXg9Y/6g4C4w=",
            ))
            .unwrap();
        let to_pem = |der: &[u8]| {
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
                STANDARD.encode(der)
            )
        };
        assert!(parse_x509_pem(&to_pem(&canonical)).is_ok());

        // Add one redundant octet to the outer SEQUENCE length.
        assert_eq!(canonical[..2], [0x30, 0x82]);
        let mut non_canonical = canonical;
        non_canonical[1] = 0x83;
        non_canonical.insert(2, 0);
        assert!(matches!(
            parse_x509_pem(&to_pem(&non_canonical)),
            Err(Error::InvalidArgument(message)) if message == "non-canonical DER length"
        ));
    }

    // Node.js crypto.sign with SHA-256 and ieee-p1363 over the canonical SignedInfo below.
    // The first byte pads r to 32 bytes. DER encodes the same pair without that padding.
    const FIXED_SIGNATURE: &str =
        "ADP5ITay8OYGIL0W9jteseTvb2T6myIfdcr5oVy36C5bV4oQK2gW962Q5j0zEVgCQ19E8YyYv2++wL/z3ZLgfg==";
    const DER_SIGNATURE: &str = "MEMCHzP5ITay8OYGIL0W9jteseTvb2T6myIfdcr5oVy36C4CIFtXihAraBb3rZDmPTMRWAJDX0TxjJi/b77Av/PdkuB+";

    fn fixture_key() -> CertPublicKey {
        CertPublicKey {
            alg: PublicKeyAlgorithm::EcdsaP256Sha256,
            key_bytes: STANDARD.decode("BKrhTbsfIYYiED8uzrVm5uCRkdRKzZgFYPNo9//+yk81cLxHu9WVb1vhzMgo9d4WEfTeHwC2kxxpWhgPzoriyWA=").unwrap(),
        }
    }

    fn assertion_parts() -> (String, String) {
        let signed_info = String::from(
            "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod>\
<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256\"></ds:SignatureMethod>\
<ds:Reference URI=\"#_a1\">\
<ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform></ds:Transforms>\
<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>\
<ds:DigestValue>2MdaYQxRur/tf532pVyQX3QkGDPyPFD9Mdh50LBDxJM=</ds:DigestValue>\
</ds:Reference></ds:SignedInfo>",
        );
        let signature_xml = format!(
            "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{signed_info}<ds:SignatureValue>{FIXED_SIGNATURE}</ds:SignatureValue></ds:Signature>"
        );
        (signed_info, signature_xml)
    }

    fn signed_assertion() -> String {
        let (_, signature_xml) = assertion_parts();
        format!(
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a1\"><saml:Issuer>https://idp.example</saml:Issuer>{signature_xml}<saml:Subject><saml:NameID>orion-42</saml:NameID></saml:Subject></saml:Assertion>"
        )
    }

    #[test]
    fn ecdsa_requires_fixed_width_xmlsig_signature() {
        let key = fixture_key();
        let xml = signed_assertion();
        let fixed = STANDARD.decode(FIXED_SIGNATURE).unwrap();
        assert_eq!(fixed.len(), 64);
        assert_eq!(fixed[0], 0);
        verify_signed_element(&parse_xml(&xml).unwrap(), &key).unwrap();

        let mut tampered = fixed.clone();
        tampered[63] ^= 1;
        for invalid in [
            DER_SIGNATURE.to_owned(),
            STANDARD.encode(&fixed[1..]),
            STANDARD.encode([&[0], fixed.as_slice()].concat()),
            STANDARD.encode(tampered),
        ] {
            let assertion = parse_xml(&xml.replace(FIXED_SIGNATURE, &invalid)).unwrap();
            assert!(matches!(
                verify_signed_element(&assertion, &key),
                Err(Error::Unauthorized)
            ));
        }
    }

    #[test]
    fn ecdsa_rejects_changed_content_and_unsupported_methods() {
        let key = fixture_key();
        let xml = signed_assertion();
        for invalid in [
            xml.replace("orion-42", "other"),
            xml.replace("ecdsa-sha256", "rsa-sha256"),
            xml.replace("ecdsa-sha256", "ecdsa-sha1"),
            xml.replace("xml-exc-c14n#", "unsupported#"),
        ] {
            assert!(matches!(
                verify_signed_element(&parse_xml(&invalid).unwrap(), &key),
                Err(Error::Unauthorized)
            ));
        }
    }

    #[test]
    fn verify_signed_element_enforces_exact_single_signature_signed_info_and_reference() {
        let cert_key = fixture_key();
        let (signed_info, signature_xml) = assertion_parts();

        // Missing signature.
        let no_sig = parse_xml("<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a1\"><saml:Issuer>https://idp.example</saml:Issuer></saml:Assertion>").unwrap();
        assert!(matches!(
            verify_signed_element(&no_sig, &cert_key),
            Err(Error::Unauthorized)
        ));

        // Duplicate direct Signature on target.
        let two_direct_sigs = parse_xml(&format!(
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a1\"><saml:Issuer>https://idp.example</saml:Issuer>{signature_xml}{signature_xml}<saml:Subject><saml:NameID>orion-42</saml:NameID></saml:Subject></saml:Assertion>"
        ))
        .unwrap();
        assert!(matches!(
            verify_signed_element(&two_direct_sigs, &cert_key),
            Err(Error::Unauthorized)
        ));

        // Nested Signature inside child alongside valid direct Signature.
        let nested_extra_sig = parse_xml(&format!(
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a1\"><saml:Issuer>https://idp.example</saml:Issuer>{signature_xml}<saml:Subject>{signature_xml}<saml:NameID>orion-42</saml:NameID></saml:Subject></saml:Assertion>"
        ))
        .unwrap();
        assert!(matches!(
            verify_signed_element(&nested_extra_sig, &cert_key),
            Err(Error::Unauthorized)
        ));

        // Single Signature that is NOT a direct child of target.
        let non_direct_sig = parse_xml(&format!(
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a1\"><saml:Issuer>https://idp.example</saml:Issuer><saml:Subject>{signature_xml}<saml:NameID>orion-42</saml:NameID></saml:Subject></saml:Assertion>"
        ))
        .unwrap();
        assert!(matches!(
            verify_signed_element(&non_direct_sig, &cert_key),
            Err(Error::Unauthorized)
        ));

        // Two SignedInfo elements inside Signature.
        let two_signed_info = parse_xml(&format!(
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a1\"><saml:Issuer>https://idp.example</saml:Issuer><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{signed_info}{signed_info}<ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature><saml:Subject><saml:NameID>orion-42</saml:NameID></saml:Subject></saml:Assertion>"
        ))
        .unwrap();
        assert!(matches!(
            verify_signed_element(&two_signed_info, &cert_key),
            Err(Error::Unauthorized)
        ));

        // Two Reference elements inside SignedInfo.
        let double_ref_si = signed_info.replacen(
            "</ds:SignedInfo>",
            "<ds:Reference URI=\"#_other\"></ds:Reference></ds:SignedInfo>",
            1,
        );
        let two_refs = parse_xml(&format!(
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a1\"><saml:Issuer>https://idp.example</saml:Issuer><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{double_ref_si}<ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature><saml:Subject><saml:NameID>orion-42</saml:NameID></saml:Subject></saml:Assertion>"
        ))
        .unwrap();
        assert!(matches!(
            verify_signed_element(&two_refs, &cert_key),
            Err(Error::Unauthorized)
        ));
    }
}
