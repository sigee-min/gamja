//! SAML 2.0 Response decoding, request correlation, and XML-DSig verification.

use super::{SamlConfig, xml};
use crate::Authority;
use base64::{Engine, engine::general_purpose::STANDARD};
use model::{Error, Result};

impl Authority {
    /// The response must answer `request_id` successfully and be addressed here.
    pub(super) fn check_saml_response(
        &self,
        response_el: &xml::Element,
        request_id: &str,
    ) -> Result<()> {
        if response_el.attr("InResponseTo") != Some(request_id) {
            return Err(Error::Unauthorized);
        }
        if let Some(dest) = response_el.attr("Destination")
            && dest != self.saml_acs_url()?.as_str()
        {
            return Err(Error::Unauthorized);
        }
        let status_code = response_el
            .find_local("Status")
            .and_then(|s| s.find_local("StatusCode"))
            .and_then(|sc| sc.attr("Value"))
            .ok_or(Error::Unauthorized)?;
        if status_code != "urn:oasis:names:tc:SAML:2.0:status:Success" {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}

pub(super) fn decode_saml_response(saml_response_b64: &str) -> Result<xml::Element> {
    if saml_response_b64.is_empty() || saml_response_b64.len() > 64 * 1024 {
        return Err(Error::Unauthorized);
    }
    let cleaned_b64: String = saml_response_b64
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let raw_xml = STANDARD
        .decode(cleaned_b64)
        .map_err(|_| Error::Unauthorized)?;
    let xml_str = std::str::from_utf8(&raw_xml).map_err(|_| Error::Unauthorized)?;
    let response_el = xml::parse_xml(xml_str)?;
    if response_el.local != "Response" {
        return Err(Error::Unauthorized);
    }
    Ok(response_el)
}

pub(super) fn verify_saml_signature_and_issuer<'a>(
    config: &SamlConfig,
    response_el: &'a xml::Element,
) -> Result<(&'a xml::Element, String)> {
    let cert_key = xml::parse_x509_pem(&config.idp_certificate_pem)?;
    if response_el.count_descendants_local("Assertion") != 1 {
        return Err(Error::Unauthorized);
    }
    let assertion = response_el
        .find_local("Assertion")
        .ok_or(Error::Unauthorized)?;
    let assertion_sigs = assertion.count_children_local("Signature");
    let response_sigs = response_el.count_children_local("Signature");
    if assertion_sigs > 1
        || response_sigs > 1
        || response_el.count_descendants_local("Signature") != assertion_sigs + response_sigs
    {
        return Err(Error::Unauthorized);
    }
    let (assertion_signed, response_signed) = if assertion_sigs == 1 {
        xml::verify_signed_element(assertion, &cert_key)?;
        (true, false)
    } else if response_sigs == 1 {
        xml::verify_signed_element(response_el, &cert_key)?;
        (false, true)
    } else {
        return Err(Error::Unauthorized);
    };
    let issuer = match (assertion_signed, response_signed) {
        (true, false) => assertion.find_local("Issuer"),
        (_, true) => assertion
            .find_local("Issuer")
            .or_else(|| response_el.find_local("Issuer")),
        (false, false) => return Err(Error::Unauthorized),
    }
    .map(|el| el.text().trim().to_owned())
    .unwrap_or_default();
    if issuer != config.core.entity_id {
        return Err(Error::Unauthorized);
    }
    Ok((assertion, issuer))
}
