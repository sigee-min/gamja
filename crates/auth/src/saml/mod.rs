//! SAML 2.0 Service Provider: SP metadata, AuthnRequest SSO redirect, and signed Assertion ACS.

mod assertion;
mod verify;
pub(crate) mod xml;

use crate::{
    Authority, LoginStart,
    session::{Pending, Principal},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use model::{Error, Result};
use serde::{Deserialize, Deserializer, Serialize};
use std::{cell::Cell, io::Write};

/// Outbound AuthnRequest binding. Responses still use HTTP-POST at the ACS.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SamlRequestBinding {
    #[default]
    #[serde(rename = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect")]
    HttpRedirect,
}

impl SamlRequestBinding {
    pub(crate) fn from_metadata(uri: &str) -> Option<Self> {
        Self::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(uri))
            .ok()
    }

    fn encode(self, mut endpoint: url::Url, xml: &str, state: &str) -> Result<String> {
        match self {
            Self::HttpRedirect => {
                let mut encoder =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
                encoder.write_all(xml.as_bytes())?;
                let request = STANDARD.encode(encoder.finish()?);
                endpoint
                    .query_pairs_mut()
                    .append_pair("SAMLRequest", &request)
                    .append_pair("RelayState", state);
                Ok(endpoint.into())
            }
        }
    }
}

/// Shared SAML 2.0 IdP endpoint, attribute-mapping, and display metadata composed by both
/// [`SamlConfig`] and [`crate::SamlFileSettings`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SamlCore {
    pub entity_id: String,
    pub sso_url: String,
    #[serde(default)]
    pub request_binding: SamlRequestBinding,
    #[serde(default)]
    pub sp_entity_id: Option<String>,
    #[serde(default = "default_groups_attr", deserialize_with = "de_groups_attr")]
    pub groups_attribute: String,
    #[serde(default = "default_roles_attr", deserialize_with = "de_roles_attr")]
    pub roles_attribute: String,
    #[serde(default = "default_email_attr", deserialize_with = "de_email_attr")]
    pub email_attribute: String,
    #[serde(default = "default_name_attr", deserialize_with = "de_name_attr")]
    pub name_attribute: String,
    #[serde(default)]
    pub label: Option<String>,
}

impl SamlCore {
    /// Construct a [`SamlCore`] with canonical default attribute names.
    pub fn new(entity_id: impl Into<String>, sso_url: impl Into<String>) -> Self {
        Self::with_binding(
            entity_id.into(),
            sso_url.into(),
            SamlRequestBinding::default(),
        )
    }

    pub(crate) fn with_binding(
        entity_id: String,
        sso_url: String,
        request_binding: SamlRequestBinding,
    ) -> Self {
        Self {
            entity_id,
            request_binding,
            sso_url,
            sp_entity_id: None,
            groups_attribute: default_groups_attr(),
            roles_attribute: default_roles_attr(),
            email_attribute: default_email_attr(),
            name_attribute: default_name_attr(),
            label: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "SamlConfigWire")]
pub struct SamlConfig {
    #[serde(flatten)]
    pub core: SamlCore,
    pub idp_certificate_pem: String,
    #[serde(default = "default_skew")]
    pub clock_skew_secs: u64,
}

#[derive(Deserialize)]
struct SamlConfigWire {
    #[serde(flatten)]
    core: SamlCore,
    idp_certificate_pem: String,
    #[serde(default = "default_skew")]
    clock_skew_secs: u64,
    #[serde(flatten)]
    _deny_unknown: contracts::validation::RejectUnknownFields,
}

impl From<SamlConfigWire> for SamlConfig {
    fn from(w: SamlConfigWire) -> Self {
        Self {
            core: w.core,
            idp_certificate_pem: w.idp_certificate_pem,
            clock_skew_secs: w.clock_skew_secs,
        }
    }
}

fn default_groups_attr() -> String {
    "groups".into()
}
fn default_roles_attr() -> String {
    "roles".into()
}
fn default_email_attr() -> String {
    "email".into()
}
fn default_name_attr() -> String {
    "displayName".into()
}
fn de_or_default<'de, D: Deserializer<'de>>(
    d: D,
    fallback: fn() -> String,
) -> std::result::Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_else(fallback))
}
fn de_groups_attr<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    de_or_default(d, default_groups_attr)
}
fn de_roles_attr<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    de_or_default(d, default_roles_attr)
}
fn de_email_attr<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    de_or_default(d, default_email_attr)
}
fn de_name_attr<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    de_or_default(d, default_name_attr)
}
const fn default_skew() -> u64 {
    60
}

impl SamlConfig {
    pub fn validate(&self, allow_http: bool) -> Result<()> {
        // URL parsing otherwise repairs malformed locations such as https:host.
        let malformed = Cell::new(false);
        let sso = url::Url::options()
            .syntax_violation_callback(Some(&|_| malformed.set(true)))
            .parse(&self.core.sso_url)
            .map_err(|e| Error::invalid_input("invalid SAML sso_url", e))?;
        if malformed.get()
            || sso.fragment().is_some()
            || sso.query_pairs().any(|(key, _)| {
                matches!(
                    key.as_ref(),
                    "SAMLRequest"
                        | "SAMLResponse"
                        | "RelayState"
                        | "SigAlg"
                        | "Signature"
                        | "SAMLEncoding"
                )
            })
        {
            return Err(Error::InvalidArgument(
                "invalid SAML sso_url or reserved binding parameter".into(),
            ));
        }
        if self.core.entity_id.is_empty()
            || self.core.entity_id.len() > 2048
            || self.core.sso_url.len() > 2048
            || !crate::secure_url(&sso, allow_http)
            || self
                .core
                .sp_entity_id
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.len() > 2048)
            || self.clock_skew_secs > 300
            || self
                .core
                .label
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.len() > 64 || v.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument(
                "invalid SAML configuration limits".into(),
            ));
        }
        xml::parse_x509_pem(&self.idp_certificate_pem)?;
        Ok(())
    }

    pub fn resolved_sp_entity_id(&self, public_origin: &url::Url) -> String {
        self.core.sp_entity_id.clone().unwrap_or_else(|| {
            public_origin.join("auth/saml/metadata").map_or_else(
                |_| {
                    format!(
                        "{}/auth/saml/metadata",
                        public_origin.as_str().trim_end_matches('/')
                    )
                },
                Into::into,
            )
        })
    }
}

impl Authority {
    pub(super) fn saml_acs_url(&self) -> Result<url::Url> {
        self.config
            .network
            .public_origin
            .join("auth/saml/acs")
            .map_err(|_| Error::Unauthorized)
    }

    pub fn saml_metadata(&self) -> Result<String> {
        let sp_id = self.with_external_auth(|ext| {
            let config = ext.saml.as_ref().ok_or(Error::NotFound)?;
            Ok::<_, Error>(config.resolved_sp_entity_id(&self.config.network.public_origin))
        })?;
        let acs = self.saml_acs_url()?;
        Ok(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"{}\">\
<md:SPSSODescriptor AuthnRequestsSigned=\"false\" WantAssertionsSigned=\"true\" protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">\
<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</md:NameIDFormat>\
<md:AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"{}\" index=\"0\" isDefault=\"true\"/>\
</md:SPSSODescriptor>\
</md:EntityDescriptor>",
            xml::escape_xml_attr(&sp_id),
            xml::escape_xml_attr(acs.as_str())
        ))
    }

    /// The provider, relying party and callback address a SAML sign-in is bound to.
    fn saml_binding(&self, config: &SamlConfig) -> Result<[String; 4]> {
        Ok([
            config.core.entity_id.clone(),
            config.core.sso_url.clone(),
            config.resolved_sp_entity_id(&self.config.network.public_origin),
            self.saml_acs_url()?.into(),
        ])
    }

    fn open_saml_pending(&self, config: &SamlConfig, cookie: &str) -> Result<Pending> {
        self.open_pending("saml-pending", &self.saml_binding(config)?, cookie)
    }

    pub async fn saml_start(&self) -> Result<LoginStart> {
        let _permit = self.enter()?;
        let ext = self.active_external_auth();
        let config = ext.saml.as_ref().ok_or(Error::Unauthorized)?;
        let pending = self.begin_pending("saml-pending", &self.saml_binding(config)?)?;
        let state = self.derive("saml-state", &pending);
        let request_id = format!("_{state}");
        let issue_instant = crate::http::iso8601(crate::now()?);
        let sp_id = config.resolved_sp_entity_id(&self.config.network.public_origin);
        let acs = self.saml_acs_url()?;
        let authn_request = format!(
            "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" \
ID=\"{}\" Version=\"2.0\" IssueInstant=\"{}\" Destination=\"{}\" \
ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" \
AssertionConsumerServiceURL=\"{}\">\
<saml:Issuer>{}</saml:Issuer>\
</samlp:AuthnRequest>",
            xml::escape_xml_attr(&request_id),
            xml::escape_xml_attr(&issue_instant),
            xml::escape_xml_attr(&config.core.sso_url),
            xml::escape_xml_attr(acs.as_str()),
            xml::escape_xml_text(&sp_id),
        );
        let endpoint = url::Url::parse(&config.core.sso_url).map_err(|_| Error::Unauthorized)?;
        let authorization_url =
            config
                .core
                .request_binding
                .encode(endpoint, &authn_request, &state)?;
        Ok(LoginStart {
            authorization_url,
            pending_cookie: pending.cookie,
        })
    }

    pub async fn saml_acs(
        &self,
        saml_response_b64: &str,
        relay_state: Option<&str>,
        pending_cookie: &str,
    ) -> Result<crate::ConsoleSession> {
        let _permit = self.enter()?;
        let ext = self.active_external_auth();
        let config = ext.saml.as_ref().ok_or(Error::Unauthorized)?;
        // The cookie is checked before the response is read, so anything else costs one HMAC.
        let pending = self.open_saml_pending(config, pending_cookie)?;
        let state = self.derive("saml-state", &pending);
        if relay_state.is_some_and(|relay| !relay.is_empty() && relay != state) {
            return Err(Error::Unauthorized);
        }
        self.refuse_completed(&state).await?;
        let identity = {
            let _slot = Self::try_acquire_slot(&self.saml_verify_slots, "SAML verification busy")?;
            let request_id = format!("_{state}");
            let response_el = verify::decode_saml_response(saml_response_b64)?;
            self.check_saml_response(&response_el, &request_id)?;
            let (assertion, issuer) =
                verify::verify_saml_signature_and_issuer(config, &response_el)?;
            let subject =
                self.validate_saml_conditions_and_subject(config, assertion, &request_id)?;
            self.build_saml_identity(config, assertion, issuer, subject)?
        };
        let role = self
            .resolve_role_for_external_identity(
                &identity,
                contracts::iam_actions::sts::ASSUME_ROLE_WITH_WEB_IDENTITY,
            )
            .await?
            .ok_or(Error::Unauthorized)?;
        // Verification took time: the cookie must still be fresh and for the current settings.
        let ext = self.active_external_auth();
        let config = ext.saml.as_ref().ok_or(Error::Unauthorized)?;
        let pending = self.open_saml_pending(config, pending_cookie)?;
        self.complete_pending(&pending, &state).await?;
        self.create_session(Principal::External {
            identity: Box::new(identity),
            role_arn: role.arn(),
        })
        .await
    }
}
