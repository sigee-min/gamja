//! Live reloadable external authentication state (OIDC / SAML 2.0 / SCIM 2.0) on `Authority`.

use crate::{
    Authority,
    cas::{CasStep, DEFAULT_CAS_RETRIES, cas_mutate},
    identity::IdentityProvider,
    oidc::{OidcConfig, algorithm_name},
    revocation::{LocalInvalidation, VerificationFreshness, append_epoch_bump},
    saml::{SamlConfig, SamlCore, xml},
    scim::ScimConfig,
    table_store::{AuthRecordMutation, AuthTable, RecordCondition},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::{authz::MAX_PRINCIPAL_TAGS, events::mask_secret, ops::OidcDiscoveryTestResp};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, atomic::Ordering};

const REGISTERED_KEY: &str = "auth/registered_providers";

/// What the committed configuration registers for interactive sign-in: a projection bound to the
/// revision it was taken from, read by every verifier.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registered {
    revision: u64,
    /// A registration was withdrawn for a change whose commit is not registered yet.
    withdrawn: bool,
    oidc: Slot,
    saml: Slot,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Slot {
    issuer: Option<String>,
    scope: Option<String>,
    /// Stored and not compared yet.
    generation: u64,
}

impl Slot {
    /// A different registration where one already stands.
    fn replaces(&self, stored: &Self) -> bool {
        self.issuer.is_some() && stored.issuer.is_some() && self != stored
    }
}

impl Registered {
    fn from_state(revision: u64, state: &ExternalAuthState) -> Self {
        let slot = |issuer: Option<&String>, scope: Option<&String>| Slot {
            issuer: issuer.cloned(),
            scope: scope.cloned(),
            generation: 0,
        };
        let (oidc, saml) = (state.oidc.as_ref(), state.saml.as_ref());
        Self {
            revision,
            withdrawn: false,
            oidc: slot(oidc.map(|o| &o.issuer), oidc.map(|o| &o.client_id)),
            saml: slot(
                saml.map(|s| &s.core.entity_id),
                saml.and_then(|s| s.core.sp_entity_id.as_ref()),
            ),
        }
    }

    pub(crate) fn registers(&self, provider: IdentityProvider, issuer: &str) -> bool {
        let slot = match provider {
            IdentityProvider::Oidc => &self.oidc,
            IdentityProvider::Saml => &self.saml,
            IdentityProvider::Scim | IdentityProvider::Local => return false,
        };
        slot.issuer.as_deref() == Some(issuer)
    }
}

fn load_registered(records: &AuthTable) -> Result<Option<(Registered, Vec<u8>)>> {
    records
        .load(REGISTERED_KEY)?
        .map(|raw| {
            serde_json::from_slice(&raw)
                .map(|registered| (registered, raw))
                .map_err(|_| Error::Corruption("corrupt provider registration record".into()))
        })
        .transpose()
}

/// Maximum number of arbitrary JWT claims captured into `Principal.claims` (`${gamja:claim/<name>}`).
pub const MAX_CLAIM_CAPTURE: usize = 16;

/// Snapshot of live external authentication providers held by [`Authority`].
#[derive(Clone, Default)]
pub struct ExternalAuthState {
    pub oidc: Option<OidcConfig>,
    pub saml: Option<SamlConfig>,
    pub scim: ScimConfig,
}

/// Exhaustively projected, secret-redacted view of [`OidcConfig`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RedactedOidcSnapshot {
    pub issuer: String,
    pub client_id: String,
    pub client_secret_masked: Option<String>,
    pub client_secret_post: bool,
    pub scopes: Vec<String>,
    pub allowed_algorithms: Vec<String>,
    pub approved_endpoint_origins: Vec<String>,
    pub cache_ttl_secs: u64,
    pub refresh_cooldown_secs: u64,
}

/// Exhaustively projected, secret-redacted view of [`SamlConfig`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RedactedSamlSnapshot {
    pub core: SamlCore,
    pub idp_certificate_configured: bool,
    pub clock_skew_secs: u64,
}

/// Exhaustively projected, secret-redacted view of [`ScimConfig`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RedactedScimSnapshot {
    pub enabled: bool,
    pub static_bearer_token_masked: Option<String>,
    pub max_users: u64,
    pub max_groups: u64,
    pub max_tokens: u64,
}

/// Exhaustively projected, secret-redacted snapshot of [`ExternalAuthState`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RedactedSnapshot {
    pub oidc: Option<RedactedOidcSnapshot>,
    pub saml: Option<RedactedSamlSnapshot>,
    pub scim: RedactedScimSnapshot,
}

fn redact_oidc(cfg: &OidcConfig) -> RedactedOidcSnapshot {
    let OidcConfig {
        issuer,
        client_id,
        client_secret,
        client_secret_post,
        scopes,
        allowed_algorithms,
        approved_endpoint_origins,
        cache_ttl,
        refresh_cooldown,
    } = cfg;
    RedactedOidcSnapshot {
        issuer: issuer.clone(),
        client_id: client_id.clone(),
        client_secret_masked: client_secret.as_deref().map(|s| mask_secret(s)),
        client_secret_post: *client_secret_post,
        scopes: scopes.clone(),
        allowed_algorithms: allowed_algorithms
            .iter()
            .filter_map(|alg| algorithm_name(*alg).map(str::to_owned))
            .collect(),
        approved_endpoint_origins: approved_endpoint_origins.clone(),
        cache_ttl_secs: cache_ttl.as_secs(),
        refresh_cooldown_secs: refresh_cooldown.as_secs(),
    }
}

fn redact_saml(cfg: &SamlConfig) -> RedactedSamlSnapshot {
    let SamlConfig {
        core,
        idp_certificate_pem,
        clock_skew_secs,
    } = cfg;
    let SamlCore {
        entity_id,
        sso_url,
        request_binding,
        sp_entity_id,
        groups_attribute,
        roles_attribute,
        email_attribute,
        name_attribute,
        label,
    } = core;
    RedactedSamlSnapshot {
        core: SamlCore {
            entity_id: entity_id.clone(),
            sso_url: sso_url.clone(),
            request_binding: *request_binding,
            sp_entity_id: sp_entity_id.clone(),
            groups_attribute: groups_attribute.clone(),
            roles_attribute: roles_attribute.clone(),
            email_attribute: email_attribute.clone(),
            name_attribute: name_attribute.clone(),
            label: label.clone(),
        },
        idp_certificate_configured: !idp_certificate_pem.trim().is_empty(),
        clock_skew_secs: *clock_skew_secs,
    }
}

fn redact_scim(cfg: &ScimConfig) -> RedactedScimSnapshot {
    let ScimConfig {
        enabled,
        static_bearer_token,
        max_users,
        max_groups,
        max_tokens,
    } = cfg;
    RedactedScimSnapshot {
        enabled: *enabled,
        static_bearer_token_masked: static_bearer_token.as_deref().map(|s| mask_secret(s)),
        max_users: *max_users,
        max_groups: *max_groups,
        max_tokens: *max_tokens,
    }
}

impl ExternalAuthState {
    pub(crate) fn matches_primary(
        &self,
        trust: &Option<crate::oidc::idp_store::PrimarySnapshot>,
    ) -> bool {
        trust.as_ref().is_some_and(|s| {
            s.digest
                == contracts::ops::auth::primary_trust(
                    self.oidc
                        .as_ref()
                        .map(|p| (p.issuer.as_str(), p.client_id.as_str())),
                )
        })
    }

    /// Produce an exhaustive secret-redacted projection without exposing raw secret fields.
    pub fn redacted_snapshot(&self) -> RedactedSnapshot {
        let Self { oidc, saml, scim } = self;
        RedactedSnapshot {
            oidc: oidc.as_ref().map(redact_oidc),
            saml: saml.as_ref().map(redact_saml),
            scim: redact_scim(scim),
        }
    }
    /// Validate borrowed OIDC, SAML, and SCIM provider configurations once without cloning.
    pub(crate) fn validate_providers(
        oidc: Option<&OidcConfig>,
        saml: Option<&SamlConfig>,
        scim: &ScimConfig,
        allow_insecure_loopback: bool,
    ) -> Result<()> {
        if let Some(oidc) = oidc {
            oidc.validate(allow_insecure_loopback)?;
        }
        if let Some(saml) = saml {
            saml.validate(allow_insecure_loopback)?;
        }
        scim.validate()?;
        Ok(())
    }

    pub fn validate(&self, allow_insecure_loopback: bool) -> Result<()> {
        Self::validate_providers(
            self.oidc.as_ref(),
            self.saml.as_ref(),
            &self.scim,
            allow_insecure_loopback,
        )
    }

    pub fn validate_claim_mappings(
        claim_to_tag: &std::collections::BTreeMap<String, String>,
        claim_capture: &[String],
    ) -> Result<()> {
        if claim_capture.len() > MAX_CLAIM_CAPTURE
            || claim_capture
                .iter()
                .any(|c| c.trim().is_empty() || c.len() > 128 || c.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument(
                "external_auth.claim_capture exceeds 16 entries or contains invalid key".into(),
            ));
        }
        if claim_to_tag.len() > MAX_PRINCIPAL_TAGS
            || claim_to_tag.iter().any(|(k, v)| {
                k.trim().is_empty()
                    || k.len() > 128
                    || k.chars().any(char::is_control)
                    || v.trim().is_empty()
                    || v.len() > 128
                    || v.chars().any(char::is_control)
            })
        {
            return Err(Error::InvalidArgument(
                "external_auth.claim_to_tag contains invalid mapping".into(),
            ));
        }
        Ok(())
    }
}

impl Authority {
    /// Borrow the active external auth configuration without incrementing its `Arc` refcount.
    pub fn with_external_auth<R>(&self, f: impl FnOnce(&ExternalAuthState) -> R) -> R {
        let guard = self.external_auth.load();
        f(guard.as_ref())
    }

    /// Return a wait-free clone of the current external auth configuration.
    pub fn active_external_auth(&self) -> Arc<ExternalAuthState> {
        self.external_auth.load_full()
    }

    /// Return an exhaustive secret-redacted snapshot of the active external auth configuration.
    pub fn redacted_snapshot(&self) -> RedactedSnapshot {
        self.with_external_auth(ExternalAuthState::redacted_snapshot)
    }

    /// Validate and atomically swap live OIDC/SAML/SCIM configuration without restarting.
    pub async fn reload_external_auth(&self, next: ExternalAuthState) -> Result<()> {
        next.validate(self.config.network.allow_insecure_loopback)?;
        self.oidc_client.clear_caches().await;
        self.external_auth.store(Arc::new(next));
        Ok(())
    }

    /// Register the providers of a committed configuration. Only the synchronizer that owns that
    /// configuration calls this; `revision` is zero only while it has none committed.
    pub async fn publish_registration(
        &self,
        revision: u64,
        state: &ExternalAuthState,
    ) -> Result<()> {
        let next = Registered::from_state(revision, state);
        self.write_registration(move |_| Ok(next.clone())).await
    }

    /// The same for a deployment that is configured to have no Controller: revision zero, refused
    /// while a change is open.
    pub async fn publish_static_registration(&self, state: &ExternalAuthState) -> Result<()> {
        let open = || Error::Conflict("a provider registration change is open".into());
        if self.pending_primary().await?.is_some() {
            return Err(open());
        }
        let next = Registered::from_state(0, state);
        self.write_registration(move |stored| match stored.withdrawn {
            true => Err(open()),
            false => Ok(next.clone()),
        })
        .await
    }

    /// Before a change is proposed, stop accepting every registration that is not proven to stay.
    pub async fn withdraw_changed_registration(
        &self,
        revision: u64,
        proposed: &ExternalAuthState,
    ) -> Result<()> {
        let proposed = Registered::from_state(revision, proposed);
        self.write_registration(move |stored| {
            // A record that lags behind the committed revision proves nothing about it.
            let current = stored.revision == revision;
            let keep = |stored: &Slot, proposed: &Slot| Slot {
                issuer: stored.issuer.clone().filter(|_| {
                    current && stored.issuer == proposed.issuer && stored.scope == proposed.scope
                }),
                ..stored.clone()
            };
            let (oidc, saml) = (
                keep(&stored.oidc, &proposed.oidc),
                keep(&stored.saml, &proposed.saml),
            );
            let closed = oidc.issuer != stored.oidc.issuer || saml.issuer != stored.saml.issuer;
            Ok(Registered {
                revision,
                withdrawn: stored.withdrawn || closed,
                oidc,
                saml,
            })
        })
        .await
    }

    /// Whether a change withdrawn at `revision` is still unsettled: it may yet commit, so only a
    /// later revision registers again.
    pub fn registration_change_open(&self, revision: u64) -> Result<bool> {
        let registered = self.registered_providers(VerificationFreshness::LiveControlPlane)?;
        Ok(revision != 0
            && registered
                .as_ref()
                .as_ref()
                .is_some_and(|r| r.withdrawn && r.revision == revision))
    }

    /// One transaction with the revocation epoch, so that no node keeps an older answer. An older
    /// revision never overwrites a newer one, one committed revision names one registration, and a
    /// withdrawal is not undone at its own revision.
    async fn write_registration(
        &self,
        next: impl Fn(&Registered) -> Result<Registered> + Send + 'static,
    ) -> Result<()> {
        let records = self.records.clone();
        let local = self.local_revocation_epoch.load(Ordering::Acquire);
        let written = self
            .run_state_blocking("provider registration worker failed", move || {
                cas_mutate(
                    &records,
                    DEFAULT_CAS_RETRIES,
                    "provider registration CAS contention",
                    || {
                        let stored = load_registered(&records)?;
                        let (old, condition) = match &stored {
                            Some((old, raw)) => (
                                Some(old),
                                RecordCondition::Revision(ChunkId::from_bytes(raw)),
                            ),
                            None => (None, RecordCondition::Missing),
                        };
                        let next = next(old.unwrap_or(&Registered::default()))?;
                        if let Some(old) = old {
                            if next.revision < old.revision
                                || (next.revision == old.revision
                                    && next.revision != 0
                                    && ((old.withdrawn && !next.withdrawn)
                                        || next.oidc.replaces(&old.oidc)
                                        || next.saml.replaces(&old.saml)))
                            {
                                return Err(Error::Conflict(
                                    "stale or inconsistent provider registration".into(),
                                ));
                            }
                            if *old == next {
                                return Ok(CasStep::Done(None));
                            }
                        } else if next == Registered::default() {
                            return Ok(CasStep::Done(None));
                        }
                        let value = serde_json::to_vec(&next).map_err(Error::backend)?;
                        let mut changes =
                            vec![AuthRecordMutation::put(REGISTERED_KEY, condition, value)];
                        let epoch = append_epoch_bump(&records, local, &mut changes)?;
                        Ok(CasStep::Apply {
                            changes,
                            output: Some(epoch),
                        })
                    },
                )
            })
            .await?;
        if let Some(epoch) = written {
            self.local_revocation_epoch
                .fetch_max(epoch, Ordering::AcqRel);
            self.apply_local_invalidation(LocalInvalidation::All);
        }
        Ok(())
    }

    /// The registration record, cached until the revocation epoch moves.
    pub(crate) fn registered_providers(
        &self,
        freshness: VerificationFreshness,
    ) -> Result<Arc<Option<Registered>>> {
        let epoch = self.local_revocation_epoch.load(Ordering::Acquire);
        if freshness == VerificationFreshness::CachedDataPlane
            && let Some(cached) = self.registered.load().as_deref()
            && cached.0 == epoch
        {
            return Ok(Arc::clone(&cached.1));
        }
        let registered = Arc::new(load_registered(&self.records)?.map(|(value, _)| value));
        self.registered
            .store(Some(Arc::new((epoch, Arc::clone(&registered)))));
        Ok(registered)
    }

    /// Safely fetch and validate `{issuer_url}/.well-known/openid-configuration`.
    pub async fn test_oidc_discovery(&self, issuer_url: &str) -> OidcDiscoveryTestResp {
        match self
            .oidc_client
            .probe_discovery(
                issuer_url,
                self.active_external_auth().oidc.as_ref(),
                self.config.network.allow_insecure_loopback,
            )
            .await
        {
            Ok(doc) => OidcDiscoveryTestResp {
                ok: true,
                issuer: Some(doc.issuer),
                authorization_endpoint: Some(doc.authorization_endpoint),
                token_endpoint: Some(doc.token_endpoint),
                jwks_uri: Some(doc.jwks_uri),
                error: None,
            },
            Err(err) => OidcDiscoveryTestResp {
                ok: false,
                issuer: None,
                authorization_endpoint: None,
                token_endpoint: None,
                jwks_uri: None,
                error: Some(err.to_owned()),
            },
        }
    }

    /// Fetch and parse a remote SAML IdP metadata XML URL using bounded HTTP client checks.
    pub async fn fetch_saml_metadata(
        &self,
        metadata_url: &str,
        sp_entity_id: Option<String>,
    ) -> Result<SamlConfig> {
        let xml_body = self
            .oidc_client
            .fetch_bounded_text(
                metadata_url,
                self.config.network.allow_insecure_loopback,
                64 * 1024,
            )
            .await?;
        parse_saml_idp_metadata_xml(
            &xml_body,
            sp_entity_id,
            self.config.network.allow_insecure_loopback,
        )
    }
}

/// Parse bounded SAML 2.0 IdP Metadata XML (`EntityDescriptor`) into a validated [`SamlConfig`].
pub fn parse_saml_idp_metadata_xml(
    raw_xml: &str,
    sp_entity_id: Option<String>,
    allow_http: bool,
) -> Result<SamlConfig> {
    let root = xml::parse_xml(raw_xml)?;
    let entity_desc = if root.local == "EntityDescriptor" {
        &root
    } else {
        find_descendant_local(&root, "EntityDescriptor").ok_or(Error::InvalidArgument(
            "SAML metadata missing EntityDescriptor".into(),
        ))?
    };
    let entity_id = entity_desc
        .attr("entityID")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(Error::InvalidArgument(
            "SAML metadata missing entityID".into(),
        ))?
        .to_owned();
    let idp_sso = find_descendant_local(entity_desc, "IDPSSODescriptor").ok_or(
        Error::InvalidArgument("SAML metadata missing IDPSSODescriptor".into()),
    )?;

    let (service, binding) = idp_sso
        .children_elements()
        .filter(|el| el.local == "SingleSignOnService")
        .find_map(|el| {
            Some((
                el,
                crate::SamlRequestBinding::from_metadata(el.attr("Binding")?)?,
            ))
        })
        .ok_or_else(|| {
            Error::InvalidArgument(
                "SAML metadata requires a SingleSignOnService with HTTP-Redirect binding".into(),
            )
        })?;
    let sso_url = service
        .attr("Location")
        .filter(|loc| !loc.is_empty())
        .ok_or_else(|| {
            Error::InvalidArgument(
                "SAML metadata missing HTTP-Redirect SingleSignOnService Location".into(),
            )
        })?;

    let cert_b64 = STANDARD.encode(signing_certificate(idp_sso)?);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in cert_b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str("-----END CERTIFICATE-----\n");

    let mut core = SamlCore::with_binding(entity_id, sso_url.to_owned(), binding);
    core.sp_entity_id = sp_entity_id.filter(|s| !s.trim().is_empty());
    let cfg = SamlConfig {
        core,
        idp_certificate_pem: pem,
        clock_skew_secs: 60,
    };
    cfg.validate(allow_http)?;
    Ok(cfg)
}

/// Explicit signing descriptors take precedence even when their material is invalid.
fn signing_certificate(idp: &xml::Element) -> Result<Vec<u8>> {
    const METADATA: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
    let descriptors = || {
        idp.children_elements()
            .filter(|el| el.local == "KeyDescriptor")
    };
    let mut priority = None;
    for key in descriptors() {
        let mut uses = key.attrs.iter().filter(|attr| attr.local == "use");
        let usage = uses.next();
        if key.ns != METADATA
            || usage.is_some_and(|attr| attr.raw_name != "use")
            || uses.next().is_some()
        {
            return Err(Error::InvalidArgument(
                "invalid SAML KeyDescriptor namespace or use attribute".into(),
            ));
        }
        match usage.map(|attr| attr.value.as_str()) {
            Some("signing") => priority = Some("signing"),
            Some("encryption") | None => (),
            _ => {
                return Err(Error::InvalidArgument(
                    "unsupported SAML KeyDescriptor use".into(),
                ));
            }
        }
    }

    const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
    let mut selected = None;
    for key in descriptors().filter(|key| key.attr("use") == priority) {
        let mut count = 0;
        for cert in key
            .children_elements()
            .filter(|el| el.ns == DSIG && el.local == "KeyInfo")
            .flat_map(xml::Element::children_elements)
            .filter(|el| el.ns == DSIG && el.local == "X509Data")
            .flat_map(xml::Element::children_elements)
            .filter(|el| el.ns == DSIG && el.local == "X509Certificate")
        {
            if cert.children_elements().next().is_some() {
                return Err(Error::InvalidArgument(
                    "invalid SAML X509Certificate content".into(),
                ));
            }
            let mut encoded = cert.text();
            encoded.retain(|c| !c.is_ascii_whitespace());
            let der = STANDARD.decode(encoded).map_err(|_| {
                Error::InvalidArgument("invalid SAML X509Certificate base64".into())
            })?;
            if selected.as_ref().is_some_and(|previous| previous != &der) {
                return Err(Error::InvalidArgument(
                    "multiple distinct SAML signing certificates; configure one explicitly".into(),
                ));
            }
            selected = Some(der);
            count += 1;
        }
        if count == 0 || count != key.count_descendants_local("X509Certificate") {
            return Err(Error::InvalidArgument(
                "missing or misplaced SAML signing X509Certificate".into(),
            ));
        }
    }
    selected
        .ok_or_else(|| Error::InvalidArgument("SAML metadata missing signing KeyDescriptor".into()))
}

fn find_descendant_local<'a>(root: &'a xml::Element, local: &str) -> Option<&'a xml::Element> {
    for child in root.children_elements() {
        if child.local == local {
            return Some(child);
        }
        if let Some(found) = find_descendant_local(child, local) {
            return Some(found);
        }
    }
    None
}
