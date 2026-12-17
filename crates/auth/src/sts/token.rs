//! STS credential types, signing sessions, token derivation, and issued-record persistence.

use super::{CachedSigningSession, SigningSessionPayload, assume};
use crate::{Authority, identity::Identity, records::Kind};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use contracts::authz::parse_arn;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Serialize)]
pub struct TemporaryCredentials {
    pub access_key_id: String,
    #[serde(serialize_with = "contracts::secret::serialize_exposed")]
    pub secret_access_key: contracts::SecretString,
    pub session_token: String,
    pub expiration: u64,
    pub principal: String,
}

#[derive(Clone, Debug)]
pub struct SigningCredential {
    pub secret_key: contracts::SecretString,
    pub session_token: Option<String>,
    pub expires_at: Option<u64>,
    pub principal: String,
}

/// A signing identity and policy evaluated against one published authority view.
pub struct SigningSession {
    pub credential: SigningCredential,
    pub(super) payload: Arc<SigningSessionPayload>,
    pub(super) authorizer: Option<Arc<crate::authz::Authorizer>>,
    pub(super) quarantine: Arc<contracts::QuarantineSet>,
}

impl SigningSession {
    /// External directory and issuer changes need their own publication fence.
    pub(crate) fn local_stack_identity(&self) -> bool {
        self.payload
            .identity
            .as_ref()
            .is_some_and(|identity| identity.provider == crate::identity::IdentityProvider::Local)
    }

    pub(crate) fn operator_identity(&self) -> Result<(&Identity, &str, Option<u64>)> {
        let identity = self.payload.identity.as_ref().ok_or(Error::Unauthorized)?;
        if identity.provider != crate::identity::IdentityProvider::Oidc
            || identity.local_idp_kind.is_some()
            || self.chain_depth() != 0
            || self.inline_policy_json().is_some()
        {
            return Err(Error::Unauthorized);
        }
        Ok((
            identity,
            self.payload
                .operator_revision
                .as_deref()
                .ok_or(Error::Unauthorized)?,
            self.payload.user_revocation_gen,
        ))
    }

    pub fn role_arn(&self) -> &str {
        &self.payload.role_arn
    }

    pub fn account_id(&self) -> &str {
        &self.payload.account_id
    }

    pub fn user_id(&self) -> &str {
        &self.payload.user_id
    }

    pub fn chain_depth(&self) -> u8 {
        self.payload.chain_depth
    }

    pub fn email_verified(&self) -> Option<bool> {
        self.payload.email_verified
    }

    pub fn inline_policy_json(&self) -> Option<&str> {
        self.payload.inline_policy_json.as_deref()
    }

    pub fn session_policy_json(&self) -> Option<&str> {
        self.payload.session_policy_json.as_deref()
    }

    /// Return the resolved role-only [`contracts::authz::Principal`] if issued against `AuthzStore`.
    pub fn authz_principal(&self) -> Option<&contracts::authz::Principal> {
        self.payload.authz_principal.as_ref()
    }

    /// Validated canonical caller identity, independent of the cached wire presentation.
    pub fn caller_arn(&self) -> Result<String> {
        assume::build_caller_identity_arn(
            &self.payload.account_id,
            &self.payload.role_arn,
            self.payload.session_name.as_deref(),
            &self.payload.user_id,
        )
    }

    /// STS `GetCallerIdentity` wire ARN: user identities render in the AWS partition via
    /// `Arn::to_aws_arn`; role sessions keep their issued presentation only if it
    /// describes the validated internal identity.
    pub fn caller_identity_wire_arn(&self) -> Result<String> {
        let canonical = self.caller_arn()?;
        let wire = match self.payload.wire_caller_arn.as_deref() {
            Some(wire) => wire,
            None if self.payload.role_arn.is_empty() => {
                return Ok(parse_arn(&canonical)?.to_aws_arn());
            }
            None if self.payload.session_name.is_none() => &self.payload.role_arn,
            None => {
                return Err(Error::Corruption(
                    "missing STS caller identity presentation".into(),
                ));
            }
        };
        let parsed = parse_arn(wire)
            .map_err(|_| Error::Corruption("invalid STS caller identity presentation".into()))?;
        if parsed.to_gamja_arn() != canonical {
            return Err(Error::Corruption(
                "inconsistent STS caller identity presentation".into(),
            ));
        }
        Ok(wire.to_owned())
    }

    /// Wait-free check whether this signing identity or its subject is quarantined.
    pub fn is_quarantined(&self) -> bool {
        self.quarantine.is_quarantined(&self.credential.principal)
            || self
                .payload
                .identity
                .as_ref()
                .is_some_and(|id| self.quarantine.is_quarantined(&id.subject))
            || self.quarantine.is_quarantined(&self.payload.user_id)
    }

    /// Enforce wait-free quarantine on a SigV4 action; returns canonical quarantine error on denial.
    pub fn check_quarantine(&self, action: &str) -> Result<()> {
        if self.is_quarantined()
            && (!contracts::iam_actions::is_read_only_s3_action(action)
                || self.quarantine.block_reads())
        {
            return Err(contracts::QuarantineSet::denied_error());
        }
        Ok(())
    }

    pub fn allows(&self, action: &str, resource: &str) -> Result<bool> {
        if self.check_quarantine(action).is_err() {
            return Ok(false);
        }
        let now = crate::now()?;
        if action.len() > 128
            || resource.len() > 4096
            || self.credential.expires_at.is_some_and(|exp| exp <= now)
        {
            return Ok(false);
        }
        let (Some(authorizer), Some(principal)) = (&self.authorizer, &self.payload.authz_principal)
        else {
            return Ok(false);
        };
        let mut req = crate::authz::AuthzRequest::new(action, resource);
        req.email_verified = self.payload.email_verified;
        if let Some(inline) = &self.payload.inline_policy_json {
            req = req.with_inline_policy(inline);
        }
        if let Some(sp_json) = &self.payload.session_policy_json {
            req = req.with_session_policy(sp_json);
        }
        let decision = authorizer.authorize(principal, &req)?;
        Ok(decision.is_allow())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct Issued {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) operator_revision: Option<String>,
    pub(crate) identity: Identity,
    pub(super) role_arn: String,
    pub(super) wire_role: super::role_identity::WireRoleStyle,
    pub(super) principal_id: String,
    pub(super) session_name: String,
    pub(super) expires: u64,
    pub(crate) revoked: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    pub(super) inline_policy_json: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub(super) session_policy_json: Option<String>,
    pub(super) chain_depth: u8,
    #[serde(deserialize_with = "Option::deserialize")]
    pub(crate) revocation_epoch: Option<u64>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub(crate) user_revocation_gen: Option<u64>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub(super) email_verified: Option<bool>,
}

// Use one schema for validated reads, including direct revocation scans.
impl<'de> Deserialize<'de> for Issued {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let issued = Self::deserialize(deserializer)?;
        issued
            .identity
            .validate()
            .map_err(serde::de::Error::custom)?;
        issued.validate_role().map_err(serde::de::Error::custom)?;
        Ok(issued)
    }
}

impl Serialize for Issued {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        Self::serialize(self, serializer)
    }
}

pub(crate) const CREDENTIAL_PREFIX: &str = "auth/v1/credential/";
pub const STS_ACCESS_KEY_PREFIX: &str = crate::access_key::AccessKeyKind::Sts.prefix();
pub const STS_ACCESS_KEY_LEN: usize = crate::access_key::ACCESS_KEY_LEN;

/// Returns `true` iff `access` is a valid AWS-standard `ASIA` + 16 uppercase hex char key (`20` chars).
pub fn is_sts_access_key(access: &str) -> bool {
    crate::access_key::AccessKey::parse(crate::access_key::AccessKeyKind::Sts, access).is_some()
}

pub(crate) fn key(access: &str) -> Result<String> {
    let parsed = crate::access_key::AccessKey::parse(crate::access_key::AccessKeyKind::Sts, access)
        .ok_or(Error::Unauthorized)?;
    Ok(parsed.storage_key(CREDENTIAL_PREFIX))
}

impl Authority {
    /// Persist an issued STS session under its canonical role key.
    pub(super) async fn persist_issued_credentials(
        &self,
        mut issued: Issued,
    ) -> Result<TemporaryCredentials> {
        issued.validate_role()?;
        let access = crate::access_key::AccessKey::generate(crate::access_key::AccessKeyKind::Sts)?;
        let principal = issued.principal_id.clone();
        self.check_write_allowed(&principal, Some(&issued.identity.subject))?;
        let non_local = issued.identity.provider != crate::identity::IdentityProvider::Local;
        let issued_gen = if non_local {
            if self
                .is_ambiguous_local_idp_identity_live(&issued.identity)
                .await?
            {
                return Err(Error::Unauthorized);
            }
            let pre = self.scim_enrichment_live(&issued.identity).await?;
            if pre.as_ref().is_some_and(|s| !s.active) {
                return Err(Error::Unauthorized);
            }
            let rev_gen = pre.as_ref().map_or(0, |s| s.revocation_gen);
            // A chained session inherits its authenticated parent's generation. It may
            // not adopt a new directory generation after the parent was authenticated.
            if issued.chain_depth > 0 && issued.user_revocation_gen.unwrap_or(0) != rev_gen {
                return Err(Error::Unauthorized);
            }
            issued.user_revocation_gen = Some(rev_gen);
            rev_gen
        } else {
            0
        };
        let expires = issued.expires;
        self.create_counted(
            Kind::Credential,
            key(&access)?,
            &issued,
            self.config.limits.max_credentials,
        )
        .await?;
        if non_local {
            // Post-persistence linearization check: if a concurrent suspension or revocation
            // generation advance committed while this issuance was in flight (even if followed by
            // reactivation), immediately revoke the just-persisted credential and fail closed.
            let post = self.scim_enrichment_live(&issued.identity).await;
            let invalid = match &post {
                Ok(Some(enrichment)) => {
                    !enrichment.active || enrichment.revocation_gen != issued_gen
                }
                Ok(None) => issued_gen != 0,
                Err(_) => true,
            };
            if invalid {
                let _ = self.revoke_sts_access_key_internal(&access).await;
                return match post {
                    Err(err) => Err(err),
                    Ok(_) => Err(Error::Unauthorized),
                };
            }
        }
        if expires <= self.authorizer.clock().now_secs() {
            let _ = self.revoke_sts_access_key_internal(&access).await;
            return Err(Error::Unauthorized);
        }
        Ok(TemporaryCredentials {
            secret_access_key: contracts::SecretString::new(self.secret(&access)),
            session_token: self.token(&access),
            access_key_id: access,
            expiration: expires,
            principal,
        })
    }

    pub(super) fn secret(&self, access: &str) -> String {
        STANDARD.encode(self.signature("sts-secret", access.as_bytes()))
    }

    pub(super) fn token(&self, access: &str) -> String {
        URL_SAFE_NO_PAD.encode(self.signature("sts-token", access.as_bytes()))
    }

    pub(super) async fn issued(&self, access: &str) -> Result<Option<Issued>> {
        let key = match key(access) {
            Ok(key) => key,
            Err(Error::Unauthorized) => return Ok(None),
            Err(error) => return Err(error),
        };
        let Some((issued, _)) = self.json::<Issued>(key).await? else {
            return Ok(None);
        };
        // Verification never writes: expired records are reclaimed by the credential authority's
        // bounded `prune_expired` maintenance.
        if issued.expires <= self.authorizer.clock().now_secs() {
            return Ok(None);
        }
        if issued.revoked {
            return Ok(None);
        }
        if issued.identity.provider != crate::identity::IdentityProvider::Local {
            if self.is_ambiguous_local_idp_identity(&issued.identity) {
                self.sts_cache.invalidate_access(access);
                return Ok(None);
            }
            if self
                .scim_enrichment(&issued.identity)
                .await?
                .is_some_and(|s| !s.allows_sts_generation(issued.user_revocation_gen))
            {
                self.sts_cache.invalidate_access(access);
                return Ok(None);
            }
        }
        if let Some(inline_json) = issued.inline_policy_json.as_deref() {
            if issued.identity.provider == crate::identity::IdentityProvider::Local
                && self
                    .admin_record()
                    .await?
                    .is_none_or(|admin| admin.disabled)
            {
                return Ok(None);
            }
            contracts::authz::compile_policy(inline_json, contracts::authz::PolicyKind::Inline)
                .map_err(|_| Error::Corruption("invalid stored STS inline policy".into()))?;
            return Ok(Some(issued));
        }
        if let Some(role) = self.authz_store.resolve_role_by_arn(&issued.role_arn)?
            && role.enabled
        {
            return Ok(Some(issued));
        }
        Ok(None)
    }

    pub(crate) fn signing_session_from_cached(
        &self,
        cached: &CachedSigningSession,
    ) -> SigningSession {
        SigningSession {
            credential: SigningCredential {
                secret_key: cached.secret_key.clone(),
                session_token: cached.session_token.clone(),
                expires_at: cached.expires_at,
                principal: cached.principal.clone(),
            },
            authorizer: cached
                .payload
                .authz_principal
                .as_ref()
                .map(|_| Arc::clone(&self.authorizer)),
            payload: Arc::clone(&cached.payload),
            quarantine: Arc::clone(&self.quarantine),
        }
    }
}

#[test]
fn issued_requires_persisted_keys() {
    let issued = Issued::new(
        Identity {
            issuer: "https://issuer.example.test".into(),
            subject: "alice".into(),
            ..Default::default()
        },
        "arn:gamja:iam::root:role/data-writer",
        "session",
        4_000_000_000,
    )
    .unwrap();
    contracts::test_support::assert_required_keys(
        &issued,
        &["chain_depth"],
        &[
            "inline_policy_json",
            "session_policy_json",
            "revocation_epoch",
            "user_revocation_gen",
            "email_verified",
        ],
    );
}
