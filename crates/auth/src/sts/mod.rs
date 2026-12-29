//! Local temporary credentials issued after external JWT or SigV4 STS verification.

pub mod assume;
mod cache;
mod role_identity;
mod service_rpc;
mod token;
pub(crate) mod trust;
pub mod user;

pub use assume::SigV4SessionError;
pub(crate) use cache::{CachedSigningSession, SigningSessionPayload, StsSessionCache};
#[cfg(feature = "scim-admin")]
pub(crate) use token::CREDENTIAL_PREFIX;
pub(crate) use token::{Issued, key};
pub use token::{
    STS_ACCESS_KEY_LEN, STS_ACCESS_KEY_PREFIX, SigningCredential, SigningSession,
    TemporaryCredentials, is_sts_access_key,
};
pub use trust::TrustEvalParams;
pub use user::{IssueUserStsRequest, UserStsCredentials, UserStsScope};

use crate::{
    Authority, VerificationFreshness,
    authz::{DEFAULT_SESSION_SECS, MAX_SESSION_SECS, MIN_SESSION_SECS, RoleRecord},
    records,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::authz::{
    AuthMethod, AuthenticatedPrincipalSpec, PolicyKind, Principal, PrincipalKind,
    canonical_role_key, compile_policy, format_assumed_role_user_arn, validate_sts_session_name,
};
use model::{Error, Result};
use std::sync::Arc;

pub(super) const DEFAULT_ACCOUNT_ID: &str = "000000000000";

pub(crate) fn role_account_id(role_arn: &str) -> String {
    assume::parse_role_account_and_name(role_arn)
        .0
        .unwrap_or_else(|| DEFAULT_ACCOUNT_ID.to_owned())
}
const MAX_EXTERNAL_ID_LEN: usize = 1224;

/// Common validated and normalized inputs shared across STS `AssumeRole`
/// (service and signed-caller) and `AssumeRoleWithWebIdentity` entry points.
#[derive(Clone, Copy, Debug)]
pub(super) struct ValidatedAssumeRoleInput<'a> {
    pub(super) role_arn: &'a str,
    pub(super) role_session_name: &'a str,
    duration_seconds: Option<u64>,
    pub(super) policy_json: Option<&'a str>,
    pub(super) external_id: Option<&'a str>,
    pub(super) tags: &'a [(String, String)],
    pub(super) transitive_tag_keys: &'a [String],
    pub(super) source_identity: Option<&'a str>,
}

fn validate_session_fields(role_session_name: &str, policy_json: Option<&str>) -> Result<()> {
    validate_sts_session_name(role_session_name)?;
    if let Some(policy_json) = policy_json {
        compile_policy(policy_json, PolicyKind::Session)?;
    }
    Ok(())
}

impl<'a> ValidatedAssumeRoleInput<'a> {
    pub(super) fn from_assume_role(params: assume::AssumeRoleRequest<'a>) -> Result<Self> {
        if canonical_role_key(params.role_arn).is_err() {
            return Err(Error::InvalidArgument("invalid STS RoleArn".into()));
        }
        validate_session_fields(params.role_session_name, params.policy_json)?;
        if let Some(ext) = params.external_id
            && (ext.is_empty()
                || ext.len() > MAX_EXTERNAL_ID_LEN
                || ext.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument("invalid STS ExternalId".into()));
        }
        Ok(Self {
            role_arn: params.role_arn,
            role_session_name: params.role_session_name,
            duration_seconds: params.duration_seconds,
            policy_json: params.policy_json,
            external_id: params.external_id,
            tags: params.tags,
            transitive_tag_keys: params.transitive_tag_keys,
            source_identity: params.source_identity,
        })
    }

    pub(super) fn from_web_identity(input: &VerifiedWebIdentityInput<'a>) -> Result<Self> {
        validate_session_fields(input.session_name, input.session_policy_json)?;
        canonical_role_key(input.role_arn)?;
        Ok(Self {
            role_arn: input.role_arn,
            role_session_name: input.session_name,
            duration_seconds: input.duration_seconds,
            policy_json: input.session_policy_json,
            external_id: None,
            tags: input.tags,
            transitive_tag_keys: input.transitive_tag_keys,
            source_identity: input.source_identity,
        })
    }

    pub(super) fn effective_duration(&self, role: &RoleRecord) -> Result<u64> {
        let requested = self
            .duration_seconds
            .unwrap_or_else(|| DEFAULT_SESSION_SECS.min(role.max_session_secs));
        if !(MIN_SESSION_SECS..=MAX_SESSION_SECS).contains(&requested) {
            return Err(Error::InvalidArgument(
                "invalid STS duration or role session name".into(),
            ));
        }
        Ok(requested.min(role.max_session_secs))
    }

    pub(super) fn into_assumed_role_credentials(
        self,
        credentials: TemporaryCredentials,
    ) -> Result<assume::AssumedRoleCredentials> {
        let assumed_role_id = format!("{}:{}", credentials.access_key_id, self.role_session_name);
        let assumed_role_arn = format_assumed_role_user_arn(self.role_arn, self.role_session_name)?;
        Ok(assume::AssumedRoleCredentials {
            credentials,
            assumed_role_id,
            assumed_role_arn,
        })
    }
}

/// Verified OIDC token identity passed into [`Authority::issue_verified_web_identity`].
#[derive(Clone, Debug)]
pub struct VerifiedWebIdentityInput<'a> {
    pub identity: crate::identity::Identity,
    pub token_exp: u64,
    pub email_verified: Option<bool>,
    pub role_arn: &'a str,
    pub session_name: &'a str,
    pub duration_seconds: Option<u64>,
    pub session_policy_json: Option<&'a str>,
    pub tags: &'a [(String, String)],
    pub transitive_tag_keys: &'a [String],
    pub source_identity: Option<&'a str>,
}

/// `active` is false for a temporary key whose directory owner or registration no longer stands:
/// authorization then denies it and records the denial.
fn build_inline_sts_principal(access: &str, issued: &Issued, active: bool) -> Result<Principal> {
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::StaticKey,
        arn: format!("arn:gamja:iam::root:static/{access}"),
        namespace: "root".to_owned(),
        userid: format!("{access}:{}", issued.session_name),
        role_name: None,
        role_session_name: Some(issued.session_name.clone()),
        source_identity: issued.identity.source_identity.clone(),
        issuer: (!issued.identity.issuer.is_empty()).then(|| issued.identity.issuer.clone()),
        sub: (!issued.identity.subject.is_empty()).then(|| issued.identity.subject.clone()),
        aud: issued.identity.aud.clone(),
        tags: issued.identity.tags.clone(),
        transitive_tag_keys: issued.identity.transitive_tag_keys.clone(),
        claims: crate::authz::principal_claims(&issued.identity),
        auth_method: AuthMethod::SigV4,
        expires_at: Some(issued.expires),
        revocation_epoch: issued.revocation_epoch,
        scim_active: active,
        access_key_id: Some(access.to_owned()),
        service_account_id: None,
        peer_node_id: None,
    })
}

/// Opaque, single-use link to the actual verifying workload snapshot.
/// Never serialized or constructed from an STS request parameter.
pub struct WorkloadProof {
    pub(crate) revision: String,
    pub(crate) role: String,
    pub(crate) identity: [u8; 32],
    pub(crate) expires: u64,
}

impl Authority {
    /// Verify an external OIDC / K8s workload JWT against configured external OIDC providers
    /// and canonical `_gamja.idp.oidc` records.
    pub async fn verify_external_workload_token(
        &self,
        token: &str,
    ) -> Result<(crate::identity::Identity, u64)> {
        let _permit = self.enter()?;
        self.verify_external(token, None).await
    }

    /// Evaluate a role's trust policy against `trust_principal` via `Authority::authorizer()`.
    pub fn check_role_trust(
        &self,
        role: &RoleRecord,
        trust_principal: &Principal,
        params: &TrustEvalParams<'_>,
    ) -> Result<()> {
        trust::evaluate_role_trust(&self.authorizer, role, trust_principal, params)
    }

    pub(super) fn resolve_enabled_role(&self, role_arn: &str) -> Result<RoleRecord> {
        let role = self
            .authz_store
            .resolve_role_by_arn(role_arn)?
            .ok_or(Error::Unauthorized)?;
        if !role.enabled {
            return Err(Error::Unauthorized);
        }
        Ok(role)
    }

    /// Verify an external OIDC/workload JWT against `role_arn` and return a verified
    /// [`Principal`] without persisting any STS session record to `_gamja.auth.sessions`.
    pub async fn verify_web_identity_principal(
        &self,
        role_arn: &str,
        jwt: &str,
        session_name: &str,
    ) -> Result<Principal> {
        let _permit = self.enter()?;
        let (identity, token_exp) = self.verify_external(jwt, None).await?;
        let email_verified = identity
            .claims
            .get("email_verified")
            .and_then(|v| v.first())
            .and_then(|s| s.parse::<bool>().ok());
        let input = VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified,
            role_arn,
            session_name,
            duration_seconds: None,
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        };
        let validated = ValidatedAssumeRoleInput::from_web_identity(&input)?;
        let store = self.authz_store.clone();
        let role_arn_owned = validated.role_arn.to_owned();
        let role = self
            .run_authz_blocking(move || {
                store
                    .resolve_role_by_arn(&role_arn_owned)?
                    .filter(|r| r.enabled)
                    .ok_or(Error::Unauthorized)
            })
            .await?;
        let (_, principal, _) = self
            .evaluate_web_identity_for_role(
                &role,
                &validated,
                input.identity,
                token_exp,
                email_verified,
            )
            .await?;
        Ok(principal)
    }

    /// Issue AWS-standard `ASIA...` STS credentials for a caller whose OIDC token was already
    /// verified (e.g. by `gamja-id`'s OIDC 1.0 IdP or an external workload OIDC verifier).
    pub async fn issue_verified_web_identity(
        &self,
        input: VerifiedWebIdentityInput<'_>,
    ) -> Result<assume::AssumedRoleCredentials> {
        self.issue_verified_workload(input, None).await
    }

    pub async fn issue_verified_workload(
        &self,
        input: VerifiedWebIdentityInput<'_>,
        proof: Option<WorkloadProof>,
    ) -> Result<assume::AssumedRoleCredentials> {
        let _permit = self.enter()?;
        let validated = ValidatedAssumeRoleInput::from_web_identity(&input)?;
        let operator_revision = if let Some(proof) = proof {
            if proof.identity
                != crate::digest(&serde_json::to_vec(&input.identity).map_err(Error::backend)?)
                || proof.expires != input.token_exp
            {
                return Err(Error::Unauthorized);
            }
            if proof.role == validated.role_arn {
                self.idp_oidc
                    .current()?
                    .filter(|r| {
                        !r.pending
                            && r.id == proof.revision
                            && self.active_external_auth().matches_primary(&r.trust)
                    })
                    .ok_or(Error::Unauthorized)?;
                Some(proof.revision)
            } else {
                None
            }
        } else {
            None
        };
        let role = self.resolve_enabled_role(validated.role_arn)?;
        let credentials = self
            .issue_web_identity_for_role(
                role,
                validated,
                input.identity,
                input.token_exp,
                input.email_verified,
                operator_revision,
            )
            .await?;
        validated.into_assumed_role_credentials(credentials)
    }

    async fn evaluate_web_identity_for_role(
        &self,
        role: &RoleRecord,
        validated: &ValidatedAssumeRoleInput<'_>,
        mut identity: crate::identity::Identity,
        token_exp: u64,
        email_verified: Option<bool>,
    ) -> Result<(crate::identity::Identity, Principal, u64)> {
        let effective_duration = validated.effective_duration(role)?;
        let freshness = VerificationFreshness::LiveControlPlane;
        if !self.issuer_registered(&identity, None, freshness)? {
            return Err(Error::Unauthorized);
        }
        if identity.provider != crate::identity::IdentityProvider::Local {
            if self.is_ambiguous_local_idp_identity_live(&identity).await? {
                return Err(Error::Unauthorized);
            }
            self.bind_directory_owner(&mut identity).await?;
        }
        let now_secs = crate::now()?;
        let expires = now_secs
            .checked_add(effective_duration)
            .ok_or(Error::InvalidArgument("STS expiration overflow".into()))?
            .min(token_exp);
        if expires <= now_secs {
            return Err(Error::Unauthorized);
        }
        let principal = trust::finalize_web_identity_principal(
            &self.authorizer,
            role,
            validated,
            &mut identity,
            now_secs,
            expires,
            email_verified,
        )?;
        Ok((identity, principal, expires))
    }

    async fn issue_web_identity_for_role(
        &self,
        role: RoleRecord,
        validated: ValidatedAssumeRoleInput<'_>,
        identity: crate::identity::Identity,
        token_exp: u64,
        email_verified: Option<bool>,
        operator_revision: Option<String>,
    ) -> Result<TemporaryCredentials> {
        let (identity, _principal, expires) = self
            .evaluate_web_identity_for_role(&role, &validated, identity, token_exp, email_verified)
            .await?;
        self.persist_issued_credentials(Issued {
            operator_revision,
            session_policy_json: validated.policy_json.map(str::to_owned),
            email_verified,
            ..Issued::new(
                identity,
                validated.role_arn,
                validated.role_session_name,
                expires,
            )?
        })
        .await
    }

    pub async fn signing_session(&self, access: &str) -> Result<Option<SigningSession>> {
        self.signing_session_with_freshness(access, VerificationFreshness::CachedDataPlane)
            .await
    }

    /// A refused static key answers like a suspended owner and is counted.
    pub(crate) fn admit_static_session(
        &self,
        session: SigningSession,
        freshness: VerificationFreshness,
    ) -> Result<Option<SigningSession>> {
        if let Some(identity) = session.payload.identity.as_ref()
            && !self.issuer_registered(identity, None, freshness)?
        {
            if let Some(principal) = session.authz_principal() {
                self.authorizer.count_refused_credential(principal);
            }
            return Ok(None);
        }
        Ok(Some(session))
    }

    pub(crate) async fn signing_session_inner(
        &self,
        access: &str,
    ) -> Result<Option<SigningSession>> {
        if access.is_empty() || access.len() > 128 {
            return Ok(None);
        }
        if let Some(cached) = self.sts_cache.get(access) {
            // SECURITY INVARIANT: verify live expiry on every cache hit; QuarantineSet
            // (ArcSwap) is bound live via `self.quarantine` inside `SigningSession`.
            let now = crate::now()?;
            if cached.credential.expires_at.is_some_and(|exp| exp <= now) {
                self.sts_cache.invalidate_access(access);
                return Ok(None);
            }
            return Ok(Some(self.signing_session_from_cached(&cached)));
        }
        if crate::static_key::is_static_access_key(access) {
            return self.static_key_signing_session(access).await;
        }
        let key = match key(access) {
            Ok(key) => key,
            Err(Error::Unauthorized) => return Ok(None),
            Err(error) => return Err(error),
        };
        let cache_epoch = self.sts_cache.epoch();
        let Some((issued, authz_role)) = self.load_signing_session_record(key).await? else {
            return Ok(None);
        };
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
        let freshness = VerificationFreshness::CachedDataPlane;
        let cached =
            self.build_cached_sts_session(access, issued, authz_role.as_ref(), freshness)?;
        self.sts_cache
            .insert_if_epoch(access, Arc::clone(&cached), cache_epoch);
        Ok(Some(self.signing_session_from_cached(&cached)))
    }

    pub(crate) fn build_cached_sts_session(
        &self,
        access: &str,
        issued: Issued,
        authz_role: Option<&RoleRecord>,
        freshness: VerificationFreshness,
    ) -> Result<Arc<CachedSigningSession>> {
        let registered = self.issuer_registered(&issued.identity, None, freshness)?;
        let authz_principal = match authz_role {
            Some(role) => trust::build_sts_authz_principal(access, &issued, role, registered)?,
            None => build_inline_sts_principal(access, &issued, registered)?,
        };
        let wire_caller_arn = issued.wire_caller_arn()?;
        let account_id = issued.wire_role.account;
        let principal = issued.principal_id;
        let user_id = format!("{access}:{}", issued.session_name);
        Ok(Arc::new(CachedSigningSession {
            credential: SigningCredential {
                secret_key: contracts::SecretString::new(self.secret(access)),
                session_token: Some(self.token(access)),
                expires_at: Some(issued.expires),
                principal,
            },
            payload: Arc::new(SigningSessionPayload {
                operator_revision: issued.operator_revision,
                inline_policy_json: issued.inline_policy_json,
                session_policy_json: issued.session_policy_json,
                identity: Some(issued.identity),
                authz_principal: Some(authz_principal),
                user_revocation_gen: issued.user_revocation_gen,
                chain_depth: issued.chain_depth,
                role_arn: issued.role_arn,
                wire_caller_arn: Some(wire_caller_arn),
                account_id,
                user_id,
                session_name: Some(issued.session_name),
                email_verified: issued.email_verified,
            }),
        }))
    }

    pub(crate) async fn load_signing_session_record(
        &self,
        key: String,
    ) -> Result<Option<(Issued, Option<RoleRecord>)>> {
        let permit = self
            .state_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority state workers busy".into()))?;
        let store = self.records.clone();
        let authz_store = self.authz_store.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut session = None;
            store.read_inline(&mut |lookup| {
                let Some(raw) = lookup(&key)? else {
                    return Ok(());
                };
                let issued: Issued = records::decode(raw.as_ref())?;
                drop(raw);
                if issued.revoked || issued.expires <= crate::now()? {
                    return Ok(());
                }
                if let Some(inline_json) = issued.inline_policy_json.as_deref() {
                    if issued.identity.provider == crate::identity::IdentityProvider::Local {
                        let Some(admin_raw) = lookup("auth/v1/admin")? else {
                            return Ok(());
                        };
                        let admin: crate::local::Admin = records::decode(admin_raw.as_ref())?;
                        if admin.disabled {
                            return Ok(());
                        }
                    }
                    compile_policy(inline_json, PolicyKind::Inline).map_err(|_| {
                        Error::Corruption("invalid stored STS inline policy".into())
                    })?;
                }
                if let Some(sp_json) = issued.session_policy_json.as_deref() {
                    compile_policy(sp_json, PolicyKind::Session).map_err(|_| {
                        Error::Corruption("invalid stored STS session policy".into())
                    })?;
                }
                session = Some(issued);
                Ok(())
            })?;
            let Some(issued) = session else {
                return Ok(None);
            };
            if issued.inline_policy_json.is_some() {
                return Ok(Some((issued, None)));
            }
            let Some(role) = authz_store.resolve_role_by_arn(&issued.role_arn)? else {
                return Ok(None);
            };
            if !role.enabled {
                return Ok(None);
            }
            Ok(Some((issued, Some(role))))
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))?
    }

    pub async fn lookup(&self, access: &str) -> Result<Option<SigningCredential>> {
        if crate::static_key::is_static_access_key(access) {
            return Ok(self.signing_session(access).await?.map(|s| s.credential));
        }
        let _permit = self.enter()?;
        Ok(self.issued(access).await?.map(|issued| SigningCredential {
            secret_key: contracts::SecretString::new(self.secret(access)),
            session_token: Some(self.token(access)),
            expires_at: Some(issued.expires),
            principal: issued.principal_id,
        }))
    }

    pub async fn authorize(
        &self,
        access: &str,
        token: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        if crate::static_key::is_static_access_key(access) {
            if token.is_some() {
                return Ok(false);
            }
            let Some(session) = self.signing_session(access).await? else {
                return Ok(false);
            };
            return session.allows(action, resource);
        }
        let _permit = self.enter()?;
        if action.len() > 128 || resource.len() > 4096 {
            return Ok(false);
        }
        let Some(issued) = self.issued(access).await? else {
            return Ok(false);
        };
        let Some(tag) = token
            .filter(|token| token.len() <= 64)
            .and_then(|token| URL_SAFE_NO_PAD.decode(token).ok())
        else {
            return Ok(false);
        };
        if !self.verify_signature("sts-token", access.as_bytes(), &tag) {
            return Ok(false);
        }
        if (self.quarantine.is_quarantined(&issued.principal_id)
            || self.quarantine.is_quarantined(&issued.identity.subject))
            && (!contracts::iam_actions::is_read_only_s3_action(action)
                || self.quarantine.block_reads())
        {
            return Ok(false);
        }
        let freshness = VerificationFreshness::CachedDataPlane;
        let registered = self.issuer_registered(&issued.identity, None, freshness)?;
        if let Some(inline_json) = issued.inline_policy_json.as_deref() {
            let authz_p = build_inline_sts_principal(access, &issued, registered)?;
            let mut req =
                crate::authz::AuthzRequest::new(action, resource).with_inline_policy(inline_json);
            req.email_verified = issued.email_verified;
            if let Some(sp_json) = issued.session_policy_json.as_deref() {
                req = req.with_session_policy(sp_json);
            }
            return Ok(self.authorizer.authorize(&authz_p, &req)?.is_allow());
        }
        let Some(role) = self.authz_store.resolve_role_by_arn(&issued.role_arn)? else {
            return Ok(false);
        };
        if !role.enabled {
            return Ok(false);
        }
        let scim_active = if issued.identity.provider != crate::identity::IdentityProvider::Local {
            !self.is_ambiguous_local_idp_identity(&issued.identity)
                && self
                    .scim_enrichment(&issued.identity)
                    .await?
                    .is_none_or(|s| s.allows_sts_generation(issued.user_revocation_gen))
        } else {
            true
        };
        let active = scim_active && registered;
        let authz_p = trust::build_sts_authz_principal(access, &issued, &role, active)?;
        let mut req = crate::authz::AuthzRequest::new(action, resource);
        req.email_verified = issued.email_verified;
        if let Some(sp_json) = issued.session_policy_json.as_deref() {
            req = req.with_session_policy(sp_json);
        }
        Ok(self.authorizer.authorize(&authz_p, &req)?.is_allow())
    }

    pub async fn revoke(&self, cookie: &str, csrf: &str, access: &str) -> Result<()> {
        let _permit = self.enter()?;
        self.authorize_privileged_action(cookie, Some(csrf), "iam:DeleteAccessKey", access)
            .await?;
        if self
            .remove_undecodable::<Issued>(crate::records::Kind::Credential, &key(access)?)
            .await?
        {
            return Ok(());
        }
        self.commit_sts_session_revocation(access).await
    }
}
