//! Local temporary credentials issued after external JWT or SigV4 STS verification.

pub mod assume;
mod cache;
mod role_identity;
mod service_rpc;
pub(crate) use role_identity::migrate_persisted_sts_roles;
mod token;
pub(crate) mod trust;
pub mod user;

pub use assume::SigV4SessionError;
pub(crate) use cache::{
    CachedSigningSession, CachedStaticKeyInput, SigningSessionPayload, StsSessionCache,
};
pub(crate) use token::{CREDENTIAL_PREFIX, Issued, key};
pub use token::{
    STS_ACCESS_KEY_LEN, STS_ACCESS_KEY_PREFIX, SigningCredential, SigningSession,
    TemporaryCredentials, is_sts_access_key,
};
pub use trust::TrustEvalParams;
pub use user::{IssueUserStsRequest, UserStsCredentials, UserStsScope};

use crate::{
    Authority,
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
#[cfg(test)]
use std::time::Instant;

pub(super) const DEFAULT_ACCOUNT_ID: &str = "000000000000";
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

enum StoredStsResolution {
    Inline(Issued),
    Role(Issued),
}

fn resolve_stored_sts_session<B: AsRef<[u8]>>(
    lookup: &dyn Fn(&str) -> Result<Option<B>>,
    key: &str,
) -> Result<Option<StoredStsResolution>> {
    let Some(raw) = lookup(key)? else {
        return Ok(None);
    };
    let mut issued: Issued = records::decode(raw.as_ref())?;
    issued.normalize_loaded_role()?;
    drop(raw);
    issued
        .identity
        .validate()
        .map_err(|_| Error::Corruption("invalid stored STS identity".into()))?;
    if issued.revoked || issued.expires <= crate::now()? {
        return Ok(None);
    }
    if issued.inline_policy_json.is_some() {
        if issued.identity.provider == crate::identity::IdentityProvider::Local {
            let Some(admin_raw) = lookup("auth/v1/admin")? else {
                return Ok(None);
            };
            let admin: crate::local::Admin = records::decode(admin_raw.as_ref())?;
            if admin.disabled {
                return Ok(None);
            }
        }
        if let Some(inline_json) = issued.inline_policy_json.as_deref() {
            compile_policy(inline_json, PolicyKind::Inline)
                .map_err(|_| Error::Corruption("invalid stored STS inline policy".into()))?;
        }
        if let Some(sp_json) = issued.session_policy_json.as_deref() {
            compile_policy(sp_json, PolicyKind::Session)
                .map_err(|_| Error::Corruption("invalid stored STS session policy".into()))?;
        }
        return Ok(Some(StoredStsResolution::Inline(issued)));
    }
    if let Some(sp_json) = issued.session_policy_json.as_deref() {
        compile_policy(sp_json, PolicyKind::Session)
            .map_err(|_| Error::Corruption("invalid stored STS session policy".into()))?;
    }
    Ok(Some(StoredStsResolution::Role(issued)))
}

fn build_inline_sts_principal(access: &str, issued: &Issued) -> Result<Principal> {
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
        scim_active: true,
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
        if identity.provider != crate::identity::IdentityProvider::Local {
            if self.is_ambiguous_local_idp_identity_live(&identity).await? {
                return Err(Error::Unauthorized);
            }
            if self
                .scim_enrichment_live(&identity)
                .await?
                .is_some_and(|s| !s.active)
            {
                return Err(Error::Unauthorized);
            }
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
            identity,
            role_arn: validated.role_arn.to_owned(),
            wire_role: None,
            principal_id: None,
            session_name: validated.role_session_name.to_owned(),
            expires,
            revoked: false,
            inline_policy_json: None,
            session_policy_json: validated.policy_json.map(str::to_owned),
            chain_depth: 0,
            revocation_epoch: None,
            user_revocation_gen: None,
            email_verified,
        })
        .await
    }

    pub async fn signing_session(&self, access: &str) -> Result<Option<SigningSession>> {
        let _request = self.enter()?;
        self.signing_session_inner(access).await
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
            if cached.expires_at.is_some_and(|exp| exp <= now) {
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
        let cached = self.build_cached_sts_session(access, issued, authz_role.as_ref())?;
        self.sts_cache
            .insert_if_epoch(access, Arc::clone(&cached), cache_epoch);
        Ok(Some(self.signing_session_from_cached(&cached)))
    }

    pub(crate) fn build_cached_sts_session(
        &self,
        access: &str,
        issued: Issued,
        authz_role: Option<&RoleRecord>,
    ) -> Result<Arc<CachedSigningSession>> {
        let authz_principal = match authz_role {
            Some(role) => trust::build_sts_authz_principal(access, &issued, role, true)?,
            None => build_inline_sts_principal(access, &issued)?,
        };
        let wire_caller_arn = issued.wire_caller_arn()?;
        let account_id = issued
            .wire_role
            .as_ref()
            .ok_or_else(|| Error::Corruption("missing STS wire identity".into()))?
            .account
            .clone();
        let principal = issued.principal()?.to_owned();
        let user_id = format!("{access}:{}", issued.session_name);
        Ok(Arc::new(CachedSigningSession {
            secret_key: contracts::SecretString::new(self.secret(access)),
            session_token: Some(self.token(access)),
            expires_at: Some(issued.expires),
            principal,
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
            #[cfg(test)]
            cached_at: Instant::now(),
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
                session = resolve_stored_sts_session(&|k| lookup(k), &key)?;
                Ok(())
            })?;
            let Some(res) = session else {
                return Ok(None);
            };
            match res {
                StoredStsResolution::Inline(issued) => Ok(Some((issued, None))),
                StoredStsResolution::Role(issued) => {
                    let Some(role) = authz_store.resolve_role_by_arn(&issued.role_arn)? else {
                        return Ok(None);
                    };
                    if !role.enabled {
                        return Ok(None);
                    }
                    Ok(Some((issued, Some(role))))
                }
            }
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))?
    }

    pub async fn lookup(&self, access: &str) -> Result<Option<SigningCredential>> {
        if crate::static_key::is_static_access_key(access) {
            return Ok(self.signing_session(access).await?.map(|s| s.credential));
        }
        let _permit = self.enter()?;
        self.issued(access)
            .await?
            .map(|issued| {
                Ok(SigningCredential {
                    secret_key: contracts::SecretString::new(self.secret(access)),
                    session_token: Some(self.token(access)),
                    expires_at: Some(issued.expires),
                    principal: issued.principal()?.to_owned(),
                })
            })
            .transpose()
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
        let principal = issued.principal()?.to_owned();
        if (self.quarantine.is_quarantined(&principal)
            || self.quarantine.is_quarantined(&issued.identity.subject))
            && (!contracts::iam_actions::is_read_only_s3_action(action)
                || self.quarantine.block_reads())
        {
            return Ok(false);
        }
        if let Some(inline_json) = issued.inline_policy_json.as_deref() {
            let authz_p = build_inline_sts_principal(access, &issued)?;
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
        let authz_p = trust::build_sts_authz_principal(access, &issued, &role, scim_active)?;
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
        self.commit_sts_session_revocation(access).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Config, OidcConfig,
        authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
        identity::Identity,
        session::Principal,
        test_support::CountingMemTable,
    };
    use contracts::security_shield::QuarantinedPrincipal;
    use std::time::Duration;

    const ISS: &str = "https://idp.example.test";
    const ROLE: &str = "arn:gamja:iam::root:role/data-writer";

    fn seed_writer_role(auth: &Authority, allow_write: bool) {
        let act = if allow_write {
            r#"["s3:GetObject","s3:PutObject"]"#
        } else {
            r#""s3:GetObject""#
        };
        auth.authz_store()
            .upsert_namespace(
                &ActorAuthority::root(),
                UpsertNamespaceInput {
                    namespace: "root".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
        auth.authz_store()
            .upsert_role(
                &ActorAuthority::root(),
                UpsertRoleInput {
                    namespace: "root".into(),
                    name: "data-writer".into(),
                    description: None,
                    trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                    attached_policies: vec![],
                    inline_policy_json: Some(format!(
                        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":{act},"Resource":"arn:aws:s3:::finance/*"}}]}}"#
                    )),
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();
    }

    async fn test_auth(store: Arc<CountingMemTable>) -> Arc<Authority> {
        let mut cfg = Config::new("https://auth.example.test").unwrap();
        cfg.providers.oidc = Some(OidcConfig::new(ISS, "console"));
        cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        let auth = Authority::new(store.into_client(), cfg).await.unwrap();
        seed_writer_role(&auth, true);
        auth
    }

    fn seed_issued(auth: &Authority, idx: u8, sub: &str, expires: u64) -> String {
        let access = format!("ASIA{idx:016X}");
        let issued = Issued {
            operator_revision: None,
            identity: Identity {
                issuer: ISS.into(),
                subject: sub.into(),
                ..Default::default()
            },
            role_arn: ROLE.into(),
            wire_role: None,
            principal_id: None,
            session_name: "sess-1".into(),
            expires,
            revoked: false,
            inline_policy_json: None,
            session_policy_json: None,
            chain_depth: 0,
            revocation_epoch: None,
            user_revocation_gen: None,
            email_verified: None,
        };
        auth.records
            .save(&key(&access).unwrap(), &records::encode(&issued).unwrap())
            .unwrap();
        access
    }

    #[tokio::test]
    async fn signing_session_cache_hits_invalidation_quarantine_and_expiry() -> Result<()> {
        let store = Arc::new(CountingMemTable::default());
        let auth = test_auth(Arc::clone(&store)).await;
        let admin = auth.create_session(Principal::LocalAdmin).await?;
        let ak = seed_issued(&auth, 1, "alice", crate::now()? + 600);

        let before_reads = auth.records.inline_calls();
        let s1 = auth.signing_session(&ak).await?.unwrap();
        let s2 = auth.signing_session(&ak).await?.unwrap();
        assert_eq!(auth.records.inline_calls(), before_reads + 1);
        assert_eq!(s1.credential.secret_key, s2.credential.secret_key);
        assert!(Arc::ptr_eq(&s1.payload, &s2.payload));
        assert!(std::ptr::eq(
            s1.authz_principal().unwrap(),
            s2.authz_principal().unwrap()
        ));
        use contracts::iam_actions::s3 as s3_actions;
        assert!(s2.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::finance/doc.csv")?);

        // Live quarantine & block_reads enforced on cache hit without extra StateStore reads.
        auth.quarantine_principal(QuarantinedPrincipal {
            target: contracts::security_shield::QuarantineTarget {
                principal_id: "alice".into(),
                reason: "ransomware".into(),
                worm_lock_id: None,
            },
            incident_id: "inc-1".into(),
            quarantined_at_ms: 1_000,
            quarantined_by: "test".into(),
        })?;
        let q = auth.signing_session(&ak).await?.unwrap();
        assert!(
            auth.records.inline_calls() == before_reads + 1
                && q.is_quarantined()
                && q.check_quarantine(s3_actions::PUT_OBJECT).is_err()
        );
        assert!(!q.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::finance/doc.csv")?);
        assert!(q.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::finance/doc.csv")?);
        auth.set_quarantine_block_reads(true);
        assert!(
            !auth
                .signing_session(&ak)
                .await?
                .unwrap()
                .allows(s3_actions::GET_OBJECT, "arn:aws:s3:::finance/doc.csv")?
        );
        assert!(auth.unquarantine_principal("alice").is_some());
        assert!(
            auth.signing_session(&ak)
                .await?
                .unwrap()
                .allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::finance/doc.csv")?
        );

        // Role update & revoke immediately invalidate cache; TTL expiry triggers refresh.
        seed_writer_role(&auth, false);
        auth.sts_cache.invalidate_role(ROLE);
        let s3 = auth.signing_session(&ak).await?.unwrap();
        assert!(!Arc::ptr_eq(&s1.payload, &s3.payload));
        assert!(
            auth.records.inline_calls() == before_reads + 2
                && s3.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::finance/doc.csv")?
                && !s3.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::finance/doc.csv")?
        );

        auth.sts_cache.set_ttl(Duration::from_millis(20));
        tokio::time::sleep(Duration::from_millis(35)).await;
        assert!(
            auth.signing_session(&ak).await?.is_some()
                && auth.records.inline_calls() == before_reads + 3
        );
        auth.sts_cache.set_ttl(Duration::from_secs(5));

        auth.revoke(&admin.cookie, &admin.csrf_token, &ak).await?;
        assert!(
            auth.signing_session(&ak).await?.is_none()
                && auth.records.inline_calls() == before_reads + 4
        );

        // Credential expiry rejects on cache hit even inside cache TTL.
        let short = seed_issued(&auth, 4, "alice", crate::now()? + 1);
        assert!(
            auth.signing_session(&short).await?.is_some()
                && auth.records.inline_calls() == before_reads + 5
        );
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(
            auth.signing_session(&short).await?.is_none()
                && auth.records.inline_calls() == before_reads + 5
        );

        for i in 10..90u8 {
            let a = seed_issued(&auth, i, "alice", crate::now()? + 600);
            assert!(auth.signing_session(&a).await?.is_some());
        }
        assert!(auth.sts_cache.len() <= cache::MAX_STS_SESSION_CACHE_CAPACITY);
        Ok(())
    }

    #[tokio::test]
    async fn signing_session_warm_hits_share_large_policies_claims_and_isolate_secrets()
    -> Result<()> {
        use contracts::iam_actions::s3 as s3_actions;

        let store = Arc::new(CountingMemTable::default());
        let auth = test_auth(Arc::clone(&store)).await;
        let session_resources = (0..24)
            .map(|i| format!(r#""arn:aws:s3:::finance/prefix-{i:02}/*""#))
            .collect::<Vec<_>>()
            .join(",");
        let session_policy = format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"s3:GetObject","Resource":["arn:aws:s3:::finance/*", {session_resources}]}}]}}"#
        );
        let inline_resources = (0..120)
            .map(|i| format!(r#""arn:aws:s3:::finance/inline-{i:03}/*""#))
            .collect::<Vec<_>>()
            .join(",");
        let inline_policy = format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"s3:GetObject","Resource":["arn:aws:s3:::finance/*", {inline_resources}]}}]}}"#
        );
        let mut claims = std::collections::BTreeMap::new();
        for idx in 0..4 {
            claims.insert(format!("dept_{idx}"), vec!["v".repeat(1024); 4]);
        }

        // Role-backed session with a large session policy and large principal claims.
        let role_ak = "ASIA00000000000000AA".to_owned();
        let role_issued = Issued {
            operator_revision: None,
            identity: Identity {
                issuer: ISS.into(),
                subject: "alice".into(),
                claims: claims.clone(),
                ..Default::default()
            },
            role_arn: ROLE.into(),
            wire_role: None,
            principal_id: None,
            session_name: "sess-large".into(),
            expires: crate::now()? + 600,
            revoked: false,
            inline_policy_json: None,
            session_policy_json: Some(session_policy),
            chain_depth: 0,
            revocation_epoch: None,
            user_revocation_gen: None,
            email_verified: Some(true),
        };
        auth.records
            .save(&key(&role_ak)?, &records::encode(&role_issued)?)?;

        let before = auth.records.inline_calls();
        let mut s1 = auth.signing_session(&role_ak).await?.unwrap();
        let s2 = auth.signing_session(&role_ak).await?.unwrap();
        let s3 = auth.signing_session(&role_ak).await?.unwrap();
        assert_eq!(auth.records.inline_calls(), before + 1);

        // Warm hits share the exact immutable payload allocation (policy JSON & Principal).
        assert!(Arc::ptr_eq(&s1.payload, &s2.payload));
        assert!(Arc::ptr_eq(&s1.payload, &s3.payload));
        assert_eq!(Arc::strong_count(&s1.payload), 4); // cache + s1 + s2 + s3
        assert_eq!(
            s1.session_policy_json().unwrap().as_ptr(),
            s2.session_policy_json().unwrap().as_ptr()
        );
        assert!(std::ptr::eq(
            s1.authz_principal().unwrap(),
            s2.authz_principal().unwrap()
        ));
        assert!(s2.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::finance/doc.csv")?);
        assert!(!s2.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::finance/doc.csv")?);

        // Secret redaction & per-session lifetime isolation: taking s1's secret does not
        // affect s2 or authorization via the shared non-secret payload.
        assert_eq!(
            format!("{:?}", s1.credential.secret_key),
            contracts::secret::REDACTED
        );
        assert_eq!(
            format!("{}", s1.credential.secret_key),
            contracts::secret::REDACTED
        );
        let taken = std::mem::take(&mut s1.credential.secret_key);
        assert!(!taken.is_empty());
        assert!(s1.credential.secret_key.is_empty());
        assert_eq!(s2.credential.secret_key, taken);
        assert!(s1.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::finance/doc.csv")?);

        // Cache invalidation drops the cached entry while surviving sessions hold only
        // the non-secret payload Arc.
        drop(s3);
        drop(s2);
        assert_eq!(Arc::strong_count(&s1.payload), 2); // cache + s1
        auth.sts_cache.invalidate_access(&role_ak);
        assert_eq!(Arc::strong_count(&s1.payload), 1); // only s1

        // Inline-policy session shares inline_policy_json pointer identity on warm hits.
        let inline_ak = "ASIA00000000000000BB".to_owned();
        let inline_issued = Issued {
            operator_revision: None,
            identity: Identity {
                issuer: ISS.into(),
                subject: "bob".into(),
                claims,
                ..Default::default()
            },
            role_arn: ROLE.into(),
            wire_role: None,
            principal_id: None,
            session_name: "sess-inline".into(),
            expires: crate::now()? + 600,
            revoked: false,
            inline_policy_json: Some(inline_policy),
            session_policy_json: None,
            chain_depth: 0,
            revocation_epoch: None,
            user_revocation_gen: None,
            email_verified: None,
        };
        auth.records
            .save(&key(&inline_ak)?, &records::encode(&inline_issued)?)?;

        let i1 = auth.signing_session(&inline_ak).await?.unwrap();
        let i2 = auth.signing_session(&inline_ak).await?.unwrap();
        assert!(Arc::ptr_eq(&i1.payload, &i2.payload));
        assert_eq!(
            i1.inline_policy_json().unwrap().as_ptr(),
            i2.inline_policy_json().unwrap().as_ptr()
        );
        assert!(std::ptr::eq(
            i1.authz_principal().unwrap(),
            i2.authz_principal().unwrap()
        ));
        Ok(())
    }

    #[test]
    fn validated_assume_role_input_enforces_field_and_duration_bounds() {
        let valid_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#;
        let max_ext_id = "e".repeat(MAX_EXTERNAL_ID_LEN);
        let too_long_ext_id = "e".repeat(MAX_EXTERNAL_ID_LEN + 1);

        let ok = ValidatedAssumeRoleInput::from_assume_role(assume::AssumeRoleRequest {
            role_arn: ROLE,
            role_session_name: "ab",
            duration_seconds: Some(MIN_SESSION_SECS),
            policy_json: Some(valid_policy),
            external_id: Some(&max_ext_id),
            ..assume::AssumeRoleRequest::default()
        })
        .unwrap();
        assert_eq!(ok.role_arn, ROLE);
        assert_eq!(ok.role_session_name, "ab");
        assert_eq!(ok.external_id, Some(max_ext_id.as_str()));

        let bad_role = ValidatedAssumeRoleInput::from_assume_role(assume::AssumeRoleRequest {
            role_arn: "not-a-role-arn",
            role_session_name: "sess-1",
            ..assume::AssumeRoleRequest::default()
        })
        .unwrap_err();
        assert!(
            matches!(bad_role, Error::InvalidArgument(ref msg) if msg == "invalid STS RoleArn")
        );

        for bad_session in ["a", &"s".repeat(65), "bad/name", "bad name"] {
            let err = ValidatedAssumeRoleInput::from_assume_role(assume::AssumeRoleRequest {
                role_arn: ROLE,
                role_session_name: bad_session,
                ..assume::AssumeRoleRequest::default()
            })
            .unwrap_err();
            assert!(
                matches!(err, Error::InvalidArgument(ref msg) if msg == "invalid STS duration or role session name"),
                "expected InvalidArgument for session name {bad_session:?}, got {err:?}"
            );
        }

        let bad_policy = ValidatedAssumeRoleInput::from_assume_role(assume::AssumeRoleRequest {
            role_arn: ROLE,
            role_session_name: "sess-1",
            policy_json: Some("{invalid json"),
            ..assume::AssumeRoleRequest::default()
        })
        .unwrap_err();
        assert!(matches!(bad_policy, Error::InvalidArgument(_)));

        for bad_ext in ["", too_long_ext_id.as_str(), "bad\nid", "bad\0id"] {
            let err = ValidatedAssumeRoleInput::from_assume_role(assume::AssumeRoleRequest {
                role_arn: ROLE,
                role_session_name: "sess-1",
                external_id: Some(bad_ext),
                ..assume::AssumeRoleRequest::default()
            })
            .unwrap_err();
            assert!(
                matches!(err, Error::InvalidArgument(ref msg) if msg == "invalid STS ExternalId"),
                "expected invalid STS ExternalId for {bad_ext:?}, got {err:?}"
            );
        }

        let expected_bad_policy_msg = match compile_policy("{invalid json", PolicyKind::Session) {
            Err(Error::InvalidArgument(msg)) => msg,
            other => panic!("expected InvalidArgument from compile_policy, got {other:?}"),
        };

        for (bad_arn, expected_msg) in [
            ("not-a-role-arn", "ARN must begin with 'arn:'"),
            ("arn:gamja:s3:::not-a-role", "expected IAM role ARN"),
            (
                "arn:gamja:iam::root:user/alice",
                "expected IAM role/<name> ARN",
            ),
            (
                "arn:gamja:iam::root:policy/read-only",
                "expected IAM role/<name> ARN",
            ),
        ] {
            let web_bad_role =
                ValidatedAssumeRoleInput::from_web_identity(&VerifiedWebIdentityInput {
                    identity: Identity::default(),
                    token_exp: 9999,
                    email_verified: None,
                    role_arn: bad_arn,
                    session_name: "sess-1",
                    duration_seconds: None,
                    session_policy_json: None,
                    tags: &[],
                    transitive_tag_keys: &[],
                    source_identity: None,
                })
                .unwrap_err();
            assert!(
                matches!(web_bad_role, Error::InvalidArgument(ref msg) if msg == expected_msg),
                "expected {expected_msg:?} for web-identity ARN {bad_arn:?}, got {web_bad_role:?}"
            );
        }

        // Multi-invalid-field precedence: AssumeRole checks ARN -> session name -> policy -> ExternalId.
        let assume_arn_first =
            ValidatedAssumeRoleInput::from_assume_role(assume::AssumeRoleRequest {
                role_arn: "not-a-role-arn",
                role_session_name: "x",
                policy_json: Some("{invalid json"),
                external_id: Some(""),
                ..assume::AssumeRoleRequest::default()
            })
            .unwrap_err();
        assert!(
            matches!(assume_arn_first, Error::InvalidArgument(ref msg) if msg == "invalid STS RoleArn")
        );

        let assume_session_before_policy =
            ValidatedAssumeRoleInput::from_assume_role(assume::AssumeRoleRequest {
                role_arn: ROLE,
                role_session_name: "x",
                policy_json: Some("{invalid json"),
                external_id: Some(""),
                ..assume::AssumeRoleRequest::default()
            })
            .unwrap_err();
        assert!(
            matches!(assume_session_before_policy, Error::InvalidArgument(ref msg) if msg == "invalid STS duration or role session name")
        );

        let assume_policy_before_ext =
            ValidatedAssumeRoleInput::from_assume_role(assume::AssumeRoleRequest {
                role_arn: ROLE,
                role_session_name: "sess-1",
                policy_json: Some("{invalid json"),
                external_id: Some(""),
                ..assume::AssumeRoleRequest::default()
            })
            .unwrap_err();
        assert!(
            matches!(assume_policy_before_ext, Error::InvalidArgument(ref msg) if msg == &expected_bad_policy_msg)
        );

        // Multi-invalid-field precedence: WebIdentity checks session name -> policy -> ARN.
        let web_session_first =
            ValidatedAssumeRoleInput::from_web_identity(&VerifiedWebIdentityInput {
                identity: Identity::default(),
                token_exp: 9999,
                email_verified: None,
                role_arn: "not-a-role-arn",
                session_name: "x",
                duration_seconds: None,
                session_policy_json: Some("{invalid json"),
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            })
            .unwrap_err();
        assert!(
            matches!(web_session_first, Error::InvalidArgument(ref msg) if msg == "invalid STS duration or role session name")
        );

        let web_policy_before_arn =
            ValidatedAssumeRoleInput::from_web_identity(&VerifiedWebIdentityInput {
                identity: Identity::default(),
                token_exp: 9999,
                email_verified: None,
                role_arn: "not-a-role-arn",
                session_name: "sess-1",
                duration_seconds: None,
                session_policy_json: Some("{invalid json"),
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            })
            .unwrap_err();
        assert!(
            matches!(web_policy_before_arn, Error::InvalidArgument(ref msg) if msg == &expected_bad_policy_msg)
        );

        let mut role = RoleRecord {
            namespace: "root".into(),
            name: "data-writer".into(),
            description: None,
            trust_policy_json: String::new(),
            attached_policies: vec![],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 1800,
            allow_console_admin: false,
            enabled: true,
            created_at: 0,
            updated_at: 0,
        };

        let defaulted = ValidatedAssumeRoleInput::from_assume_role(assume::AssumeRoleRequest {
            role_arn: ROLE,
            role_session_name: "sess-1",
            duration_seconds: None,
            ..assume::AssumeRoleRequest::default()
        })
        .unwrap();
        assert_eq!(defaulted.effective_duration(&role).unwrap(), 1800);
        role.max_session_secs = 7200;
        assert_eq!(
            defaulted.effective_duration(&role).unwrap(),
            DEFAULT_SESSION_SECS
        );

        let clamped = ValidatedAssumeRoleInput::from_assume_role(assume::AssumeRoleRequest {
            role_arn: ROLE,
            role_session_name: "sess-1",
            duration_seconds: Some(MAX_SESSION_SECS),
            ..assume::AssumeRoleRequest::default()
        })
        .unwrap();
        assert_eq!(clamped.effective_duration(&role).unwrap(), 7200);

        for invalid_dur in [MIN_SESSION_SECS - 1, MAX_SESSION_SECS + 1] {
            let input = ValidatedAssumeRoleInput::from_assume_role(assume::AssumeRoleRequest {
                role_arn: ROLE,
                role_session_name: "sess-1",
                duration_seconds: Some(invalid_dur),
                ..assume::AssumeRoleRequest::default()
            })
            .unwrap();
            let err = input.effective_duration(&role).unwrap_err();
            assert!(
                matches!(err, Error::InvalidArgument(ref msg) if msg == "invalid STS duration or role session name"),
                "expected duration error for {invalid_dur}, got {err:?}"
            );
        }
    }

    type GetItemHook = Arc<dyn Fn(&str) -> Result<()> + Send + Sync>;

    #[derive(Default)]
    struct RoleLookupProbeTable {
        inner: CountingMemTable,
        on_get_item: parking_lot::Mutex<Option<GetItemHook>>,
    }

    impl RoleLookupProbeTable {
        fn into_client(self: &Arc<Self>) -> contracts::table::PlatformTableClient {
            contracts::table::PlatformTableClient::from_unified(Arc::clone(self))
        }

        fn set_get_item_hook(&self, hook: Option<GetItemHook>) {
            *self.on_get_item.lock() = hook;
        }
    }

    impl contracts::table::TablePort for RoleLookupProbeTable {
        fn put_item(
            &self,
            req: &contracts::table::PutItemReq,
        ) -> Result<contracts::table::PutItemResp> {
            self.inner.put_item(req)
        }
        fn get_item(
            &self,
            req: &contracts::table::GetItemReq,
        ) -> Result<contracts::table::GetItemResp> {
            let hook = self.on_get_item.lock().clone();
            if let Some(hook) = hook {
                let key_repr = format!("{:?}", req.key);
                hook(&key_repr)?;
            }
            self.inner.get_item(req)
        }
        fn update_item(
            &self,
            req: &contracts::table::UpdateItemReq,
        ) -> Result<contracts::table::UpdateItemResp> {
            self.inner.update_item(req)
        }
        fn delete_item(
            &self,
            req: &contracts::table::DeleteItemReq,
        ) -> Result<contracts::table::DeleteItemResp> {
            self.inner.delete_item(req)
        }
        fn query(&self, req: &contracts::table::QueryReq) -> Result<contracts::table::QueryResp> {
            self.inner.query(req)
        }
        fn batch_get(
            &self,
            req: &contracts::table::BatchGetReq,
        ) -> Result<contracts::table::BatchGetResp> {
            self.inner.batch_get(req)
        }
        fn batch_write(
            &self,
            req: &contracts::table::BatchWriteReq,
        ) -> Result<contracts::table::BatchWriteResp> {
            self.inner.batch_write(req)
        }
        fn transact_write(
            &self,
            req: &contracts::table::TransactWriteReq,
        ) -> Result<contracts::table::TransactWriteResp> {
            self.inner.transact_write(req)
        }
        fn prepare_transact_item(
            &self,
            req: &contracts::table::PrepareTransactReq,
        ) -> Result<contracts::table::PrepareTransactResp> {
            self.inner.prepare_transact_item(req)
        }
        fn commit_transact(&self, req: &contracts::table::CommitTransactReq) -> Result<()> {
            self.inner.commit_transact(req)
        }
        fn abort_transact(&self, req: &contracts::table::AbortTransactReq) -> Result<()> {
            self.inner.abort_transact(req)
        }
        fn table_metrics(
            &self,
            table_id: contracts::table::TableId,
        ) -> Result<contracts::table::TableMetricsSnapshot> {
            self.inner.table_metrics(table_id)
        }
    }

    impl contracts::table::PartitionDirectoryPort for RoleLookupProbeTable {
        fn get_table_schema(
            &self,
            table_id: contracts::table::TableId,
        ) -> Result<contracts::table::TableSchema> {
            self.inner.get_table_schema(table_id)
        }
        fn get_table_schema_by_name(
            &self,
            name: &contracts::table::TableName,
        ) -> Result<contracts::table::TableSchema> {
            self.inner.get_table_schema_by_name(name)
        }
        fn get_directory(
            &self,
            table_id: contracts::table::TableId,
        ) -> Result<contracts::table::PartitionDirectorySnapshot> {
            self.inner.get_directory(table_id)
        }
        fn route_key(
            &self,
            table_id: contracts::table::TableId,
            pk_bytes: &[u8],
        ) -> Result<contracts::table::PartitionRange> {
            self.inner.route_key(table_id, pk_bytes)
        }
        fn is_platform_managed_table(&self, table_id: contracts::table::TableId) -> Option<bool> {
            self.inner.is_platform_managed_table(table_id)
        }
    }

    impl contracts::table::PlatformTableEnsurePort for RoleLookupProbeTable {
        fn ensure_platform_tables(
            &self,
            req: &contracts::table::EnsurePlatformTablesRequest,
        ) -> Result<contracts::table::EnsurePlatformTablesReply> {
            self.inner.ensure_platform_tables(req)
        }
    }

    async fn probed_test_auth(store: Arc<RoleLookupProbeTable>) -> Arc<Authority> {
        let mut cfg = Config::new("https://auth.example.test").unwrap();
        cfg.providers.oidc = Some(OidcConfig::new(ISS, "console"));
        cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        let auth = Authority::new(store.into_client(), cfg).await.unwrap();
        seed_writer_role(&auth, true);
        auth
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cold_sts_and_static_key_role_resolution_run_in_bounded_blocking_lane() -> Result<()> {
        let store = Arc::new(RoleLookupProbeTable::default());
        let auth = probed_test_auth(Arc::clone(&store)).await;
        let caller_thread = std::thread::current().id();
        let initial_permits = auth.state_slots.available_permits();

        let sts_ak = seed_issued(&auth, 0x31, "bob", crate::now()? + 600);
        let static_key = auth
            .create_static_key_as_root(crate::static_key::CreateStaticKeyRequest {
                name: "role-static".into(),
                description: "blocking-lane-test".into(),
                namespace: None,
                role_arn: Some(ROLE.into()),
                policy_json: None,
                expires_at: None,
            })
            .await?;

        let observed = Arc::new(parking_lot::Mutex::new(
            Vec::<(std::thread::ThreadId, usize)>::new(),
        ));
        let observed_hook = Arc::clone(&observed);
        let slots_hook = Arc::clone(&auth.state_slots);
        store.set_get_item_hook(Some(Arc::new(move |key_repr| {
            if key_repr.contains("role/data-writer") {
                observed_hook
                    .lock()
                    .push((std::thread::current().id(), slots_hook.available_permits()));
            }
            Ok(())
        })));

        // 1. Cold STS role-backed lookup must execute role resolution in the bounded blocking lane.
        store.inner.reset_read_counts();
        let sts_cold = auth
            .signing_session(&sts_ak)
            .await?
            .expect("cold STS session");
        let sts_reads = std::mem::take(&mut *observed.lock());
        assert_eq!(
            sts_reads.len(),
            1,
            "expected exactly one role-store read for cold STS"
        );
        assert_ne!(
            sts_reads[0].0, caller_thread,
            "cold STS role resolution must not run on the async caller thread"
        );
        assert_eq!(
            sts_reads[0].1,
            initial_permits - 1,
            "cold STS role resolution must hold a state_slots blocking permit"
        );
        assert_eq!(auth.state_slots.available_permits(), initial_permits);
        assert!(sts_cold.allows(
            contracts::iam_actions::s3::PUT_OBJECT,
            "arn:aws:s3:::finance/doc.csv",
        )?);
        observed.lock().clear();

        // Warm STS cache hit must not touch storage or the role store.
        let reads_after_cold = store.inner.read_calls();
        let sts_warm = auth
            .signing_session(&sts_ak)
            .await?
            .expect("warm STS session");
        assert_eq!(store.inner.read_calls(), reads_after_cold);
        assert!(observed.lock().is_empty());
        assert!(Arc::ptr_eq(&sts_cold.payload, &sts_warm.payload));

        // 2. Cold static-key role-backed lookup must also execute in the bounded blocking lane.
        let sk_cold = auth
            .signing_session(&static_key.access_key)
            .await?
            .expect("cold static-key session");
        let sk_reads = std::mem::take(&mut *observed.lock());
        assert_eq!(
            sk_reads.len(),
            1,
            "expected exactly one role-store read for cold static key"
        );
        assert_ne!(
            sk_reads[0].0, caller_thread,
            "cold static-key role resolution must not run on the async caller thread"
        );
        assert_eq!(
            sk_reads[0].1,
            initial_permits - 1,
            "cold static-key role resolution must hold a state_slots blocking permit"
        );
        assert_eq!(auth.state_slots.available_permits(), initial_permits);
        assert!(sk_cold.allows(
            contracts::iam_actions::s3::PUT_OBJECT,
            "arn:aws:s3:::finance/doc.csv",
        )?);

        store.set_get_item_hook(None);
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cold_sts_role_resolution_error_and_disabled_or_missing_role_outcomes() -> Result<()> {
        let store = Arc::new(RoleLookupProbeTable::default());
        let auth = probed_test_auth(Arc::clone(&store)).await;
        let ak = seed_issued(&auth, 0x32, "carol", crate::now()? + 600);

        // 1. Backend error during role-store read propagates and does not cache the session.
        store.set_get_item_hook(Some(Arc::new(|key_repr| {
            if key_repr.contains("role/data-writer") {
                return Err(Error::backend_message("injected role-store failure"));
            }
            Ok(())
        })));
        let err = auth
            .signing_session(&ak)
            .await
            .err()
            .expect("expected backend error from role-store lookup");
        assert!(
            matches!(err, Error::Backend(_)),
            "expected backend error from role-store lookup, got {err:?}"
        );
        store.set_get_item_hook(None);

        // 2. Saturated state_slots rejects fail-closed before touching the role store.
        let held = auth
            .state_slots
            .clone()
            .acquire_many_owned(auth.state_slots.available_permits() as u32)
            .await
            .unwrap();
        let before_role_reads = store.inner.get_calls_matching("role/data-writer");
        let busy = auth
            .signing_session(&ak)
            .await
            .err()
            .expect("expected ResourceExhausted when state_slots saturated");
        assert!(matches!(busy, Error::ResourceExhausted(_)));
        assert_eq!(
            store.inner.get_calls_matching("role/data-writer"),
            before_role_reads
        );
        drop(held);

        // 3. Disabled role resolves to Ok(None).
        auth.authz_store().upsert_role(
            &ActorAuthority::root(),
            UpsertRoleInput {
                namespace: "root".into(),
                name: "data-writer".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: false,
            },
        )?;
        assert!(auth.signing_session(&ak).await?.is_none());

        // 4. Missing/deleted role resolves to Ok(None).
        auth.authz_store()
            .delete_role(&ActorAuthority::root(), "root", "data-writer")?;
        assert!(auth.signing_session(&ak).await?.is_none());
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cold_sts_role_resolution_holds_blocking_permit_across_caller_drop() -> Result<()> {
        struct GateGuard {
            gate: Arc<(parking_lot::Mutex<bool>, parking_lot::Condvar)>,
        }
        impl GateGuard {
            fn release(&self) {
                let mut released = self.gate.0.lock();
                if !*released {
                    *released = true;
                    self.gate.1.notify_all();
                }
            }
        }
        impl Drop for GateGuard {
            fn drop(&mut self) {
                self.release();
            }
        }

        let store = Arc::new(RoleLookupProbeTable::default());
        let auth = probed_test_auth(Arc::clone(&store)).await;
        let initial_permits = auth.state_slots.available_permits();
        let ak = seed_issued(&auth, 0x33, "dave", crate::now()? + 600);

        let async_thread = std::thread::current().id();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let entered_tx = Arc::new(parking_lot::Mutex::new(Some(entered_tx)));
        let gate = Arc::new((parking_lot::Mutex::new(false), parking_lot::Condvar::new()));
        let gate_guard = GateGuard {
            gate: Arc::clone(&gate),
        };
        let gate_hook = Arc::clone(&gate);

        store.set_get_item_hook(Some(Arc::new(move |key_repr| {
            if key_repr.contains("role/data-writer") {
                assert_ne!(
                    std::thread::current().id(),
                    async_thread,
                    "cold STS role lookup must not execute on the async caller thread"
                );
                if let Some(tx) = entered_tx.lock().take() {
                    let _ = tx.send(());
                }
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                let mut released = gate_hook.0.lock();
                while !*released {
                    if gate_hook.1.wait_until(&mut released, deadline).timed_out() {
                        return Err(Error::conflict(
                            "role-store lookup gate was not released before timeout",
                        ));
                    }
                }
            }
            Ok(())
        })));

        let mut fut = Box::pin(auth.signing_session(&ak));
        tokio::select! {
            res = &mut fut => panic!(
                "signing_session returned before role gate opened: {:?}",
                res.map(|s| s.is_some())
            ),
            res = tokio::time::timeout(Duration::from_secs(5), entered_rx) => {
                res.expect("timed out waiting for blocking worker to enter role-store lookup")
                    .expect("blocking worker entered role-store lookup");
            }
        }

        // Cancel the async caller while the blocking worker is still inside resolve_role_by_arn.
        drop(fut);
        tokio::task::yield_now().await;
        assert_eq!(
            auth.state_slots.available_permits(),
            initial_permits - 1,
            "state_slots permit must remain held until the blocking role lookup finishes"
        );

        // Unblock the role-store lookup and verify the permit is released upon completion.
        gate_guard.release();
        let all_permits = tokio::time::timeout(
            Duration::from_secs(5),
            auth.state_slots.acquire_many(initial_permits as u32),
        )
        .await
        .expect("blocking worker did not release state_slots permit in time")
        .expect("state_slots semaphore closed");
        drop(all_permits);
        assert_eq!(auth.state_slots.available_permits(), initial_permits);

        store.set_get_item_hook(None);
        Ok(())
    }

    #[tokio::test]
    async fn verify_web_identity_principal_enforces_trust_and_performs_zero_session_writes() {
        use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
        use jsonwebtoken::{Algorithm, EncodingKey, Header};
        use serde_json::json;
        use std::sync::atomic::Ordering;

        let idp = crate::test_support::MockOidcIdp::start().await;
        let table = Arc::new(CountingMemTable::default());
        let mut cfg = Config::new("https://auth.example.test").unwrap();
        cfg.network.allow_insecure_loopback = true;
        cfg.providers.oidc = Some(idp.oidc_config());
        let auth = Authority::new(table.into_client(), cfg).await.unwrap();

        let actor = ActorAuthority::root();
        auth.authz_store()
            .upsert_namespace(
                &actor,
                UpsertNamespaceInput {
                    namespace: "tenant-ro".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
        let trusted_role = "arn:gamja:iam::tenant-ro:role/kv-reader";
        auth.authz_store()
            .upsert_role(
                &actor,
                UpsertRoleInput {
                    namespace: "tenant-ro".into(),
                    name: "kv-reader".into(),
                    description: None,
                    trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":["alice"]}}}]}"#.into(),
                    attached_policies: vec![],
                    inline_policy_json: None,
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();
        let untrusted_role = "arn:gamja:iam::tenant-ro:role/denied-role";
        auth.authz_store()
            .upsert_role(
                &actor,
                UpsertRoleInput {
                    namespace: "tenant-ro".into(),
                    name: "denied-role".into(),
                    description: None,
                    trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":["someone-else"]}}}]}"#.into(),
                    attached_policies: vec![],
                    inline_policy_json: None,
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();

        // Arm fail-on-write and fail-on-transact traps to prove zero session writes occur.
        table.fail_next_write.store(true, Ordering::Release);
        table.fail_next_transact.store(true, Ordering::Release);

        // 1. Valid JWT succeeds with zero table writes and binds the exact namespace/role/sub.
        let valid_jwt = idp.sign_jwt("alice", &["devs"]);
        let principal = auth
            .verify_web_identity_principal(trusted_role, &valid_jwt, "gw-kvstore")
            .await
            .expect("valid JWT must verify cleanly without any session write");
        assert_eq!(principal.namespace(), "tenant-ro");
        assert_eq!(principal.role_name(), Some("kv-reader"));
        assert_eq!(principal.sub(), Some("alice"));
        assert_eq!(
            principal.arn(),
            "arn:gamja:sts::tenant-ro:assumed-role/kv-reader/gw-kvstore"
        );
        assert!(
            table.fail_next_write.load(Ordering::Acquire),
            "verify_web_identity_principal must not call put/update/delete/batch_write"
        );
        assert!(
            table.fail_next_transact.load(Ordering::Acquire),
            "verify_web_identity_principal must not call transact_write"
        );

        let now = model::time::now_secs();
        let sign_custom = |key: &SigningKey, claims: serde_json::Value| -> String {
            let mut h = Header::new(Algorithm::EdDSA);
            h.kid = Some("k1".into());
            let der = key.to_pkcs8_der().unwrap();
            jsonwebtoken::encode(&h, &claims, &EncodingKey::from_ed_der(der.as_bytes())).unwrap()
        };

        // 2. Bad signature (signed with a different Ed25519 key) -> Unauthorized.
        let wrong_key = SigningKey::from_bytes(&[99u8; 32]);
        let bad_sig_jwt = sign_custom(
            &wrong_key,
            json!({"iss": idp.issuer, "sub": "alice", "aud": "console", "iat": now - 1, "exp": now + 600}),
        );
        assert!(matches!(
            auth.verify_web_identity_principal(trusted_role, &bad_sig_jwt, "gw-kvstore")
                .await,
            Err(Error::Unauthorized)
        ));

        // 3. Wrong audience (signed with real IdP key [7u8; 32]) -> Unauthorized.
        let real_key = SigningKey::from_bytes(&[7u8; 32]);
        let wrong_aud_jwt = sign_custom(
            &real_key,
            json!({"iss": idp.issuer, "sub": "alice", "aud": "other-app", "iat": now - 1, "exp": now + 600}),
        );
        assert!(matches!(
            auth.verify_web_identity_principal(trusted_role, &wrong_aud_jwt, "gw-kvstore")
                .await,
            Err(Error::Unauthorized)
        ));

        // 4. Expired token -> Unauthorized.
        let expired_jwt = sign_custom(
            &real_key,
            json!({"iss": idp.issuer, "sub": "alice", "aud": "console", "iat": now - 600, "exp": now - 10}),
        );
        assert!(matches!(
            auth.verify_web_identity_principal(trusted_role, &expired_jwt, "gw-kvstore")
                .await,
            Err(Error::Unauthorized)
        ));

        // 5. Untrusted role (valid JWT for alice, role trust only allows someone-else) -> Unauthorized.
        assert!(matches!(
            auth.verify_web_identity_principal(untrusted_role, &valid_jwt, "gw-kvstore")
                .await,
            Err(Error::Unauthorized)
        ));

        // Confirm traps were never tripped across all failure paths either.
        assert!(table.fail_next_write.load(Ordering::Acquire));
        assert!(table.fail_next_transact.load(Ordering::Acquire));
    }
}
