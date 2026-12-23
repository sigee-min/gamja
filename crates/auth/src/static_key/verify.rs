#![forbid(unsafe_code)]
//! Signing-session verification, policy resolution, and cache hydration for `AKIA...` static keys.

use super::{StaticKeyRecord, compile_policy_json, is_static_access_key, static_storage_key};
use crate::{
    Authority,
    authz::AuthzStore,
    identity::{IdentityProvider, Registration, RegistrationDomain},
    records,
    sts::{CachedSigningSession, SigningCredential, SigningSession, SigningSessionPayload},
    table_store::AuthTable,
};
use contracts::authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind};
use model::{Error, Result};
use std::sync::Arc;

const DENY_ALL_POLICY_JSON: &str =
    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}"#;

pub(crate) struct ResolvedStaticKey {
    pub(crate) record: StaticKeyRecord,
    pub(crate) inline_policy_json: Option<String>,
    pub(crate) session_policy_json: Option<String>,
    pub(crate) authz_principal: Principal,
}

impl Authority {
    /// Resolve and cache an `AKIA...` static IAM access key signing session on cache miss.
    ///
    /// Callers must already hold `self.enter()` admission and have checked `self.sts_cache`.
    pub(crate) async fn static_key_signing_session(
        &self,
        access: &str,
    ) -> Result<Option<SigningSession>> {
        if !is_static_access_key(access) {
            return Ok(None);
        }

        let cache_epoch = self.sts_cache.epoch();
        let storage_key = static_storage_key(access)?;
        let permit = self
            .state_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority state workers busy".into()))?;
        let store = self.records.clone();
        let authz_store = self.authz_store.clone();
        let access_owned = access.to_owned();

        let Some(resolved) = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            load_static_key_bundle(&store, &authz_store, &storage_key, &access_owned)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))??
        else {
            return Ok(None);
        };

        let is_local = resolved.record.owner_identity.provider == IdentityProvider::Local;
        let mut user_revocation_gen = None;
        if !is_local {
            if self.is_ambiguous_local_idp_identity(&resolved.record.owner_identity) {
                self.sts_cache.invalidate_access(access);
                return Ok(None);
            }
            let enrichment = self
                .scim_enrichment(&resolved.record.owner_identity)
                .await?;
            if enrichment.as_ref().is_some_and(|s| !s.active) {
                self.sts_cache.invalidate_access(access);
                return Ok(None);
            }
            user_revocation_gen = Some(enrichment.map_or(0, |s| s.revocation_gen));
        }

        Ok(Some(self.cache_static_key_session(
            access,
            resolved,
            cache_epoch,
            user_revocation_gen,
        )))
    }

    pub(crate) fn build_cached_static_key_session(
        &self,
        resolved: ResolvedStaticKey,
        user_revocation_gen: Option<u64>,
    ) -> Arc<CachedSigningSession> {
        let record = &resolved.record;
        let secret = self.derive_static_key_secret(&record.access_key, &record.secret_salt);
        let role_arn = record.role_arn.clone().unwrap_or_default();
        let account_id = crate::sts::role_account_id(&role_arn);
        // A key is owned by a local identity or by the external identity of the console session
        // that made it. Only the external one stored without a mark gets the interactive mark,
        // here, before the session is shared, so that everything derived from it keeps it.
        let mut owner = record.owner_identity.clone();
        if matches!(
            owner.provider,
            IdentityProvider::Oidc | IdentityProvider::Saml
        ) {
            owner
                .registration
                .get_or_insert(Registration::new(RegistrationDomain::Interactive));
        }
        Arc::new(CachedSigningSession {
            credential: SigningCredential {
                secret_key: contracts::SecretString::new(secret.as_str().to_owned()),
                session_token: None,
                expires_at: record.expires_at,
                principal: format!("static:{}", record.access_key),
            },
            payload: Arc::new(SigningSessionPayload {
                operator_revision: None,
                inline_policy_json: resolved.inline_policy_json,
                session_policy_json: resolved.session_policy_json,
                identity: Some(owner),
                authz_principal: Some(resolved.authz_principal),
                user_revocation_gen,
                chain_depth: 0,
                role_arn,
                wire_caller_arn: None,
                account_id,
                user_id: record.access_key.clone(),
                session_name: None,
                email_verified: None,
            }),
        })
    }

    fn cache_static_key_session(
        &self,
        access: &str,
        resolved: ResolvedStaticKey,
        cache_epoch: u64,
        user_revocation_gen: Option<u64>,
    ) -> SigningSession {
        let cached = self.build_cached_static_key_session(resolved, user_revocation_gen);
        self.sts_cache
            .insert_if_epoch(access, Arc::clone(&cached), cache_epoch);
        self.signing_session_from_cached(&cached)
    }
}

pub(crate) fn load_static_key_bundle(
    store: &AuthTable,
    authz_store: &AuthzStore,
    storage_key: &str,
    access_owned: &str,
) -> Result<Option<ResolvedStaticKey>> {
    let mut record_opt = None;
    store.read_inline(&mut |lookup| {
        record_opt = load_active_static_key(&|k| lookup(k), storage_key, access_owned)?;
        Ok(())
    })?;
    let Some(record) = record_opt else {
        return Ok(None);
    };

    if let Some(policy_json) = &record.policy_json {
        compile_policy_json(policy_json)
            .map_err(|_| Error::Corruption("invalid stored static key policy".into()))?;
    }

    let (kind, arn, namespace, userid, role_name, inline_policy_json, session_policy_json) =
        if let Some(role_arn) = &record.role_arn {
            if contracts::authz::canonical_role_key(role_arn).is_err() {
                return Err(Error::Unauthorized);
            }
            let Some(role) = authz_store
                .resolve_role_by_arn(role_arn)?
                .filter(|r| r.enabled)
            else {
                return Ok(None);
            };
            (
                PrincipalKind::RoleSession,
                format!(
                    "arn:gamja:sts::{}:assumed-role/{}/{}",
                    role.namespace, role.name, record.access_key
                ),
                role.namespace.clone(),
                format!("{}:{}", role.name, record.access_key),
                Some(role.name.clone()),
                None,
                record.policy_json.clone(),
            )
        } else {
            (
                PrincipalKind::StaticKey,
                format!(
                    "arn:gamja:iam::{}:static/{}",
                    record.namespace, record.access_key
                ),
                record.namespace.clone(),
                record.access_key.clone(),
                None,
                Some(
                    record
                        .policy_json
                        .clone()
                        .unwrap_or_else(|| DENY_ALL_POLICY_JSON.to_owned()),
                ),
                None,
            )
        };
    let owner = &record.owner_identity;
    let authz_principal = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind,
        arn,
        namespace,
        userid,
        role_name,
        role_session_name: Some(record.access_key.clone()),
        source_identity: owner.source_identity.clone(),
        issuer: (!owner.issuer.is_empty()).then(|| owner.issuer.clone()),
        sub: (!owner.subject.is_empty()).then(|| owner.subject.clone()),
        aud: owner.aud.clone(),
        tags: owner.tags.clone(),
        transitive_tag_keys: owner.transitive_tag_keys.clone(),
        claims: crate::authz::principal_claims(owner),
        auth_method: AuthMethod::StaticKey,
        expires_at: record.expires_at,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: Some(record.access_key.clone()),
        service_account_id: None,
        peer_node_id: None,
    })?;
    Ok(Some(ResolvedStaticKey {
        record,
        inline_policy_json,
        session_policy_json,
        authz_principal,
    }))
}

fn load_active_static_key(
    lookup: &dyn Fn(&str) -> Result<Option<Vec<u8>>>,
    storage_key: &str,
    access_owned: &str,
) -> Result<Option<StaticKeyRecord>> {
    let Some(raw) = lookup(storage_key)? else {
        return Ok(None);
    };
    let record: StaticKeyRecord = records::decode(&raw)?;
    drop(raw);
    if record.access_key != access_owned {
        return Err(Error::Corruption("static access key mismatch".into()));
    }
    record
        .owner_identity
        .validate()
        .map_err(|_| Error::Corruption("invalid stored static key identity".into()))?;
    let now = crate::now()?;
    if record.disabled || record.revoked || record.expires_at.is_some_and(|exp| exp <= now) {
        return Ok(None);
    }

    if record.owner_identity.provider == IdentityProvider::Local
        && let Some(admin_raw) = lookup("auth/v1/admin")?
    {
        let admin: crate::local::Admin = records::decode(&admin_raw)?;
        if admin.disabled {
            return Ok(None);
        }
    }
    Ok(Some(record))
}
