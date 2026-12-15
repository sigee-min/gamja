//! Shared Role-First JWT / WebIdentity session resolution for protocol gateways.

use crate::{Authority, http::front_door::ParsedAuthorization};
use ::http::HeaderMap;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::authz::{Arn, Principal};
use model::{ChunkId, Error, Result, cache::ShardedTtlClockCache, time::now_secs};
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use transport::id_vault_rpc::{AssumeRoleWithWebIdentityRequest, WebIdentityPort};
use zeroize::Zeroizing;

const ROLE_SESSION_CACHE_CAP: usize = 4_096;
const ROLE_SESSION_CACHE_TTL: Duration = Duration::from_secs(300);
// Leave space for the role ARN, session name and JSON envelope on the vault RPC.
const MAX_JWT_BYTES: usize = transport::id_vault_rpc::MAX_REQUEST_BYTES - 1024;
const MAX_ROLE_ALIAS_BYTES: usize = 256;

/// Verified and cached IAM `RoleSession` derived from an OIDC JWT / WebIdentity presentation.
pub struct CachedRoleSession {
    pub principal: Principal,
    pub principal_id: String,
    pub subject: Option<String>,
    pub expires_at: u64,
    pub authz_epoch: u64,
    pub revocation_epoch: u64,
}

/// Read-only role lookup for gateways which verify a principal without minting.
pub struct RoleLookup {
    authority: Arc<Authority>,
    role_claim: String,
}
impl RoleLookup {
    pub fn new(authority: Arc<Authority>, role_claim: String) -> Self {
        Self {
            authority,
            role_claim,
        }
    }
    /// Resolve a target IAM role ARN from an optional Basic username alias or untrusted JWT claims.
    pub async fn resolve_authz_role_arn(
        &self,
        alias: Option<&str>,
        jwt: &str,
    ) -> Result<Option<String>> {
        let (claim_role, claim_ns) = untrusted_jwt_role_hints(jwt, &self.role_claim);
        let hint = alias.or(claim_role.as_deref());
        let Some(raw) = hint else {
            return Ok(None);
        };
        let candidates = candidate_role_arns(raw, claim_ns.as_deref());
        let store = self.authority.authz_store().clone();
        self.authority
            .run_authz_blocking(move || {
                for candidate in candidates {
                    if store.resolve_role_by_arn(&candidate)?.is_some() {
                        return Ok(Some(candidate));
                    }
                }
                Ok(None)
            })
            .await
    }
}

/// Role sessions are issued exclusively by the authenticated id-vault peer.
pub struct RoleSessionResolver<M> {
    lookup: RoleLookup,
    vault: M,
    session_name: &'static str,
    session_cache: ShardedTtlClockCache<ChunkId, Arc<CachedRoleSession>>,
}

impl<M: WebIdentityPort> RoleSessionResolver<M> {
    pub fn new(
        authority: Arc<Authority>,
        role_claim: String,
        session_name: &'static str,
        vault: M,
    ) -> Self {
        Self {
            lookup: RoleLookup::new(authority, role_claim),
            vault,
            session_name,
            session_cache: ShardedTtlClockCache::new(
                ROLE_SESSION_CACHE_CAP,
                ROLE_SESSION_CACHE_TTL,
            ),
        }
    }

    pub fn authority(&self) -> &Arc<Authority> {
        &self.lookup.authority
    }

    /// Authenticate `Authorization: Bearer|Basic` headers and enforce quarantine allow checks.
    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
        is_write: bool,
    ) -> Result<Option<Arc<CachedRoleSession>>> {
        let Some((alias, jwt)) = extract_role_jwt_credentials(headers) else {
            return Ok(None);
        };
        let Some(role_arn) = self.resolve_authz_role_arn(alias.as_deref(), &jwt).await? else {
            return Ok(None);
        };
        let Some(session) = self.resolve_role_session(&role_arn, &jwt).await? else {
            return Ok(None);
        };
        let sub = session.subject.as_deref();
        if is_write {
            self.authority()
                .check_write_allowed(&session.principal_id, sub)?;
        } else {
            self.authority()
                .check_read_allowed(&session.principal_id, sub)?;
        }
        Ok(Some(session))
    }

    pub async fn resolve_authz_role_arn(
        &self,
        alias: Option<&str>,
        jwt: &str,
    ) -> Result<Option<String>> {
        self.lookup.resolve_authz_role_arn(alias, jwt).await
    }

    /// Verify and cache a WebIdentity session for `(role_arn, jwt)`.
    pub async fn resolve_role_session(
        &self,
        role_arn: &str,
        jwt: &str,
    ) -> Result<Option<Arc<CachedRoleSession>>> {
        let store = self.authority().authz_store().clone();
        let authz_epoch = self
            .authority()
            .run_authz_blocking(move || store.epoch())
            .await?;
        let revocation_epoch = self.authority().local_revocation_epoch();
        let cache_key = session_cache_digest(role_arn, jwt);
        let now = now_secs();
        if let Some(hit) = self.session_cache.get(&cache_key)
            && hit.authz_epoch == authz_epoch
            && hit.revocation_epoch == revocation_epoch
            && hit.expires_at > now
        {
            return Ok(Some(hit));
        }

        // Keep the gateway's issuer and audience restrictions even if the vault
        // accepts a broader set. The vault independently verifies the raw token.
        match self.authority().verify_external_workload_token(jwt).await {
            Ok(_) => {}
            Err(Error::Unauthorized | Error::InvalidArgument(_)) => return Ok(None),
            Err(err) => return Err(err),
        }
        let request = AssumeRoleWithWebIdentityRequest {
            token: jwt.into(),
            role_arn: role_arn.into(),
            role_session_name: self.session_name.into(),
            duration_seconds: None,
        };
        let creds = match self.vault.assume_role_with_web_identity(&request).await {
            Ok(creds) => creds,
            Err(Error::Unauthorized | Error::InvalidArgument(_)) => return Ok(None),
            Err(_) => return Err(Error::outcome_unknown("web identity session unavailable")),
        };
        let Some(session) = self
            .authority()
            .signing_session(&creds.access_key_id)
            .await?
        else {
            return Err(Error::outcome_unknown(
                "issued web identity session unavailable",
            ));
        };
        let Some(principal) = session.authz_principal().cloned() else {
            return Ok(None);
        };
        let cached = Arc::new(CachedRoleSession {
            subject: principal.sub().map(str::to_owned),
            principal_id: session.credential.principal,
            expires_at: creds.expiration,
            principal,
            authz_epoch,
            revocation_epoch,
        });
        self.session_cache.insert(cache_key, Arc::clone(&cached));
        Ok(Some(cached))
    }
}

/// Extract `(optional_role_alias, jwt)` from HTTP `Authorization: Bearer|Basic` headers.
pub fn extract_role_jwt_credentials(
    headers: &HeaderMap,
) -> Option<(Option<String>, Zeroizing<String>)> {
    match ParsedAuthorization::from_headers(headers).ok()?? {
        ParsedAuthorization::Bearer(tok) => {
            let secret = tok.expose_secret();
            (secret.len() <= MAX_JWT_BYTES).then(|| (None, Zeroizing::new(secret.to_owned())))
        }
        ParsedAuthorization::Basic(creds) => {
            let jwt = creds.password.expose_secret();
            let alias = creds.username.as_str();
            if alias.len() > MAX_ROLE_ALIAS_BYTES
                || !alias
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-:/".contains(&b))
                || jwt.len() > MAX_JWT_BYTES
            {
                return None;
            }
            let role_hint = (!matches!(alias, "bearer" | "_jwt")).then_some(creds.username);
            Some((role_hint, Zeroizing::new(jwt.to_owned())))
        }
    }
}

/// Read untrusted `(role, namespace)` lookup hints from a JWT payload prior to signature verification.
pub fn untrusted_jwt_role_hints(jwt: &str, role_claim: &str) -> (Option<String>, Option<String>) {
    let Some(payload_b64) = jwt.split('.').nth(1) else {
        return (None, None);
    };
    let Ok(raw) = URL_SAFE_NO_PAD.decode(payload_b64) else {
        return (None, None);
    };
    let Ok(val) = serde_json::from_slice::<Value>(&raw) else {
        return (None, None);
    };
    let role = val
        .get(role_claim)
        .and_then(|v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Array(arr) => arr.first().and_then(|e| e.as_str()).map(str::to_owned),
            _ => None,
        })
        .or_else(|| {
            val.get("roles")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
    let ns = val
        .get("ns")
        .or_else(|| val.get("namespace"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    (role, ns)
}

/// Expand a role alias or ARN plus optional namespace hint into candidate Gamja IAM role ARNs.
pub fn candidate_role_arns(raw: &str, claim_ns: Option<&str>) -> Vec<String> {
    if raw.starts_with("arn:") {
        return vec![raw.to_owned()];
    }
    if let Some((ns, name)) = raw.split_once('/')
        && !ns.is_empty()
        && !name.is_empty()
    {
        return vec![Arn::iam_role(ns, name).to_gamja_arn()];
    }
    let mut out = Vec::with_capacity(2);
    if let Some(ns) = claim_ns.filter(|ns| !ns.is_empty() && *ns != "root") {
        out.push(Arn::iam_role(ns, raw).to_gamja_arn());
    }
    out.push(Arn::iam_role("root", raw).to_gamja_arn());
    out
}

/// Domain-separated cache digest for `(role_arn, jwt)`.
pub fn session_cache_digest(role_arn: &str, jwt: &str) -> ChunkId {
    ChunkId::from_parts([role_arn.as_bytes(), &[0], jwt.as_bytes()])
}

#[cfg(test)]
#[path = "role_session_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "role_session_offload_tests.rs"]
mod offload_tests;
