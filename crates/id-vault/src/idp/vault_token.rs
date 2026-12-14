//! Vault-scoped bearer token issuance (with IAM trust-policy evaluation) and
//! interactive OIDC session verification helpers.

use crate::{
    audit::AuditInput,
    authz_bridge::{IamBridge, RoleTrustCheck},
    idp::{
        jwks::{
            self, ClaimsInput, DEFAULT_TOKEN_TTL_SECS, OidcClaims, TOKEN_PURPOSE_CLIENT,
            TOKEN_PURPOSE_INTERACTIVE, TOKEN_PURPOSE_VAULT, TOKEN_USE_ACCESS, TOKEN_USE_VAULT,
            VAULT_BEARER_AUDIENCE, build_claims_struct,
        },
        oauth::OidcIdp,
        password_guard::PasswordGuard,
        types::{OAuthClientRecord, TokenResponse, UserRecord, UserStatus},
    },
};
use auth::authz::{RoleRecord, pure_eval::mint_principal};
use contracts::authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind};
use model::{Error, Result, time::now_secs};
use std::{collections::BTreeMap, net::IpAddr, sync::Arc, time::Duration};
use transport::http_client::{
    HttpClient, HttpClientConfig, HttpClientError, HttpRequest, Method, SsrfSafeResolver, TlsMode,
};

/// The directory change is committed regardless of webhook delivery.
#[must_use]
pub struct Suspension {
    pub user: UserRecord,
    pub notification: SuspensionNotification,
}

/// Safe to report without disclosing the URL, payload, response body or transport diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuspensionNotification {
    NotConfigured,
    SetupFailed,
    Delivered,
    Rejected(u16),
    /// The receiver may already have processed the event.
    TimedOut,
    TransportFailed,
}

/// Maximum age (seconds) for a "recent" interactive session required for sensitive account actions
/// such as initiating or confirming email address changes.
pub const RECENT_SESSION_MAX_AGE_SECS: u64 = 900;

/// Device polling requires valid evidence, but only recent-session operations
/// impose an age limit. Preserve the existing clock skew allowance.
pub(super) fn checked_auth_time(
    auth_time: Option<u64>,
    now: u64,
    max_age: Option<u64>,
) -> Result<u64> {
    auth_time
        .filter(|&at| {
            at != 0
                && at <= now.saturating_add(60)
                && max_age.is_none_or(|limit| now.saturating_sub(at) <= limit)
        })
        .ok_or(Error::Unauthorized)
}

/// Build the federated trust principal used to evaluate a role's IAM trust policy for an OIDC user.
pub(crate) fn build_federated_trust_principal(
    claims: &OidcClaims,
    tags: BTreeMap<String, String>,
    transitive_tag_keys: Vec<String>,
) -> Result<Principal> {
    let trust_aud = if claims.token_use.as_deref() == Some(TOKEN_USE_VAULT) {
        claims
            .source_aud
            .as_deref()
            .filter(|a| !a.is_empty() && *a != VAULT_BEARER_AUDIENCE)
            .ok_or(Error::Unauthorized)?
            .to_owned()
    } else {
        claims.aud.clone()
    };
    mint_principal(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: format!("arn:gamja:oidc::{}:sub/{}", claims.tenant, claims.sub),
        namespace: claims.tenant.clone(),
        userid: claims.sub.clone(),
        role_name: None,
        role_session_name: None,
        source_identity: None,
        issuer: Some(claims.iss.clone()),
        sub: Some(claims.sub.clone()),
        aud: vec![trust_aud],
        tags,
        transitive_tag_keys,
        claims: BTreeMap::new(),
        auth_method: AuthMethod::OidcBearer,
        expires_at: Some(claims.exp.max(now_secs() + 1)),
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })
}

/// Evaluate the target role's IAM trust policy in `claims.tenant` via `crates/auth`.
pub(crate) fn evaluate_vault_role_trust(
    iam: &IamBridge,
    claims: &OidcClaims,
    role_name: &str,
) -> Result<String> {
    let role_arn = format!("arn:gamja:iam::{}:role/{role_name}", claims.tenant);
    evaluate_role_trust_by_arn(iam, claims, &role_arn)?;
    Ok(role_arn)
}

/// Evaluate the exact target without signing a token or recording issuance.
pub(super) fn evaluate_role_trust_by_arn(
    iam: &IamBridge,
    claims: &OidcClaims,
    role_arn: &str,
) -> Result<RoleRecord> {
    let role = iam
        .get_role_by_arn(role_arn)?
        .filter(|r| r.enabled && r.namespace == claims.tenant)
        .ok_or(Error::Unauthorized)?;
    let (dir_tags, trans) = extract_aws_tags(claims);
    if claims.session_tags.keys().any(|k| dir_tags.contains_key(k)) {
        return Err(Error::Unauthorized);
    }
    let trust_principal = build_federated_trust_principal(claims, dir_tags, trans)?;
    iam.check_role_trust(RoleTrustCheck {
        role: &role,
        trust_principal: &trust_principal,
        action: contracts::iam_actions::sts::ASSUME_ROLE_WITH_WEB_IDENTITY,
        role_arn,
        req_tags: &claims.session_tags,
        external_id: None,
        email_verified: claims.email_verified,
        require_tag_session: !claims.session_tags.is_empty(),
    })?;
    Ok(role)
}

pub(crate) fn extract_aws_tags(claims: &OidcClaims) -> (BTreeMap<String, String>, Vec<String>) {
    let mut tags = BTreeMap::new();
    let mut trans = Vec::new();
    if let Some(aws_tags) = &claims.aws_tags {
        for (k, vals) in &aws_tags.principal_tags {
            if let Some(first) = vals.first() {
                tags.insert(k.clone(), first.clone());
            }
        }
        trans = aws_tags.transitive_tag_keys.clone();
    }
    (tags, trans)
}

pub(crate) fn extract_effective_tags(
    claims: &OidcClaims,
) -> (BTreeMap<String, String>, Vec<String>) {
    let (dir_tags, trans) = extract_aws_tags(claims);
    let mut merged = claims.session_tags.clone();
    merged.extend(dir_tags);
    (merged, trans)
}

impl OidcIdp {
    /// Exchange a verified OIDC access token for a Vault-scoped bearer token bound to `role_name`,
    /// gated fail-closed by `crates/auth` IAM role trust-policy evaluation.
    pub fn mint_vault_role_token(
        &self,
        iam: &IamBridge,
        subject_token: &str,
        role_name: &str,
        scope: Option<&str>,
    ) -> Result<TokenResponse> {
        if role_name.is_empty() {
            return Err(Error::InvalidArgument("missing role".into()));
        }
        let claims = self.verify_access_token(subject_token)?;
        let mut user = self
            .dir
            .get_user(&claims.tenant, &claims.sub)?
            .ok_or(Error::Unauthorized)?;
        if user.status != UserStatus::Active {
            return Err(Error::Unauthorized);
        }
        let _role_arn = evaluate_vault_role_trust(iam, &claims, role_name)?;

        let (groups, tags) =
            self.dir
                .user_groups_and_tags(&claims.tenant, &claims.sub, &mut user)?;
        let (source, check) = self.dir.enabled_client(&claims.tenant, &claims.aud)?;
        let scope = source.granted_scope(
            scope,
            OAuthClientRecord::INTERACTIVE_DEFAULT,
            Some(claims.scope.as_deref().unwrap_or_default()),
            None,
        )?;
        let vault_claims = build_claims_struct(&ClaimsInput {
            issuer: &self.issuer,
            tenant: &claims.tenant,
            sub: &user.user_id,
            aud: VAULT_BEARER_AUDIENCE,
            token_use: TOKEN_USE_VAULT,
            token_purpose: TOKEN_PURPOSE_VAULT,
            auth_time: claims.auth_time,
            source_aud: Some(claims.aud.clone()),
            vault_role: Some(role_name.to_owned()),
            email: Some(user.email.clone()),
            email_verified: Some(user.email_verified),
            groups,
            scope: Some(scope.to_owned()),
            nonce: None,
            tags: &tags,
            session_tags: &claims.session_tags,
            transitive_tag_keys: &user.transitive_tag_keys,
        })?;
        let access_token = jwks::sign_jwt(&self.store, &self.keys, &vault_claims)?;
        self.commit_grant(vec![check])?;
        self.audit.record(AuditInput {
            tenant: &claims.tenant,
            actor: &user.user_id,
            action: "vault:MintRoleToken",
            target: role_name,
            outcome: "ok",
        })?;
        Ok(TokenResponse {
            access_token,
            token_type: "Bearer".to_owned(),
            expires_in: DEFAULT_TOKEN_TTL_SECS,
            id_token: None,
            refresh_token: None,
            scope: Some(scope),
            issued_token_type: Some("urn:ietf:params:oauth:token-type:access_token".to_owned()),
        })
    }

    /// Verify a Vault-scoped bearer token (`aud == gamja-id-vault`, `token_use == "vault"`).
    pub fn verify_vault_bearer_token(&self, token: &str) -> Result<OidcClaims> {
        jwks::verify_vault_bearer_token(&self.store, &self.issuer, token)
    }

    /// Verify an authenticated interactive user session token (rejecting `client_credentials`
    /// machine tokens, Vault role tokens, suspended users, and stale sessions when `max_age_secs`
    /// is specified).
    pub fn verify_interactive_session_token(
        &self,
        token: &str,
        max_age_secs: Option<u64>,
    ) -> Result<OidcClaims> {
        let claims = self.verify_access_token(token)?;
        if claims
            .sub
            .starts_with(auth::identity::LOCAL_IDP_CLIENT_SUBJECT_PREFIX)
        {
            return Err(Error::Unauthorized);
        }
        if claims.token_use.as_deref() != Some(TOKEN_USE_ACCESS)
            || claims.token_purpose.as_deref() != Some(TOKEN_PURPOSE_INTERACTIVE)
        {
            return Err(Error::Unauthorized);
        }
        let _client = self
            .dir
            .get_client(&claims.tenant, &claims.aud)?
            .filter(|c| c.enabled && !c.redirect_uris.is_empty())
            .ok_or(Error::Unauthorized)?;
        checked_auth_time(
            claims.auth_time,
            self.session_clock.now_secs(),
            max_age_secs,
        )?;
        let user = self
            .dir
            .get_user(&claims.tenant, &claims.sub)?
            .ok_or(Error::Unauthorized)?;
        if user.status != UserStatus::Active {
            return Err(Error::Unauthorized);
        }
        Ok(claims)
    }

    pub fn client_credentials(
        &self,
        tenant: &str,
        client_id: &str,
        client_secret: &str,
        scope: &str,
    ) -> Result<TokenResponse> {
        let hash = self.machine_secret_hash(tenant, client_id)?;
        if !crate::idp::crypto_auth::verify_password(&hash, client_secret) {
            return Err(Error::Unauthorized);
        }
        self.mint_client_credentials_token(tenant, client_id, &hash, scope)
    }

    fn machine_secret_hash(&self, tenant: &str, client_id: &str) -> Result<String> {
        self.dir
            .get_client(tenant, client_id)?
            .filter(|client| client.enabled && client.confidential)
            .and_then(|client| client.client_secret_hash)
            .ok_or(Error::Unauthorized)
    }

    pub(super) fn mint_client_credentials_token(
        &self,
        tenant: &str,
        client_id: &str,
        verified_hash: &str,
        scope: &str,
    ) -> Result<TokenResponse> {
        // Verification may outlive a policy update or credential rotation.
        let (client, check) = self.dir.enabled_client(tenant, client_id)?;
        if !client.confidential || client.client_secret_hash.as_deref() != Some(verified_hash) {
            return Err(Error::Unauthorized);
        }
        let scope = client.granted_scope(Some(scope), "", None, None)?;
        let claims = build_claims_struct(&ClaimsInput {
            issuer: &self.issuer,
            tenant,
            sub: &format!(
                "{}{client_id}",
                auth::identity::LOCAL_IDP_CLIENT_SUBJECT_PREFIX
            ),
            aud: client_id,
            token_use: TOKEN_USE_ACCESS,
            token_purpose: TOKEN_PURPOSE_CLIENT,
            auth_time: None,
            source_aud: None,
            vault_role: None,
            email: None,
            email_verified: None,
            groups: Vec::new(),
            scope: Some(scope.to_owned()),
            nonce: None,
            tags: &client.principal_tags,
            session_tags: &BTreeMap::new(),
            transitive_tag_keys: &client.transitive_tag_keys,
        })?;
        let jwt = jwks::sign_jwt(&self.store, &self.keys, &claims)?;
        self.commit_grant(vec![check])?;
        self.audit.record(AuditInput {
            tenant,
            actor: client_id,
            action: "oidc:ClientCredentials",
            target: client_id,
            outcome: "ok",
        })?;
        Ok(TokenResponse {
            access_token: jwt,
            token_type: "Bearer".to_owned(),
            expires_in: DEFAULT_TOKEN_TTL_SECS,
            id_token: None,
            refresh_token: None,
            scope: Some(scope),
            issued_token_type: None,
        })
    }

    /// Async `client_credentials` grant isolating Argon2id verification on [`PasswordGuard`].
    pub async fn client_credentials_async(
        &self,
        guard: &PasswordGuard,
        tenant: &str,
        client_id: &str,
        client_secret: &str,
        scope: &str,
        source_ip: Option<IpAddr>,
    ) -> Result<TokenResponse> {
        let hash = self.machine_secret_hash(tenant, client_id)?;
        let key = format!("client:{tenant}:{client_id}");
        if !guard
            .verify_password(&key, source_ip, hash.clone(), client_secret.to_owned())
            .await?
        {
            return Err(Error::Unauthorized);
        }
        self.mint_client_credentials_token(tenant, client_id, &hash, scope)
    }

    /// Suspend user and dispatch outbound SCIM/revocation webhook if configured.
    pub async fn suspend_user_and_notify(
        &self,
        tenant: &str,
        user_id: &str,
        webhook_url: Option<&str>,
    ) -> Result<Suspension> {
        let user = self
            .dir
            .set_user_status(tenant, user_id, UserStatus::Suspended)?;
        self.audit.record(AuditInput {
            tenant,
            actor: "admin",
            action: "idp:SuspendUser",
            target: user_id,
            outcome: "ok",
        })?;
        let notification = match webhook_url {
            None => SuspensionNotification::NotConfigured,
            Some(url) => {
                let outcome = self
                    .send_suspension(tenant, user_id, url)
                    .await
                    .unwrap_or(SuspensionNotification::SetupFailed);
                // Logging must never turn a committed suspension into a retryable failure.
                use std::io::Write;
                let _ = writeln!(std::io::stderr(), "idp:SuspendUser webhook={outcome:?}");
                outcome
            }
        };
        Ok(Suspension { user, notification })
    }

    async fn send_suspension(
        &self,
        tenant: &str,
        user_id: &str,
        url: &str,
    ) -> Result<SuspensionNotification> {
        contracts::ssrf::validate_external_url(url, self.allow_loopback_webhooks)?;
        let client = HttpClient::new(HttpClientConfig {
            https_only: !self.allow_loopback_webhooks,
            tls: TlsMode::WebPki,
            connect_timeout: Duration::from_secs(3),
            request_timeout: Duration::from_secs(5),
            max_response_bytes: 64 * 1024,
            resolver: Some(Arc::new(SsrfSafeResolver::new(
                self.allow_loopback_webhooks,
            ))),
            ..HttpClientConfig::default()
        })?;
        let body = serde_json::to_vec(&serde_json::json!({
            "event": "user.suspended",
            "tenant": tenant,
            "user_id": user_id,
            "active": false,
        }))
        .map_err(Error::backend)?;
        let req = HttpRequest::new(Method::POST, url.to_owned())
            .header("content-type", "application/json")?
            .body(body);
        Ok(match client.send(req).await {
            Ok(resp) if resp.status.is_success() => SuspensionNotification::Delivered,
            Ok(resp) => SuspensionNotification::Rejected(resp.status.as_u16()),
            Err(HttpClientError::Timeout) => SuspensionNotification::TimedOut,
            Err(_) => SuspensionNotification::TransportFailed,
        })
    }
}

#[cfg(test)]
mod tests;
