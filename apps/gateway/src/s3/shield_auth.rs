#![forbid(unsafe_code)]
//! SigV4 `CredentialProvider` with fail-closed `QuarantineSet` enforcement.

use contracts::iam_actions::{
    is_read_only_s3_action,
    s3::{DELETE_OBJECT, DELETE_OBJECTS, PUT_OBJECT},
};
use gateway_kit::{
    security::SecuritySyncTracker,
    sigv4::{eval_authorizer_in_place, is_session_quarantined, verify_session_token},
};
use model::{Error, Result, time::now_ms};
use std::sync::Arc;

pub struct GatewayCredentialProvider {
    authority: Arc<auth::Authority>,
    quarantine: Arc<contracts::QuarantineSet>,
    sync_tracker: Arc<SecuritySyncTracker>,
}

impl GatewayCredentialProvider {
    pub fn new(
        authority: Arc<auth::Authority>,
        quarantine: Arc<contracts::QuarantineSet>,
        sync_tracker: Arc<SecuritySyncTracker>,
    ) -> Self {
        Self {
            authority,
            quarantine,
            sync_tracker,
        }
    }

    fn is_quarantined_for_action(&self, principal: &str, access_key: &str, action: &str) -> bool {
        is_session_quarantined(
            &self.authority,
            Some(&self.quarantine),
            principal,
            access_key,
            !is_read_only_s3_action(action),
        )
    }
    async fn credential(
        &self,
        access: &str,
        freshness: auth::VerificationFreshness,
    ) -> Result<Option<s3::RequestCredential>> {
        let mut session = self
            .authority
            .signing_session_with_freshness(access, freshness)
            .await?
            .ok_or(Error::NotFound)?;
        if freshness == auth::VerificationFreshness::LiveControlPlane
            && (self.sync_tracker.is_stale_configured(now_ms())
                || self
                    .authority
                    .check_session_quarantine_live(access, &session, model::time::now_secs())
                    .await?)
        {
            return Err(Error::Unauthorized);
        }
        let principal = std::mem::take(&mut session.credential.principal);
        let secret_key = std::mem::take(&mut session.credential.secret_key);
        let session_token = session.credential.session_token.take();
        let expires_at = session.credential.expires_at;
        let quarantine = Arc::clone(&self.quarantine);
        let authority = Arc::clone(&self.authority);
        let sync_tracker = Arc::clone(&self.sync_tracker);
        let access_owned = access.to_owned();
        let principal_for_policy = principal.clone();

        Ok(Some(s3::RequestCredential {
            credential: s3::SigningCredential {
                secret_key,
                session_token,
                expires_at,
                principal,
            },
            policy: Box::new(move |ctx: &s3::S3AuthContext<'_>| {
                if sync_tracker.is_stale_configured(now_ms()) {
                    return Ok(false.into());
                }
                let read_only = is_read_only_s3_action(ctx.action);
                if is_session_quarantined(
                    &authority,
                    Some(&quarantine),
                    &principal_for_policy,
                    &access_owned,
                    !read_only,
                ) {
                    return Ok(false.into());
                }
                if let Some(authz_principal) = session.authz_principal() {
                    eval_authorizer_with_policies(
                        authority.authorizer(),
                        authz_principal,
                        ctx,
                        session.inline_policy_json(),
                        session.session_policy_json(),
                        true,
                        freshness,
                    )
                } else {
                    session
                        .allows(ctx.action, ctx.resource)
                        .map(s3::RequestAuthorization::from)
                }
            }),
        }))
    }
}

#[async_trait::async_trait]
impl s3::CredentialProvider for GatewayCredentialProvider {
    async fn request_credential(&self, access: &str) -> Result<Option<s3::RequestCredential>> {
        self.credential(access, auth::VerificationFreshness::CachedDataPlane)
            .await
    }

    async fn refresh_mutation(
        &self,
        access: &str,
        signed: &s3::SigningCredential,
    ) -> Result<Option<s3::RequestCredential>> {
        let live = self
            .credential(access, auth::VerificationFreshness::LiveControlPlane)
            .await?
            .ok_or(Error::Unauthorized)?;
        crate::s3::plane::check_binding(signed, &live.credential)?;
        Ok(Some(live))
    }

    async fn lookup(&self, access: &str) -> Result<Option<s3::SigningCredential>> {
        Ok(self
            .authority
            .lookup(access)
            .await?
            .map(|credential| s3::SigningCredential {
                secret_key: credential.secret_key,
                session_token: credential.session_token,
                expires_at: credential.expires_at,
                principal: credential.principal,
            }))
    }

    async fn authorize(
        &self,
        access: &str,
        token: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        let ctx = s3::S3AuthContext::new(action, resource);
        self.authorize_context(access, token, &ctx).await
    }

    async fn authorize_context(
        &self,
        access: &str,
        token: Option<&str>,
        ctx: &s3::S3AuthContext<'_>,
    ) -> Result<bool> {
        self.evaluate_context(access, token, ctx, false)
            .await
            .map(|decision| decision.allowed)
    }

    async fn authorize_context_with_owner(
        &self,
        access: &str,
        token: Option<&str>,
        ctx: &s3::S3AuthContext<'_>,
    ) -> Result<s3::RequestAuthorization> {
        self.evaluate_context(access, token, ctx, true).await
    }

    async fn resolve_principal(
        &self,
        access: &str,
        token: Option<&str>,
    ) -> Result<Option<contracts::authz::Principal>> {
        let Some(session) = self.authority.signing_session(access).await? else {
            return Ok(None);
        };
        if !verify_session_token(session.credential.session_token.as_deref(), token) {
            return Ok(None);
        }
        Ok(session.authz_principal().cloned())
    }
}

impl GatewayCredentialProvider {
    async fn evaluate_context(
        &self,
        access: &str,
        token: Option<&str>,
        ctx: &s3::S3AuthContext<'_>,
        capture_owner: bool,
    ) -> Result<s3::RequestAuthorization> {
        if self.sync_tracker.is_stale_configured(now_ms()) {
            return Ok(false.into());
        }
        let Some(session) = self.authority.signing_session(access).await? else {
            return Ok(false.into());
        };
        if !verify_session_token(session.credential.session_token.as_deref(), token) {
            return Ok(false.into());
        }
        let principal_str = session.credential.principal.as_str();
        if self.is_quarantined_for_action(principal_str, access, ctx.action) {
            return Ok(false.into());
        }
        if let Some(authz_principal) = session.authz_principal() {
            eval_authorizer_in_place(|| {
                eval_authorizer_with_policies(
                    self.authority.authorizer(),
                    authz_principal,
                    ctx,
                    session.inline_policy_json(),
                    session.session_policy_json(),
                    capture_owner,
                    auth::VerificationFreshness::CachedDataPlane,
                )
            })
        } else {
            session
                .allows(ctx.action, ctx.resource)
                .map(s3::RequestAuthorization::from)
        }
    }
}

fn eval_authorizer_with_policies(
    authorizer: &auth::authz::Authorizer,
    principal: &contracts::authz::Principal,
    ctx: &s3::S3AuthContext<'_>,
    inline_policy_json: Option<&str>,
    session_policy_json: Option<&str>,
    capture_owner: bool,
    freshness: auth::VerificationFreshness,
) -> Result<s3::RequestAuthorization> {
    ctx.with_authz_request(session_policy_json, |req| {
        let req = match inline_policy_json {
            Some(inline) => req.with_inline_policy(inline),
            None => req,
        };
        if capture_owner && matches!(ctx.action, PUT_OBJECT | DELETE_OBJECT | DELETE_OBJECTS) {
            let (decision, owner) = authorizer.authorize_s3_publication(principal, &req)?;
            Ok(s3::RequestAuthorization {
                allowed: decision.is_allow(),
                owner,
            })
        } else {
            authorizer
                .authorize_with_freshness(principal, &req, freshness)
                .map(|decision| decision.is_allow().into())
        }
    })
}
