//! Unified IAM authorization and SigV4 caller bridge delegating 100% to `Arc<auth::Authority>`
//! (`_gamja.auth.{policies, resource_policies, sessions}`).
//!
//! Zero duplicate IAM policies, roles, static keys, or STS sessions are stored in `_gamja.idp.*`.

use auth::{
    Authority,
    authz::{ActorAuthority, AuthzManifest, AuthzRequest, RoleRecord, apply_manifest},
    http::front_door::FrontDoorTransport,
    sigv4::SigV4Request,
    sts::{SigningSession, TrustEvalParams},
};
use contracts::authz::{Decision, Principal};
use gateway_kit::security::SecuritySyncTracker;
use model::{Error, Result};
use std::{collections::BTreeMap, net::IpAddr, sync::Arc};

/// Authenticated caller resolved via `Authority` (either SigV4 `ASIA...`/`AKIA...` or OIDC Bearer).
#[derive(Clone)]
pub struct VerifiedCaller {
    pub principal: Principal,
    pub account_id: String,
    pub role_arn: Option<String>,
    pub inline_policy_json: Option<String>,
    pub session_policy_json: Option<String>,
    pub email_verified: Option<bool>,
    pub chain_depth: u8,
    pub expires_at_sec: Option<u64>,
    pub access_key_id: Option<String>,
    pub signing_session: Option<Arc<SigningSession>>,
    pub source_ip: Option<IpAddr>,
    pub secure_transport: Option<bool>,
}

pub struct RoleTrustCheck<'a> {
    pub role: &'a RoleRecord,
    pub trust_principal: &'a Principal,
    pub action: &'a str,
    pub role_arn: &'a str,
    pub req_tags: &'a BTreeMap<String, String>,
    pub external_id: Option<&'a str>,
    pub email_verified: Option<bool>,
    pub require_tag_session: bool,
}

/// Thin adapter delegating SigV4 verification, role trust, and 4-stage IAM evaluation to `Authority`.
#[derive(Clone)]
pub struct IamBridge {
    pub authority: Arc<Authority>,
    pub region: String,
    pub sync_tracker: Option<Arc<SecuritySyncTracker>>,
}

impl IamBridge {
    pub fn new(authority: Arc<Authority>, region: impl Into<String>) -> Self {
        Self {
            authority,
            region: region.into(),
            sync_tracker: None,
        }
    }

    pub fn with_sync_tracker(mut self, tracker: Arc<SecuritySyncTracker>) -> Self {
        self.sync_tracker = Some(tracker);
        self
    }

    /// Fail closed when the wired [`SecuritySyncTracker`] has exceeded its configured staleness bound.
    pub fn check_sync_freshness(&self) -> Result<()> {
        if let Some(tracker) = &self.sync_tracker
            && tracker.is_stale_configured(self.authority.authorizer().clock().now_ms())
        {
            return Err(Error::Backend("security sync stale".into()));
        }
        Ok(())
    }

    pub fn get_role_by_arn(&self, role_arn: &str) -> Result<Option<RoleRecord>> {
        self.authority.authz_store().resolve_role_by_arn(role_arn)
    }

    /// Apply a declarative [`AuthzManifest`] directly into shared `_gamja.auth.policies`.
    pub fn apply_manifest(&self, manifest: AuthzManifest) -> Result<()> {
        let _ = apply_manifest(
            self.authority.authz_store(),
            &ActorAuthority::root(),
            manifest,
        )?;
        let _ = self.authority.sync_authz_epoch()?;
        Ok(())
    }

    /// Verify a SigV4 request (`ASIA...` STS session or `AKIA...` static IAM key) via `Authority`.
    pub async fn verify_sigv4(
        &self,
        req: SigV4Request<'_>,
        allowed_services: &[&str],
    ) -> Result<VerifiedCaller> {
        let direct = FrontDoorTransport::resolved(None, Some(false));
        self.verify_sigv4_with_peer(req, allowed_services, direct)
            .await
    }

    /// Verify a SigV4 request and attach front-door `source_ip` + `aws:SecureTransport` metadata.
    pub async fn verify_sigv4_with_peer(
        &self,
        req: SigV4Request<'_>,
        allowed_services: &[&str],
        transport: FrontDoorTransport,
    ) -> Result<VerifiedCaller> {
        self.check_sync_freshness()?;
        let (access_key, session) = self
            .authority
            .verify_sigv4_session(req, &self.region, allowed_services)
            .await?;
        let principal = session
            .authz_principal()
            .cloned()
            .ok_or(Error::Unauthorized)?;
        let role_arn = (!session.role_arn().is_empty()).then(|| session.role_arn().to_owned());
        let inline_policy_json = session.inline_policy_json().map(str::to_owned);
        let session_policy_json = session.session_policy_json().map(str::to_owned);
        let email_verified = session.email_verified();
        let chain_depth = session.chain_depth();
        let expires_at_sec = session.credential.expires_at;
        let account_id = account_for_ns(principal.namespace());
        Ok(VerifiedCaller {
            principal,
            account_id,
            role_arn,
            inline_policy_json,
            session_policy_json,
            email_verified,
            chain_depth,
            expires_at_sec,
            access_key_id: Some(access_key),
            signing_session: Some(Arc::new(session)),
            source_ip: transport.source_ip,
            secure_transport: transport.secure_transport,
        })
    }

    pub fn check_role_trust(&self, input: RoleTrustCheck<'_>) -> Result<()> {
        self.authority.check_role_trust(
            input.role,
            input.trust_principal,
            &TrustEvalParams {
                action: input.action,
                role_arn: input.role_arn,
                now_secs: self.authority.authorizer().clock().now_secs(),
                request_tags: input.req_tags,
                external_id: input.external_id,
                email_verified: input.email_verified,
                require_tag_session: input.require_tag_session,
            },
        )
    }

    /// Authorize `caller` for `(action, resource)` via `Authority::authorizer()`'s 4-stage pipeline.
    pub fn authorize_caller(
        &self,
        caller: &VerifiedCaller,
        action: &str,
        resource: &str,
        req_tags: &BTreeMap<String, String>,
    ) -> Result<()> {
        self.authorize_caller_with_resource_policy(caller, action, resource, req_tags, None, None)
    }

    /// Authorize `caller` with an optional resource policy (e.g., KMS key policy).
    pub fn authorize_caller_with_resource_policy(
        &self,
        caller: &VerifiedCaller,
        action: &str,
        resource: &str,
        req_tags: &BTreeMap<String, String>,
        resource_policy_json: Option<&str>,
        resource_policy_namespace: Option<&str>,
    ) -> Result<()> {
        let decision = self.evaluate_caller(
            caller,
            action,
            resource,
            req_tags,
            resource_policy_json,
            resource_policy_namespace,
        )?;
        if decision.is_allow() {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }

    /// Preserve the denial reason for simulations while enforcement rejects every deny.
    pub(crate) fn evaluate_caller(
        &self,
        caller: &VerifiedCaller,
        action: &str,
        resource: &str,
        req_tags: &BTreeMap<String, String>,
        resource_policy_json: Option<&str>,
        resource_policy_namespace: Option<&str>,
    ) -> Result<Decision> {
        self.check_sync_freshness()?;
        let now = self.authority.authorizer().clock().now_secs();
        if caller.expires_at_sec.is_some_and(|exp| exp <= now) {
            return Err(Error::Unauthorized);
        }
        let mut req = AuthzRequest::new(action, resource);
        req.source_ip = caller.source_ip;
        req.secure_transport = caller.secure_transport;
        req.request_tags = req_tags;
        req.inline_policy_json = caller.inline_policy_json.as_deref();
        req.session_policy_json = caller.session_policy_json.as_deref();
        req.email_verified = caller.email_verified;
        req.resource_policy_json = resource_policy_json;
        req.resource_policy_namespace = resource_policy_namespace;
        self.authority
            .authorizer()
            .authorize(&caller.principal, &req)
    }
}

pub fn account_for_ns(ns: &str) -> String {
    if ns == "root" {
        contracts::authz::AWS_ROOT_ACCOUNT_ALIAS.to_owned()
    } else {
        ns.to_owned()
    }
}
