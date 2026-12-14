//! Unified stateless-gateway AWS SigV4 + IAM `Authorizer` + fail-closed staleness &
//! quarantine SSOT (`gw-table`, `gw-sqs`, `gw-rdb` `:8086`, `gw-s3`).

mod helpers;
pub use helpers::{eval_authorizer_in_place, is_session_quarantined, verify_session_token};

use crate::security::SecuritySyncTracker;
pub use auth::VerificationFreshness;
use auth::{
    authz::LazyResourceContext,
    http::front_door::FrontDoorTransport,
    sigv4::{SigV4Error, SigV4Request},
    sts::SigningSession,
};
use contracts::authz::{ContextNeeds, Principal};
use helpers::{check_session_quarantine, map_session_err, run_authorizer_blocking};
use http::HeaderMap;
use model::time::now_ms;
use std::{net::IpAddr, sync::Arc};

/// Typed failure returned by [`GatewaySigV4Authorizer`] so each protocol gateway maps exact
/// AWS wire errors (`DynamoError`, `SqsError`, `DataApiError`, `S3Error`) without duplicating
/// SigV4, staleness, quarantine, or IAM policy evaluation pipelines.
#[derive(Debug)]
pub enum GatewaySigV4Error {
    StaleSecuritySync,
    NoAuthority,
    SigV4(SigV4Error),
    InvalidHeader(&'static str),
    UnknownAccessKey,
    TokenExpired,
    InvalidSecurityToken,
    Quarantined,
    AccessDenied(String),
    Backend(String),
}

/// Verified SigV4 caller session ready for one or more IAM `Authorizer` checks.
pub struct VerifiedSigV4Session {
    pub access_key: String,
    pub session: SigningSession,
    authority: Arc<auth::Authority>,
}

impl VerifiedSigV4Session {
    /// Authenticated principal display identifier (e.g. `static:AKIA...` or assumed role ARN).
    pub fn principal_name(&self) -> &str {
        &self.session.credential.principal
    }

    /// IAM namespace for this session (`"root"` when unassociated with a structured principal).
    pub fn namespace(&self) -> &str {
        self.session
            .authz_principal()
            .map_or("root", Principal::namespace)
    }

    /// Shared authorization store backing this verified session.
    pub fn authz_store(&self) -> Arc<auth::authz::AuthzStore> {
        Arc::clone(self.authority.authz_store())
    }

    /// Resolve an S3 bucket's persistent owning namespace from `AuthzStore` (`None` if no
    /// persistent ownership record exists, so callers fail closed).
    pub async fn bucket_owner_namespace(
        &self,
        bucket: &str,
    ) -> Result<Option<String>, GatewaySigV4Error> {
        bucket_owner_namespace(self.authz_store(), bucket)
            .await
            .map_err(|e| GatewaySigV4Error::Backend(e.to_string()))
    }
}

/// Read the active owner afresh, including for operations performed after signing.
pub async fn bucket_owner_namespace(
    store: Arc<auth::authz::AuthzStore>,
    bucket: &str,
) -> model::Result<Option<String>> {
    let bucket = bucket.to_owned();
    let record = tokio::task::spawn_blocking(move || store.get_bucket_owner(&bucket))
        .await
        .map_err(|_| model::Error::Backend("bucket namespace lookup worker failed".into()))??;
    Ok(record.map(|r| r.owner_namespace))
}

/// Owned per-request IAM authorization context for [`GatewaySigV4Authorizer::authorize_session`]
/// and [`GatewaySigV4Authorizer::authorize_anonymous`].
#[derive(Clone, Debug, Default)]
pub struct SigV4AuthzInput {
    pub action: String,
    pub resource_arn: String,
    /// Service principal supplied by the gateway when authorizing role delegation.
    pub passed_to_service: Option<String>,
    pub source_arn: Option<String>,
    pub source_account: Option<String>,
    pub resource_policy_json: Option<String>,
    pub resource_policy_namespace: Option<String>,
    pub transport: FrontDoorTransport,
    pub deny_message: &'static str,
    pub request_id: Option<contracts::RequestId>,
}

/// Quarantine evaluation mode for [`GatewaySigV4Authorizer::verify_session_at`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineMode {
    /// Block writes unconditionally and reads only when `authority.quarantine_blocks_reads()`.
    WriteOrConfiguredReads { is_write: bool },
    /// Block both reads and writes unconditionally when the access key is quarantined.
    AlwaysBlock,
}

/// Single canonical SigV4 + IAM Authorizer verifier shared across gateways.
#[derive(Clone)]
pub struct GatewaySigV4Authorizer {
    pub stack_pool: Option<transport::AgentPool>,
    region: String,
    allowed_services: &'static [&'static str],
    max_clock_skew_secs: u64,
    authority: Option<Arc<auth::Authority>>,
    sync_tracker: Option<Arc<SecuritySyncTracker>>,
}

impl GatewaySigV4Authorizer {
    pub fn new(
        region: impl Into<String>,
        allowed_services: &'static [&'static str],
        max_clock_skew_secs: u64,
        authority: Option<Arc<auth::Authority>>,
    ) -> Self {
        Self {
            region: region.into(),
            allowed_services,
            max_clock_skew_secs,
            authority,
            sync_tracker: None,
            stack_pool: None,
        }
    }

    pub fn with_sync_tracker(mut self, tracker: Arc<SecuritySyncTracker>) -> Self {
        self.sync_tracker = Some(tracker);
        self
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    /// Resolve `aws:SourceIp` and `aws:SecureTransport` on an edge-fronted cluster mTLS
    /// listener: forwarded headers are trusted only from a verified `PeerRole::Edge` principal
    /// (see [`crate::http::forwarded::resolve_edge_transport`], the forwarded-trust SSOT).
    #[cfg(feature = "http-mtls")]
    pub fn resolve_edge_transport(
        &self,
        peer: Option<IpAddr>,
        principal: Option<&pki::PeerPrincipal>,
        headers: &HeaderMap,
    ) -> FrontDoorTransport {
        crate::http::forwarded::resolve_edge_transport(peer, principal, headers)
    }

    /// Check fail-closed security sync staleness gate.
    pub fn check_sync_freshness(&self) -> Result<(), GatewaySigV4Error> {
        if let Some(tracker) = &self.sync_tracker
            && tracker.is_stale_configured(now_ms())
        {
            return Err(GatewaySigV4Error::StaleSecuritySync);
        }
        Ok(())
    }

    /// One forward per live Allow. Any uncertain outcome goes back to
    /// the caller so a retry must repeat the entire signature and IAM check.
    pub async fn publish_stack(
        &self,
        request: SigV4Request<'_>,
        check: auth::authz::AuthzRequest<'_>,
        effect: contracts::stack_rpc::mutation::Effect,
    ) -> model::Result<Vec<u8>> {
        let mut request_check = check;
        if let contracts::stack_rpc::mutation::Effect::CreateQueue { tags, .. } = &effect {
            request_check.request_tags = tags;
        }
        let evaluation = self
            .authorize_stack(request, request_check)
            .await?
            .into_evaluation();
        let reply = self
            .stack_pool
            .as_ref()
            .ok_or(model::Error::FeatureNotActive)?
            .publish_stack_resource(&contracts::stack_rpc::mutation::ServiceCall {
                evaluation,
                effect,
            })
            .await?;
        contracts::stack_rpc::encode(&reply)
    }

    /// Stack dispatch consumes a signed service operation and can never
    /// downgrade to anonymous or cached authorization.
    pub async fn authorize_stack(
        &self,
        request: SigV4Request<'_>,
        check: auth::authz::AuthzRequest<'_>,
    ) -> model::Result<auth::sigv4::stack::StackAllow> {
        self.check_sync_freshness()
            .map_err(|_| model::Error::Unauthorized)?;
        let sync_deadline_ms = self.sync_tracker.as_ref().map_or(u64::MAX, |tracker| {
            tracker
                .last_sync_at_ms()
                .saturating_add(tracker.max_staleness_ms())
                .saturating_add(1)
        });
        let verifier = auth::sigv4::stack::StackVerifier {
            region: &self.region,
            services: self.allowed_services,
            max_clock_skew_secs: self.max_clock_skew_secs,
            sync_deadline_ms,
        };
        self.authority
            .as_ref()
            .ok_or(model::Error::Unauthorized)?
            .authorize_stack(request, &verifier, check)
            .await
    }

    /// Check that a SigV4 Authorization header names an active credential before reading a body.
    /// The caller must still verify the full request signature.
    pub async fn has_active_credential(&self, headers: &http::HeaderMap) -> model::Result<bool> {
        let Ok(Some(access)) = auth::sigv4::authorization_access_key(headers) else {
            return Ok(false);
        };
        let Some(authority) = &self.authority else {
            return Ok(false);
        };
        Ok(authority.signing_session(access).await?.is_some())
    }

    /// Returns `true` when the request carries internal service-invocation headers and an
    /// authority is configured to verify them.
    pub fn has_service_invocation_headers(&self, headers: &http::HeaderMap) -> bool {
        self.authority.is_some() && auth::authz::has_service_invocation_headers(headers)
    }

    /// Verify signed internal service-invocation headers (e.g., `gw-s3` -> `gw-function`).
    pub fn verify_service_invocation_at(
        &self,
        method: &str,
        path: &str,
        invocation_type: &str,
        headers: &http::HeaderMap,
        body: &[u8],
        now_secs: u64,
    ) -> Result<auth::authz::VerifiedServiceInvocation, GatewaySigV4Error> {
        self.check_sync_freshness()?;
        let Some(authority) = &self.authority else {
            return Err(GatewaySigV4Error::NoAuthority);
        };
        auth::authz::verify_service_invocation_headers(
            authority,
            method,
            path,
            invocation_type,
            headers,
            body,
            now_secs,
        )
        .map_err(|e| GatewaySigV4Error::AccessDenied(e.to_string()))
    }

    /// Authorize a pre-verified [`Principal`] (such as an authenticated service principal)
    /// against `input` (including `resource_policy_json`, `source_arn`, and `source_account`).
    pub async fn authorize_principal(
        &self,
        principal: Principal,
        input: SigV4AuthzInput,
    ) -> Result<(), GatewaySigV4Error> {
        self.check_sync_freshness()?;
        let Some(authority) = &self.authority else {
            return Err(GatewaySigV4Error::NoAuthority);
        };
        run_authorizer_blocking(
            Arc::clone(authority.authorizer()),
            principal,
            (input, &[], None),
            (None, None),
            None::<fn(&ContextNeeds) -> model::Result<LazyResourceContext>>,
            VerificationFreshness::CachedDataPlane,
        )
        .await
    }

    /// Verify SigV4 request signature, session token, expiry, staleness, and quarantine at `now_secs`
    /// on the steady-state cached Data-Plane path.
    pub async fn verify_session_at(
        &self,
        request: SigV4Request<'_>,
        quarantine_mode: QuarantineMode,
        now_secs: u64,
    ) -> Result<VerifiedSigV4Session, GatewaySigV4Error> {
        self.verify_session_at_with_freshness(
            request,
            quarantine_mode,
            now_secs,
            VerificationFreshness::CachedDataPlane,
        )
        .await
    }

    /// Verify SigV4 request signature, session token, expiry, staleness, and quarantine at `now_secs`
    /// honoring `freshness` (`CachedDataPlane` vs `LiveControlPlane`).
    pub async fn verify_session_at_with_freshness(
        &self,
        request: SigV4Request<'_>,
        quarantine_mode: QuarantineMode,
        now_secs: u64,
        freshness: VerificationFreshness,
    ) -> Result<VerifiedSigV4Session, GatewaySigV4Error> {
        self.check_sync_freshness()?;
        let Some(authority) = &self.authority else {
            // Still validate SigV4 syntax/signature framing before reporting unknown key,
            // matching AWS DynamoDB/SQS/RDS error semantics.
            let verifier = auth::sigv4::SigV4Verifier::new(
                self.region.clone(),
                self.allowed_services,
                self.max_clock_skew_secs,
            );
            let _ = verifier
                .parse_and_validate_at(request, now_secs)
                .map_err(GatewaySigV4Error::SigV4)?;
            return Err(GatewaySigV4Error::NoAuthority);
        };
        let (access_key, session) = authority
            .verify_sigv4_session_detailed_with_freshness(
                request,
                &self.region,
                self.allowed_services,
                self.max_clock_skew_secs,
                now_secs,
                freshness,
            )
            .await
            .map_err(map_session_err)?;

        check_session_quarantine(
            authority,
            &session,
            &access_key,
            quarantine_mode,
            now_secs,
            freshness,
        )
        .await?;
        Ok(VerifiedSigV4Session {
            access_key,
            session,
            authority: Arc::clone(authority),
        })
    }

    /// Verify SigV4 session and authorize against `input` under the specified `freshness`.
    pub async fn verify_and_authorize_with_freshness(
        &self,
        request: SigV4Request<'_>,
        quarantine_mode: QuarantineMode,
        now_secs: u64,
        input: SigV4AuthzInput,
        freshness: VerificationFreshness,
    ) -> Result<VerifiedSigV4Session, GatewaySigV4Error> {
        let verified = self
            .verify_session_at_with_freshness(request, quarantine_mode, now_secs, freshness)
            .await?;
        self.authorize_session_with_freshness(&verified, input, freshness)
            .await?;
        Ok(verified)
    }

    /// Re-validate the live signing session behind a gateway-minted bearer token that was
    /// bound to an earlier verified SigV4 request (e.g. ECR `GetAuthorizationToken`).
    ///
    /// One canonical order, mirroring a signed request: staleness, live session lookup
    /// (revocation/deletion), then `token_binding` (the caller's MAC + session-binding proof
    /// against the live secret), and only after the token is authenticated the session expiry
    /// and quarantine checks. A forged token therefore never observes expiry or quarantine
    /// state: it fails with [`GatewaySigV4Error::InvalidSecurityToken`].
    pub async fn resume_session_at(
        &self,
        access_key: &str,
        token_binding: impl FnOnce(&SigningSession) -> bool,
        quarantine_mode: QuarantineMode,
        now_secs: u64,
    ) -> Result<VerifiedSigV4Session, GatewaySigV4Error> {
        self.check_sync_freshness()?;
        let Some(authority) = &self.authority else {
            return Err(GatewaySigV4Error::NoAuthority);
        };
        let session = authority
            .signing_session(access_key)
            .await
            .map_err(|e| GatewaySigV4Error::Backend(e.to_string()))?
            .ok_or(GatewaySigV4Error::UnknownAccessKey)?;
        if !token_binding(&session) {
            return Err(GatewaySigV4Error::InvalidSecurityToken);
        }
        if session
            .credential
            .expires_at
            .is_some_and(|exp| exp <= now_secs)
        {
            return Err(GatewaySigV4Error::TokenExpired);
        }
        let principal = session.credential.principal.as_str();
        let blocked = match quarantine_mode {
            QuarantineMode::AlwaysBlock => {
                authority.is_quarantined(access_key) || authority.is_quarantined(principal)
            }
            QuarantineMode::WriteOrConfiguredReads { is_write } => {
                is_session_quarantined(authority, None, principal, access_key, is_write)
            }
        };
        if blocked {
            return Err(GatewaySigV4Error::Quarantined);
        }
        Ok(VerifiedSigV4Session {
            access_key: access_key.to_owned(),
            session,
            authority: Arc::clone(authority),
        })
    }

    /// Authorize an already-verified SigV4 session via `Authorizer::authorize` on `spawn_blocking`.
    pub async fn authorize_session(
        &self,
        verified: &VerifiedSigV4Session,
        input: SigV4AuthzInput,
    ) -> Result<(), GatewaySigV4Error> {
        self.authorize_session_with_freshness(
            verified,
            input,
            VerificationFreshness::CachedDataPlane,
        )
        .await
    }

    /// Authorize an already-verified SigV4 session honoring `freshness` (`CachedDataPlane` vs
    /// `LiveControlPlane`).
    pub async fn authorize_session_with_freshness(
        &self,
        verified: &VerifiedSigV4Session,
        input: SigV4AuthzInput,
        freshness: VerificationFreshness,
    ) -> Result<(), GatewaySigV4Error> {
        Self::authorize_actions(
            verified,
            input,
            &[],
            None::<fn(&ContextNeeds) -> model::Result<LazyResourceContext>>,
            freshness,
            None,
        )
        .await
    }

    /// Authorize an already-verified SigV4 session with an optional lazy context loader
    /// (e.g., `dynamodb:LeadingKeys` extraction in `gw-table`).
    pub async fn authorize_session_with_loader<F>(
        &self,
        verified: &VerifiedSigV4Session,
        input: SigV4AuthzInput,
        tag_loader: Option<F>,
    ) -> Result<(), GatewaySigV4Error>
    where
        F: Fn(&ContextNeeds) -> model::Result<LazyResourceContext> + Send + Sync + 'static,
    {
        self.authorize_session_with_loader_freshness(
            verified,
            input,
            tag_loader,
            VerificationFreshness::CachedDataPlane,
        )
        .await
    }

    /// Authorize an already-verified SigV4 session with an optional lazy context loader honoring
    /// `freshness` (`CachedDataPlane` vs `LiveControlPlane`).
    pub async fn authorize_session_with_loader_freshness<F>(
        &self,
        verified: &VerifiedSigV4Session,
        input: SigV4AuthzInput,
        tag_loader: Option<F>,
        freshness: VerificationFreshness,
    ) -> Result<(), GatewaySigV4Error>
    where
        F: Fn(&ContextNeeds) -> model::Result<LazyResourceContext> + Send + Sync + 'static,
    {
        Self::authorize_actions(verified, input, &[], tag_loader, freshness, None).await
    }

    /// Authorize an already-verified SigV4 session for a request that any of several
    /// equivalent IAM actions may grant (`input.action` plus `equivalent_actions`, e.g. the
    /// native `registry:Pull` and its `ecr:BatchGetImage` alias). The request is allowed when
    /// at least one candidate is allowed and no candidate is explicitly denied: an explicit
    /// `Deny` on any candidate (or a principal-wide credential/quarantine/staleness denial)
    /// fails closed even when a sibling candidate is allowed.
    pub async fn authorize_session_any_action(
        &self,
        verified: &VerifiedSigV4Session,
        input: SigV4AuthzInput,
        equivalent_actions: &'static [&'static str],
    ) -> Result<(), GatewaySigV4Error> {
        Self::authorize_actions(
            verified,
            input,
            equivalent_actions,
            None::<fn(&ContextNeeds) -> model::Result<LazyResourceContext>>,
            VerificationFreshness::CachedDataPlane,
            None,
        )
        .await
    }

    /// The Function code-source preflight already needs the active owner.
    /// Use that single read for both tenant isolation and S3 policy binding.
    pub async fn authorize_owned_s3_object(
        &self,
        verified: &VerifiedSigV4Session,
        input: SigV4AuthzInput,
        freshness: VerificationFreshness,
    ) -> Result<(), GatewaySigV4Error> {
        let denied = || {
            GatewaySigV4Error::AccessDenied(
                "cross-namespace S3 bucket access is not allowed".into(),
            )
        };
        let bucket = contracts::authz::parse_s3_arn(&input.resource_arn)
            .map_err(|_| denied())?
            .bucket;
        let store = verified.authz_store();
        let (namespace, instance) = tokio::task::spawn_blocking(move || {
            let owner = store
                .get_bucket_owner(&bucket)?
                .ok_or(model::Error::Unauthorized)?;
            let instance = owner.active_instance(&bucket)?;
            Ok::<_, model::Error>((owner.owner_namespace, instance))
        })
        .await
        .map_err(|_| denied())?
        .map_err(|_| denied())?;
        if namespace != verified.namespace() {
            return Err(denied());
        }
        Self::authorize_actions(
            verified,
            input,
            &[],
            None::<fn(&ContextNeeds) -> model::Result<LazyResourceContext>>,
            freshness,
            Some(instance),
        )
        .await
    }

    async fn authorize_actions<F>(
        verified: &VerifiedSigV4Session,
        input: SigV4AuthzInput,
        equivalent_actions: &'static [&'static str],
        tag_loader: Option<F>,
        freshness: VerificationFreshness,
        bucket_instance: Option<contracts::containers::BucketInstance>,
    ) -> Result<(), GatewaySigV4Error>
    where
        F: Fn(&ContextNeeds) -> model::Result<LazyResourceContext> + Send + Sync + 'static,
    {
        if let Some(principal) = verified.session.authz_principal().cloned() {
            let authorizer = Arc::clone(verified.authority.authorizer());
            let inline = verified.session.inline_policy_json().map(str::to_owned);
            let sess_pol = verified.session.session_policy_json().map(str::to_owned);
            run_authorizer_blocking(
                authorizer,
                principal,
                (input, equivalent_actions, bucket_instance),
                (inline, sess_pol),
                tag_loader,
                freshness,
            )
            .await
        } else {
            // Sessions without a structured principal never carry policies, so no candidate
            // can be explicitly denied; the canonical session check decides each candidate.
            for action in
                std::iter::once(input.action.as_str()).chain(equivalent_actions.iter().copied())
            {
                let allowed = verified
                    .session
                    .allows(action, &input.resource_arn)
                    .map_err(|e| GatewaySigV4Error::AccessDenied(e.to_string()))?;
                if allowed {
                    return Ok(());
                }
            }
            Err(GatewaySigV4Error::AccessDenied(
                input.deny_message.to_owned(),
            ))
        }
    }

    /// Authorize an unauthenticated (anonymous) request against a resource policy (e.g. SQS).
    pub async fn authorize_anonymous(
        &self,
        input: SigV4AuthzInput,
    ) -> Result<(), GatewaySigV4Error> {
        self.check_sync_freshness()?;
        let Some(authority) = &self.authority else {
            return Err(GatewaySigV4Error::AccessDenied(
                "missing authorization header".to_owned(),
            ));
        };
        run_authorizer_blocking(
            Arc::clone(authority.authorizer()),
            Principal::anonymous(),
            (input, &[], None),
            (None, None),
            None::<fn(&ContextNeeds) -> model::Result<LazyResourceContext>>,
            VerificationFreshness::CachedDataPlane,
        )
        .await
    }
}
