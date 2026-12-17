//! Quarantine, token-comparison, and blocking-authorizer helpers for [`super::GatewaySigV4Authorizer`].

use super::{GatewaySigV4Error, QuarantineMode, SigV4AuthzInput, VerificationFreshness};
use auth::{
    authz::{Authorizer, AuthzRequest, LazyResourceContext, LazyTagLoader},
    sts::{SigV4SessionError, SigningSession},
};
use contracts::{
    QuarantineSet,
    authz::{ContextNeeds, Decision, DenyKind, DenyReason, Principal},
};
use model::crypto::ct_eq;
use std::sync::Arc;

pub(super) async fn check_session_quarantine(
    authority: &Arc<auth::Authority>,
    session: &SigningSession,
    access_key: &str,
    quarantine_mode: QuarantineMode,
    now_secs: u64,
    freshness: VerificationFreshness,
) -> Result<(), GatewaySigV4Error> {
    match freshness {
        VerificationFreshness::CachedDataPlane => {
            let blocked = match quarantine_mode {
                QuarantineMode::AlwaysBlock => authority.is_quarantined(access_key),
                QuarantineMode::WriteOrConfiguredReads { is_write } => {
                    is_session_quarantined(authority, None, "", access_key, is_write)
                }
            };
            if blocked {
                return Err(GatewaySigV4Error::Quarantined);
            }
            Ok(())
        }
        VerificationFreshness::LiveControlPlane => {
            let must_check = match quarantine_mode {
                QuarantineMode::AlwaysBlock => true,
                QuarantineMode::WriteOrConfiguredReads { is_write } => {
                    is_write || authority.quarantine_blocks_reads()
                }
            };
            if !must_check {
                return Ok(());
            }
            let quarantined = authority
                .check_session_quarantine_live(access_key, session, now_secs)
                .await
                .map_err(|e| GatewaySigV4Error::Backend(e.to_string()))?;
            if quarantined {
                return Err(GatewaySigV4Error::Quarantined);
            }
            Ok(())
        }
    }
}

/// Constant-time check matching an expected optional session token against a supplied header value.
pub fn verify_session_token(expected: Option<&str>, supplied: Option<&str>) -> bool {
    match (expected, supplied) {
        (Some(exp), Some(sup)) => ct_eq(exp.as_bytes(), sup.as_bytes()),
        (None, None) => true,
        _ => false,
    }
}

/// Shared fail-closed quarantine check across both `auth::Authority` and an optional local
/// `QuarantineSet` (used by `gw-s3`, `gw-table`, `gw-sqs`, `gw-rdb`).
pub fn is_session_quarantined(
    authority: &auth::Authority,
    local_quarantine: Option<&QuarantineSet>,
    principal: &str,
    access_key: &str,
    is_write: bool,
) -> bool {
    let check_local = local_quarantine.is_some_and(|q| is_write || q.block_reads());
    let check_auth = is_write || authority.quarantine_blocks_reads();
    if check_local
        && let Some(q) = local_quarantine
        && ((!principal.is_empty() && q.is_quarantined(principal))
            || (!access_key.is_empty() && q.is_quarantined(access_key)))
    {
        return true;
    }
    check_auth
        && ((!principal.is_empty() && authority.is_quarantined(principal))
            || (!access_key.is_empty() && authority.is_quarantined(access_key)))
}

/// Run a synchronous `Authorizer` closure safely inside either a multi-threaded Tokio runtime
/// (`block_in_place`) or a non-multi-threaded context (used by `gw-s3` credential provider).
pub fn eval_authorizer_in_place<R>(run: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(run)
        }
        _ => run(),
    }
}

#[derive(Debug)]
struct TagLoaderError(GatewaySigV4Error);

impl std::fmt::Display for TagLoaderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

impl std::error::Error for TagLoaderError {}

pub(super) async fn run_authorizer_blocking<F>(
    authorizer: Arc<Authorizer>,
    principal: Principal,
    (input, equivalent_actions, bucket_instance): (
        SigV4AuthzInput,
        &'static [&'static str],
        Option<contracts::containers::BucketInstance>,
    ),
    policies: (Option<String>, Option<String>),
    tag_loader: Option<F>,
    freshness: VerificationFreshness,
) -> Result<(), GatewaySigV4Error>
where
    F: Fn(&ContextNeeds) -> Result<LazyResourceContext, GatewaySigV4Error> + Send + Sync + 'static,
{
    let deny_message = input.deny_message;
    let decision = tokio::task::spawn_blocking(move || {
        let eval = || {
            let adapted_loader = tag_loader.as_ref().map(|loader| {
                move |needs: &ContextNeeds| -> model::Result<LazyResourceContext> {
                    loader(needs).map_err(|err| model::Error::backend(TagLoaderError(err)))
                }
            });
            let mut decision = Decision::Deny(DenyReason::IMPLICIT_DENY);
            let candidates =
                std::iter::once(input.action.as_str()).chain(equivalent_actions.iter().copied());
            for action in candidates {
                let mut req = AuthzRequest::new(action, &input.resource_arn);
                req.bucket_instance = bucket_instance;
                req.source_ip = input.transport.source_ip;
                req.source_arn = input.source_arn.as_deref();
                req.source_account = input.source_account.as_deref();
                req.secure_transport = input.transport.secure_transport;
                req.passed_to_service = input.passed_to_service.as_deref();
                req.inline_policy_json = policies.0.as_deref();
                req.session_policy_json = policies.1.as_deref();
                req.resource_policy_json = input.resource_policy_json.as_deref();
                req.resource_policy_namespace = input.resource_policy_namespace.as_deref();
                req.request_id = input.request_id;
                req.branch_id = input.branch_id.as_deref();
                if let Some(loader) = adapted_loader.as_ref() {
                    req.tag_loader = Some(loader as LazyTagLoader<'_>);
                }
                match authorizer.authorize_with_freshness(&principal, &req, freshness)? {
                    Decision::Allow => decision = Decision::Allow,
                    // Candidate-specific "not granted" outcomes leave sibling candidates in play.
                    Decision::Deny(ref reason)
                        if matches!(
                            reason.kind,
                            DenyKind::ImplicitDeny
                                | DenyKind::AuthoringBoundary
                                | DenyKind::PermissionBoundary
                                | DenyKind::SessionPolicy
                        ) => {}
                    // Explicit deny and principal-wide denials are terminal for every candidate.
                    denied @ Decision::Deny(_) => return Ok(denied),
                }
            }
            Ok::<_, model::Error>(decision)
        };
        crate::with_blocking_request_id(input.request_id, eval)
    })
    .await
    .map_err(|_| GatewaySigV4Error::Backend("authorization worker failed".to_owned()))?
    .map_err(|e| match e {
        model::Error::Backend(boxed) => match boxed.downcast::<TagLoaderError>() {
            Ok(loader_err) => loader_err.0,
            Err(other) => GatewaySigV4Error::Backend(other.to_string()),
        },
        other => GatewaySigV4Error::Backend(other.to_string()),
    })?;

    if !decision.is_allow() {
        return Err(GatewaySigV4Error::AccessDenied(deny_message.to_owned()));
    }
    Ok(())
}

pub(super) fn map_session_err(err: SigV4SessionError) -> GatewaySigV4Error {
    match err {
        SigV4SessionError::SigV4(e) => GatewaySigV4Error::SigV4(e),
        SigV4SessionError::InvalidHeader(msg) => GatewaySigV4Error::InvalidHeader(msg),
        SigV4SessionError::UnknownAccessKey => GatewaySigV4Error::UnknownAccessKey,
        SigV4SessionError::Expired => GatewaySigV4Error::TokenExpired,
        SigV4SessionError::InvalidSecurityToken => GatewaySigV4Error::InvalidSecurityToken,
        SigV4SessionError::Backend(e) => GatewaySigV4Error::Backend(e.to_string()),
    }
}
