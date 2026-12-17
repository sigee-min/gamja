//! Thin SQS protocol-error adapter over [`gateway_kit::sigv4::GatewaySigV4Authorizer`]
//! with queue resource-policy and anonymous-caller support.

#[cfg(test)]
pub use auth::sigv4::SigV4Credentials;
pub use auth::sigv4::SigV4Request;

use auth::sigv4::{SigV4Error, SigV4ErrorKind};
use contracts::sqs::SqsError;
use gateway_kit::{
    security::{FrontDoorTransport, SecuritySyncTracker},
    sigv4::{
        GatewaySigV4Authorizer, GatewaySigV4Error, QuarantineMode, SigV4AuthzInput,
        VerificationFreshness, VerifiedSigV4Session,
    },
};
use http::HeaderMap;
use std::{net::IpAddr, sync::Arc};

const ALLOWED_SERVICES: &[&str] = &["sqs"];
const AUTHZ_BACKEND_ERROR_MSG: &str = "SQS authorization temporarily unavailable";

/// Authenticated SQS caller: a verified SigV4 session or an unsigned (anonymous) request whose
/// only possible grant is a queue resource policy naming `Principal::anonymous()`.
pub enum SqsCaller {
    Anonymous,
    Session(Box<VerifiedSigV4Session>),
}

impl std::fmt::Debug for SqsCaller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Anonymous => f.write_str("Anonymous"),
            Self::Session(session) => f
                .debug_struct("Session")
                .field("principal", &session.principal_name())
                .field("namespace", &session.namespace())
                .finish(),
        }
    }
}

impl SqsCaller {
    /// Authenticated IAM namespace; `None` for anonymous callers, which own no namespace.
    pub fn namespace(&self) -> Option<&str> {
        match self {
            Self::Anonymous => None,
            Self::Session(session) => Some(session.namespace()),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SqsAuthContext {
    pub resource_arn: String,
    pub resource_policy_json: Option<String>,
    pub resource_policy_namespace: Option<String>,
    pub source_ip: Option<IpAddr>,
    pub secure_transport: Option<bool>,
    pub request_id: Option<contracts::RequestId>,
}

/// Thin SQS SigV4 verifier & IAM Authorizer wrapper over [`GatewaySigV4Authorizer`].
pub struct SigV4Verifier {
    pub(crate) inner: GatewaySigV4Authorizer,
}

impl SigV4Verifier {
    pub fn new(
        region: impl Into<String>,
        max_clock_skew_secs: u64,
        authority: Option<Arc<auth::Authority>>,
    ) -> model::Result<Self> {
        Ok(Self {
            inner: GatewaySigV4Authorizer::new(
                region,
                ALLOWED_SERVICES,
                max_clock_skew_secs,
                authority,
            ),
        })
    }

    pub(crate) fn with_stack_pool(mut self, pool: transport::AgentPool) -> Self {
        self.inner.stack_pool = Some(pool);
        self
    }

    pub fn with_sync_tracker(mut self, tracker: Arc<SecuritySyncTracker>) -> Self {
        self.inner = self.inner.with_sync_tracker(tracker);
        self
    }

    pub fn region(&self) -> &str {
        self.inner.region()
    }

    /// Resolve effective client `source_ip` and `aws:SecureTransport`: forwarded headers are
    /// trusted only from a verified `PeerRole::Edge` mTLS principal (no IP/CIDR trust).
    pub fn resolve_edge_transport(
        &self,
        peer: Option<IpAddr>,
        principal: Option<&gateway_kit::http::PeerPrincipal>,
        headers: &HeaderMap,
    ) -> FrontDoorTransport {
        self.inner.resolve_edge_transport(peer, principal, headers)
    }

    /// Verify SigV4 signature, session token, staleness and quarantine. Authorization runs
    /// separately in [`Self::authorize`] so the resource ARN is built from the caller namespace.
    #[cfg(test)]
    pub async fn authenticate(
        &self,
        request: SigV4Request<'_>,
        is_write: bool,
    ) -> Result<SqsCaller, SqsError> {
        self.authenticate_with_freshness(request, is_write, VerificationFreshness::CachedDataPlane)
            .await
    }

    /// Verify SigV4 signature, session token, staleness and quarantine honoring `freshness`
    /// (`CachedDataPlane` vs `LiveControlPlane`).
    pub async fn authenticate_with_freshness(
        &self,
        request: SigV4Request<'_>,
        is_write: bool,
        freshness: VerificationFreshness,
    ) -> Result<SqsCaller, SqsError> {
        if !request.headers.contains_key(http::header::AUTHORIZATION) {
            return Ok(SqsCaller::Anonymous);
        }
        let verified = self
            .inner
            .verify_session_at_with_freshness(
                request,
                QuarantineMode::WriteOrConfiguredReads { is_write },
                model::time::now_secs(),
                freshness,
            )
            .await
            .map_err(map_gateway_error)?;
        Ok(SqsCaller::Session(Box::new(verified)))
    }

    /// Authorize `action` on `ctx.resource_arn` for an authenticated `caller`.
    #[cfg(test)]
    pub async fn authorize(
        &self,
        caller: &SqsCaller,
        action: &str,
        ctx: SqsAuthContext,
    ) -> Result<(), SqsError> {
        self.authorize_with_freshness(caller, action, ctx, VerificationFreshness::CachedDataPlane)
            .await
    }

    /// Authorize `action` on `ctx.resource_arn` for `caller` honoring `freshness`.
    pub async fn authorize_with_freshness(
        &self,
        caller: &SqsCaller,
        action: &str,
        ctx: SqsAuthContext,
        freshness: VerificationFreshness,
    ) -> Result<(), SqsError> {
        let authz_input = SigV4AuthzInput {
            passed_to_service: None,
            source_arn: None,
            source_account: None,
            action: action.to_owned(),
            resource_arn: ctx.resource_arn,
            resource_policy_json: ctx.resource_policy_json,
            resource_policy_namespace: ctx.resource_policy_namespace,
            transport: FrontDoorTransport::resolved(ctx.source_ip, ctx.secure_transport),
            deny_message: "caller policy denies requested SQS operation",
            request_id: ctx.request_id,
            branch_id: None,
        };
        match caller {
            SqsCaller::Anonymous => self.inner.authorize_anonymous(authz_input).await,
            SqsCaller::Session(verified) => {
                self.inner
                    .authorize_session_with_freshness(verified, authz_input, freshness)
                    .await
            }
        }
        .map_err(map_gateway_error)
    }
}

fn map_gateway_error(err: GatewaySigV4Error) -> SqsError {
    match err {
        GatewaySigV4Error::StaleSecuritySync => {
            SqsError::access_denied("security state synchronization is stale")
        }
        GatewaySigV4Error::NoAuthority => SqsError::access_denied("unknown AWS access key"),
        GatewaySigV4Error::SigV4(e) => map_sigv4_error(e),
        GatewaySigV4Error::InvalidHeader(msg) => SqsError::invalid_param(msg),
        GatewaySigV4Error::UnknownAccessKey => {
            SqsError::access_denied("invalid or expired AWS access key")
        }
        GatewaySigV4Error::TokenExpired => SqsError::access_denied("security token expired"),
        GatewaySigV4Error::InvalidSecurityToken => {
            SqsError::access_denied("invalid security token")
        }
        GatewaySigV4Error::Quarantined => SqsError::access_denied(contracts::QUARANTINED_MSG),
        GatewaySigV4Error::AccessDenied(msg) => SqsError::access_denied(msg),
        GatewaySigV4Error::Backend(msg) => {
            model::log::error(
                "gw-sqs",
                "authorization backend failure",
                &[model::log::Field::str("error", &msg)],
            );
            SqsError::internal(AUTHZ_BACKEND_ERROR_MSG)
        }
    }
}

fn map_sigv4_error(err: SigV4Error) -> SqsError {
    match err.kind {
        SigV4ErrorKind::MissingAuthorization => SqsError::access_denied(err.message),
        SigV4ErrorKind::InvalidHeader => SqsError::invalid_param(err.message),
        _ => SqsError::access_denied(err.message),
    }
}

#[cfg(test)]
pub fn sign_v4(
    credentials: SigV4Credentials<'_>,
    method: &str,
    path: &str,
    host: &str,
    amz_date: &str,
    target: Option<&str>,
    body: &[u8],
) -> String {
    use auth::sigv4::sha256_hex;
    let payload_hash = sha256_hex(body);
    let mut headers = vec![
        ("host", host),
        (
            contracts::headers::amz::CONTENT_SHA256,
            payload_hash.as_str(),
        ),
        (contracts::headers::amz::DATE, amz_date),
    ];
    if let Some(t) = target {
        headers.push((contracts::headers::amz::TARGET, t));
    }
    auth::sigv4::sign_v4(
        credentials,
        method,
        path,
        "",
        &headers,
        amz_date,
        &payload_hash,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::sqs::SqsErrorCode;

    #[test]
    fn backend_error_maps_to_retryable_500_with_safe_message_and_logs_internal_detail() {
        let secret = "internal-sqs-authz-rpc-saturation-detail";
        let capture = model::log::LogCapture::new(model::log::LogLevel::Error);
        let err = map_gateway_error(GatewaySigV4Error::Backend(secret.to_owned()));
        assert_eq!(err.code, SqsErrorCode::InternalError);
        assert_eq!(err.code.http_status(), 500);
        assert_eq!(err.code.fault_type(), "Receiver");
        assert_eq!(err.message, AUTHZ_BACKEND_ERROR_MSG);
        assert!(!err.message.contains(secret));
        assert!(
            capture.snapshot().contains(secret),
            "internal backend error detail must be logged"
        );

        assert_eq!(
            map_gateway_error(GatewaySigV4Error::AccessDenied("policy denied".into())).code,
            SqsErrorCode::AccessDenied
        );
        assert_eq!(
            map_gateway_error(GatewaySigV4Error::Quarantined).code,
            SqsErrorCode::AccessDenied
        );
        assert_eq!(
            map_gateway_error(GatewaySigV4Error::TokenExpired).code,
            SqsErrorCode::AccessDenied
        );
        assert_eq!(
            map_gateway_error(GatewaySigV4Error::UnknownAccessKey).code,
            SqsErrorCode::AccessDenied
        );
        assert_eq!(
            map_gateway_error(GatewaySigV4Error::InvalidSecurityToken).code,
            SqsErrorCode::AccessDenied
        );
    }
}
