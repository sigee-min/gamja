//! Thin RDS Data API (`RDSDataService`) protocol-error adapter over
//! [`gateway_kit::sigv4::GatewaySigV4Authorizer`] (service `"rds-data"`).

use crate::rdb::data_api::{error::DataApiError, secret::SecretLookupCreds};
use auth::sigv4::{SigV4Error, SigV4ErrorKind, SigV4Request};
use contracts::iam_actions::secretsmanager as sm_iam;
use gateway_kit::{
    security::FrontDoorTransport,
    sigv4::{
        GatewaySigV4Authorizer, GatewaySigV4Error, QuarantineMode, SigV4AuthzInput,
        VerificationFreshness,
    },
};
use std::{net::IpAddr, sync::Arc};
use zeroize::Zeroizing;

const ALLOWED_SERVICES: &[&str] = &["rds-data"];
const AUTHZ_BACKEND_ERROR_MSG: &str = "RDS Data API authorization temporarily unavailable";

/// Authenticated caller identity for an RDS Data API request.
#[derive(Clone)]
pub struct RdsDataIdentity {
    pub access_key: String,
    /// Distinct verified IAM principal identifier (`Principal::userid`, unique per static key
    /// or STS session issuance).
    pub principal: String,
    pub namespace: String,
    pub secret_creds: SecretLookupCreds,
}

/// Outcome of authenticating and authorizing an RDS Data API request when a caller needs the
/// SigV4-verified `(principal, namespace)` on an IAM policy denial.
pub enum RdsDataAuthzOutcome {
    Allowed(RdsDataIdentity),
    /// SigV4 signature verification succeeded, then IAM evaluation denied the operation and
    /// recorded the denial.
    Denied {
        principal: String,
        namespace: String,
        error: DataApiError,
    },
}

/// Thin RDS Data API SigV4 verifier & IAM Authorizer wrapper over [`GatewaySigV4Authorizer`].
pub struct RdsDataVerifier {
    pub(crate) inner: GatewaySigV4Authorizer,
}

impl RdsDataVerifier {
    pub(crate) fn from_authorizer(inner: GatewaySigV4Authorizer) -> Self {
        Self { inner }
    }

    pub fn new(
        region: impl Into<String>,
        max_clock_skew_secs: u64,
        authority: Option<Arc<auth::Authority>>,
    ) -> Self {
        Self {
            inner: GatewaySigV4Authorizer::new(
                region,
                ALLOWED_SERVICES,
                max_clock_skew_secs,
                authority,
            ),
        }
    }

    pub fn with_stack_pool(mut self, pool: transport::AgentPool) -> Self {
        self.inner.stack_pool = Some(pool);
        self
    }

    pub fn region(&self) -> &str {
        self.inner.region()
    }

    /// Resolve `aws:SourceIp` / `aws:SecureTransport`, trusting forwarded headers only from a
    /// verified `PeerRole::Edge` mTLS principal (no IP/CIDR trust).
    pub fn resolve_edge_transport(
        &self,
        peer: Option<IpAddr>,
        principal: Option<&gateway_kit::http::PeerPrincipal>,
        headers: &http::HeaderMap,
    ) -> FrontDoorTransport {
        self.inner.resolve_edge_transport(peer, principal, headers)
    }

    pub async fn verify_and_authorize(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        resource_arn: &str,
        secret_arn: Option<&str>,
        transport: FrontDoorTransport,
    ) -> Result<RdsDataIdentity, DataApiError> {
        self.verify_and_authorize_with_freshness(
            request,
            action,
            resource_arn,
            secret_arn,
            transport,
            VerificationFreshness::CachedDataPlane,
        )
        .await
    }

    pub async fn verify_and_authorize_with_freshness(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        resource_arn: &str,
        secret_arn: Option<&str>,
        transport: FrontDoorTransport,
        freshness: VerificationFreshness,
    ) -> Result<RdsDataIdentity, DataApiError> {
        match self
            .verify_and_authorize_outcome(
                request,
                action,
                resource_arn,
                secret_arn,
                transport,
                freshness,
            )
            .await?
        {
            RdsDataAuthzOutcome::Allowed(id) => Ok(id),
            RdsDataAuthzOutcome::Denied { error, .. } => Err(error),
        }
    }

    /// Authenticate SigV4 credentials first, then use the same freshness for IAM evaluation.
    /// The caller identity is available on authorization denial after successful authentication.
    pub async fn verify_and_authorize_outcome(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        resource_arn: &str,
        secret_arn: Option<&str>,
        transport: FrontDoorTransport,
        freshness: VerificationFreshness,
    ) -> Result<RdsDataAuthzOutcome, DataApiError> {
        let now_secs = model::time::now_secs();
        let verified = self
            .inner
            .verify_session_at_with_freshness(
                request,
                QuarantineMode::AlwaysBlock,
                now_secs,
                freshness,
            )
            .await
            .map_err(map_gateway_error)?;

        let namespace = verified.namespace().to_owned();
        let principal = verified
            .session
            .authz_principal()
            .map(contracts::authz::Principal::userid)
            .filter(|uid| !uid.is_empty())
            .or_else(|| {
                let uid = verified.session.user_id();
                (!uid.is_empty()).then_some(uid)
            })
            .unwrap_or(verified.access_key.as_str())
            .to_owned();

        let request_id = model::log::current_request_id()
            .and_then(|raw| contracts::RequestId::parse_strict(&raw).ok());
        if let Err(err) = self
            .inner
            .authorize_session_with_freshness(
                &verified,
                SigV4AuthzInput {
                    passed_to_service: None,
                    source_arn: None,
                    source_account: None,
                    action: action.to_owned(),
                    resource_arn: resource_arn.to_owned(),
                    resource_policy_json: None,
                    resource_policy_namespace: None,
                    transport,
                    deny_message: "caller policy denies requested RDS Data API operation",
                    request_id,
                    branch_id: None,
                },
                freshness,
            )
            .await
        {
            return match err {
                GatewaySigV4Error::AccessDenied(_) => Ok(RdsDataAuthzOutcome::Denied {
                    principal,
                    namespace,
                    error: map_gateway_error(err),
                }),
                other => Err(map_gateway_error(other)),
            };
        }

        if let Some(sec_arn) = secret_arn
            && let Err(err) = self
                .inner
                .authorize_session_with_freshness(
                    &verified,
                    SigV4AuthzInput {
                        passed_to_service: None,
                        source_arn: None,
                        source_account: None,
                        action: sm_iam::GET_SECRET_VALUE.to_owned(),
                        resource_arn: sec_arn.to_owned(),
                        resource_policy_json: None,
                        resource_policy_namespace: None,
                        transport,
                        deny_message: "caller policy denies secretsmanager:GetSecretValue for secretArn",
                        request_id,
                        branch_id: None,
                    },
                    freshness,
                )
                .await
        {
            return match err {
                GatewaySigV4Error::AccessDenied(_) => Ok(RdsDataAuthzOutcome::Denied {
                    principal,
                    namespace,
                    error: map_gateway_error(err),
                }),
                other => Err(map_gateway_error(other)),
            };
        }

        let secret_creds = SecretLookupCreds {
            access_key: verified.access_key.clone(),
            secret_key: Zeroizing::new(
                verified
                    .session
                    .credential
                    .secret_key
                    .expose_secret()
                    .to_owned(),
            ),
            session_token: verified
                .session
                .credential
                .session_token
                .map(|t| Zeroizing::new(t.to_owned())),
        };
        Ok(RdsDataAuthzOutcome::Allowed(RdsDataIdentity {
            access_key: verified.access_key,
            principal,
            namespace,
            secret_creds,
        }))
    }
}

fn map_gateway_error(err: GatewaySigV4Error) -> DataApiError {
    match err {
        GatewaySigV4Error::StaleSecuritySync => {
            DataApiError::access_denied("security state synchronization is stale")
        }
        GatewaySigV4Error::NoAuthority => DataApiError::access_denied("unknown AWS access key"),
        GatewaySigV4Error::SigV4(e) => map_sigv4_error(e),
        GatewaySigV4Error::InvalidHeader(msg) => DataApiError::bad_request(msg),
        GatewaySigV4Error::UnknownAccessKey => {
            DataApiError::access_denied("invalid or expired AWS access key")
        }
        GatewaySigV4Error::TokenExpired => DataApiError::access_denied("security token expired"),
        GatewaySigV4Error::InvalidSecurityToken => {
            DataApiError::access_denied("invalid security token")
        }
        GatewaySigV4Error::Quarantined => DataApiError::access_denied(contracts::QUARANTINED_MSG),
        GatewaySigV4Error::AccessDenied(msg) => DataApiError::access_denied(msg),
        GatewaySigV4Error::Backend(msg) => {
            model::log::error(
                "gw-rdb",
                "authorization backend failure",
                &[model::log::Field::str("error", &msg)],
            );
            DataApiError::internal(AUTHZ_BACKEND_ERROR_MSG)
        }
    }
}

fn map_sigv4_error(err: SigV4Error) -> DataApiError {
    match err.kind {
        SigV4ErrorKind::InvalidHeader => DataApiError::bad_request(err.message),
        _ => DataApiError::access_denied(err.message),
    }
}
