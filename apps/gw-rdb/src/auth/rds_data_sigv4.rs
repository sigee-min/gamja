//! Thin RDS Data API (`RDSDataService`) protocol-error adapter over
//! [`gateway_kit::sigv4::GatewaySigV4Authorizer`] (service `"rds-data"`).

use crate::data_api::{error::DataApiError, secret::SecretLookupCreds};
use auth::sigv4::{SigV4Error, SigV4ErrorKind, SigV4Request};
use contracts::iam_actions::secretsmanager as sm_iam;
use gateway_kit::{
    security::{FrontDoorTransport, SecuritySyncTracker},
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

    pub fn with_sync_tracker(mut self, tracker: Arc<SecuritySyncTracker>) -> Self {
        self.inner = self.inner.with_sync_tracker(tracker);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_api::error::DataApiErrorKind;
    use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
    use contracts::{
        table::{GetItemReq, GetItemResp, PlatformTableClient, TableId, TablePort, platform_specs},
        test_support::{MemTable, TestTablePort},
    };
    use http::{HeaderMap, HeaderValue, StatusCode};
    use std::sync::atomic::{AtomicBool, Ordering};

    fn signed_execute_headers(ak: &str, sk: &str, body: &[u8]) -> HeaderMap {
        let amz_date = model::time::format_amz_date(model::time::now_secs());
        let payload_hash = sha256_hex(body);
        let authz = sign_v4(
            SigV4Credentials {
                access_key: ak,
                secret_key: sk,
                region: "us-east-1",
                service: "rds-data",
            },
            "POST",
            "/Execute",
            "",
            &[
                ("host", "localhost"),
                (contracts::headers::amz::CONTENT_SHA256, &payload_hash),
                (contracts::headers::amz::DATE, &amz_date),
            ],
            &amz_date,
            &payload_hash,
        );
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("localhost"));
        headers.insert(
            contracts::headers::amz::CONTENT_SHA256,
            HeaderValue::from_str(&payload_hash).unwrap(),
        );
        headers.insert(
            contracts::headers::amz::DATE,
            HeaderValue::from_str(&amz_date).unwrap(),
        );
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&authz).unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn backend_error_maps_to_retryable_500_with_safe_message_and_preserves_denials() {
        const SECRET: &str = "internal-rds-data-authz-rpc-saturation-detail";
        let capture = model::log::LogCapture::new(model::log::LogLevel::Error);
        let mapped = map_gateway_error(GatewaySigV4Error::Backend(SECRET.to_owned()));
        assert_eq!(mapped.kind, DataApiErrorKind::InternalServerErrorException);
        assert_eq!(mapped.kind.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(mapped.message, AUTHZ_BACKEND_ERROR_MSG);
        assert!(!mapped.message.contains(SECRET));
        assert!(
            capture.snapshot().contains(SECRET),
            "internal backend error detail must be logged"
        );

        assert_eq!(
            map_gateway_error(GatewaySigV4Error::AccessDenied("denied".into())).kind,
            DataApiErrorKind::AccessDeniedException
        );
        assert_eq!(
            map_gateway_error(GatewaySigV4Error::Quarantined).kind,
            DataApiErrorKind::AccessDeniedException
        );
        assert_eq!(
            map_gateway_error(GatewaySigV4Error::TokenExpired).kind,
            DataApiErrorKind::AccessDeniedException
        );
        assert_eq!(
            map_gateway_error(GatewaySigV4Error::UnknownAccessKey).kind,
            DataApiErrorKind::AccessDeniedException
        );
        assert_eq!(
            map_gateway_error(GatewaySigV4Error::InvalidSecurityToken).kind,
            DataApiErrorKind::AccessDeniedException
        );

        struct FaultableAuthTable {
            inner: Arc<MemTable>,
            sessions_table: parking_lot::Mutex<Option<TableId>>,
            fail_authz_reads: AtomicBool,
        }
        impl TestTablePort for FaultableAuthTable {
            fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
                Some(self.inner.as_ref())
            }
            fn get_item(&self, req: &GetItemReq) -> model::Result<GetItemResp> {
                if self.fail_authz_reads.load(Ordering::Acquire)
                    && *self.sessions_table.lock() != Some(req.table_id)
                {
                    return Err(model::Error::ResourceExhausted(SECRET.into()));
                }
                self.inner.get_item(req)
            }
        }
        contracts::impl_table_port!(FaultableAuthTable);
        contracts::reject_vector_search!(FaultableAuthTable);

        let inner = Arc::new(MemTable::new());
        let raw = Arc::new(FaultableAuthTable {
            inner: Arc::clone(&inner),
            sessions_table: parking_lot::Mutex::new(None),
            fail_authz_reads: AtomicBool::new(false),
        });
        let tables = PlatformTableClient::new(raw.clone(), inner.clone()).with_directory(inner);
        let mut cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
        cfg.network.allow_insecure_loopback = true;
        let authority = auth::Authority::new(tables.clone(), cfg).await.unwrap();
        let sessions_tid = tables
            .ensure_table(&platform_specs::auth_sessions_spec())
            .unwrap();
        *raw.sessions_table.lock() = Some(sessions_tid);

        let allow_key = authority
            .create_static_key_as_root(auth::static_key::CreateStaticKeyRequest {
                name: "rds-data-backend-allow".into(),
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"rds-data:ExecuteStatement","Resource":"*"}]}"#
                        .into(),
                ),
                ..Default::default()
            })
            .await
            .unwrap();
        let deny_key = authority
            .create_static_key_as_root(auth::static_key::CreateStaticKeyRequest {
                name: "rds-data-backend-deny".into(),
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"rds-data:ExecuteStatement","Resource":"*"}]}"#
                        .into(),
                ),
                ..Default::default()
            })
            .await
            .unwrap();

        let verifier = RdsDataVerifier::new("us-east-1", 300, Some(Arc::clone(&authority)));
        let body = b"{}";
        let allow_headers = signed_execute_headers(
            &allow_key.access_key,
            allow_key.secret_access_key.expose_secret(),
            body,
        );
        let deny_headers = signed_execute_headers(
            &deny_key.access_key,
            deny_key.secret_access_key.expose_secret(),
            body,
        );
        let resource_arn = "arn:gamja:rdb:us-east-1:root:cluster:default";

        raw.fail_authz_reads.store(true, Ordering::Release);
        authority.authorizer().invalidate_cache();
        let backend_err = verifier
            .verify_and_authorize_outcome(
                SigV4Request {
                    method: "POST",
                    path: "/Execute",
                    query: "",
                    headers: &allow_headers,
                    body,
                },
                contracts::iam_actions::rds_data::EXECUTE_STATEMENT,
                resource_arn,
                None,
                FrontDoorTransport::default(),
                VerificationFreshness::CachedDataPlane,
            )
            .await
            .err()
            .expect("authz backend failure must return Err, not RdsDataAuthzOutcome::Denied");
        assert_eq!(
            backend_err.kind,
            DataApiErrorKind::InternalServerErrorException
        );
        assert_eq!(backend_err.message, AUTHZ_BACKEND_ERROR_MSG);
        assert!(!backend_err.message.contains(SECRET));

        raw.fail_authz_reads.store(false, Ordering::Release);
        let outcome = verifier
            .verify_and_authorize_outcome(
                SigV4Request {
                    method: "POST",
                    path: "/Execute",
                    query: "",
                    headers: &deny_headers,
                    body,
                },
                contracts::iam_actions::rds_data::EXECUTE_STATEMENT,
                resource_arn,
                None,
                FrontDoorTransport::default(),
                VerificationFreshness::CachedDataPlane,
            )
            .await
            .expect("explicit policy denial must stay RdsDataAuthzOutcome::Denied");
        match outcome {
            RdsDataAuthzOutcome::Denied { error, .. } => {
                assert_eq!(error.kind, DataApiErrorKind::AccessDeniedException);
            }
            RdsDataAuthzOutcome::Allowed(_) => panic!("explicit deny must not allow"),
        }
    }
}
