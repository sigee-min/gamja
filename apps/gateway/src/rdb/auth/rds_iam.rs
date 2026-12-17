//! AWS RDS IAM Database Authentication (`rds-db:connect`) presigned SigV4 token verifier.
//!
//! Delegates all SigV4 presigned canonicalization, signing-key derivation, credential lookup,
//! session-token validation, and constant-time HMAC verification to canonical
//! `auth::Authority::verify_presigned_sigv4_session_detailed` (`crates/auth/src/sigv4`), and
//! authorizes `Action = "rds-db:connect"` on
//! `Resource = "arn:gamja:rds-db:<region>:<ns>:dbuser:<cluster>/<dbuser>"` via `auth::Authorizer`.

use auth::{
    authz::{Authorizer, AuthzRequest},
    sigv4::{EMPTY_BODY_SHA256, SigV4PresignedRequest, UNSIGNED_PAYLOAD},
    sts::assume::SigV4SessionError,
};
use contracts::{
    authz::{Arn, Principal},
    iam_actions::rds_db,
    rdb::{RdbError, RdbErrorCode, RdbResult},
};
use gateway_kit::security::SecuritySyncTracker;
use http::{HeaderMap, HeaderValue, header::HOST};
use model::time::{now_ms, now_secs};
use std::{net::IpAddr, sync::Arc};

/// Official AWS RDS IAM token maximum validity duration (15 minutes = 900 seconds).
pub const MAX_RDS_IAM_EXPIRES_SECS: u64 = 900;
const RDS_IAM_ALLOWED_SERVICES: &[&str] = &["rds-db"];
const RDS_IAM_PAYLOAD_HASHES: &[&str] = &[EMPTY_BODY_SHA256, UNSIGNED_PAYLOAD];

/// Parsed AWS RDS IAM presigned `Action=connect` token envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRdsAuthToken {
    pub host_header: String,
    pub db_user: String,
    pub query: String,
}

/// Verified RDS IAM caller metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RdsIamIdentity {
    pub access_key: String,
    pub principal: String,
    pub namespace: String,
}

/// Verifier for AWS `rds-db:connect` presigned SigV4 tokens.
pub struct RdsIamVerifier {
    region: String,
    cluster: String,
    max_clock_skew_secs: u64,
    allow_loopback_plaintext_iam: bool,
    authority: Option<Arc<auth::Authority>>,
    sync_tracker: Option<Arc<SecuritySyncTracker>>,
}

impl RdsIamVerifier {
    pub fn new(
        region: impl Into<String>,
        cluster: impl Into<String>,
        max_clock_skew_secs: u64,
        allow_loopback_plaintext_iam: bool,
        authority: Option<Arc<auth::Authority>>,
    ) -> Self {
        Self {
            region: region.into(),
            cluster: cluster.into(),
            max_clock_skew_secs,
            allow_loopback_plaintext_iam,
            authority,
            sync_tracker: None,
        }
    }

    pub fn with_sync_tracker(mut self, tracker: Arc<SecuritySyncTracker>) -> Self {
        self.sync_tracker = Some(tracker);
        self
    }

    /// Verify `token` for `expected_db_user` via canonical `auth::Authority` presigned SigV4
    /// verification and authorize `rds-db:connect` via `Authorizer`.
    pub async fn verify_connect_token(
        &self,
        token: &str,
        expected_db_user: &str,
        peer_ip: Option<IpAddr>,
        is_tls: bool,
    ) -> RdbResult<RdsIamIdentity> {
        let is_loopback = peer_ip.is_some_and(|ip| ip.is_loopback());
        if !is_tls && !(self.allow_loopback_plaintext_iam && is_loopback) {
            return Err(RdbError::new(
                RdbErrorCode::InvalidAuthorization,
                "TLS is required for AWS RDS IAM database authentication",
            ));
        }
        if let Some(tracker) = &self.sync_tracker
            && tracker.is_stale_configured(now_ms())
        {
            return Err(RdbError::new(
                RdbErrorCode::InvalidAuthorization,
                "security state synchronization is stale",
            ));
        }

        let parsed = parse_rds_auth_token(token)?;
        if parsed.db_user != expected_db_user {
            return Err(RdbError::new(
                RdbErrorCode::InvalidPassword,
                "RDS IAM auth token DBUser mismatch",
            ));
        }

        let Some(authority) = &self.authority else {
            return Err(RdbError::new(
                RdbErrorCode::InvalidAuthorization,
                "IAM authority is not configured",
            ));
        };

        let mut headers = HeaderMap::with_capacity(1);
        let host_val = HeaderValue::from_str(&parsed.host_header).map_err(|_| {
            RdbError::new(
                RdbErrorCode::InvalidPassword,
                "invalid host header in RDS IAM auth token",
            )
        })?;
        headers.insert(HOST, host_val);

        let (access_key, session) = authority
            .verify_presigned_sigv4_session_detailed(
                SigV4PresignedRequest {
                    method: "GET",
                    path: "/",
                    query: &parsed.query,
                    headers: &headers,
                    max_expires_secs: MAX_RDS_IAM_EXPIRES_SECS,
                    allowed_payload_hashes: RDS_IAM_PAYLOAD_HASHES,
                },
                &self.region,
                RDS_IAM_ALLOWED_SERVICES,
                self.max_clock_skew_secs,
                now_secs(),
            )
            .await
            .map_err(map_sigv4_session_error)?;

        if authority.is_quarantined(&access_key) {
            return Err(RdbError::new(
                RdbErrorCode::InvalidAuthorization,
                contracts::QUARANTINED_MSG,
            ));
        }

        let namespace = session
            .authz_principal()
            .map_or_else(|| "root".to_owned(), |p| p.namespace().to_owned());
        let resource_arn =
            Arn::rdb_dbuser(&self.region, &namespace, &self.cluster, expected_db_user)
                .to_gamja_arn();

        if let Some(principal) = session.authz_principal().cloned() {
            authorize_rds_connect(
                Arc::clone(authority.authorizer()),
                principal,
                resource_arn,
                (
                    session.inline_policy_json().map(str::to_owned),
                    session.session_policy_json().map(str::to_owned),
                ),
                peer_ip,
                is_tls,
            )
            .await?;
        } else {
            let allowed = session
                .allows(rds_db::CONNECT, &resource_arn)
                .map_err(|e| RdbError::new(RdbErrorCode::InvalidAuthorization, e.to_string()))?;
            if !allowed {
                return Err(RdbError::new(
                    RdbErrorCode::InvalidAuthorization,
                    "IAM policy denies rds-db:connect",
                ));
            }
        }

        Ok(RdsIamIdentity {
            access_key,
            principal: session.credential.principal,
            namespace,
        })
    }
}

/// Returns `true` when `password` looks like an AWS RDS IAM presigned auth token.
pub fn looks_like_rds_auth_token(password: &str) -> bool {
    password.contains("X-Amz-Signature=") && password.contains("Action=connect")
}

/// Parse an official AWS `aws rds generate-db-auth-token` presigned token URL envelope.
pub fn parse_rds_auth_token(raw: &str) -> RdbResult<ParsedRdsAuthToken> {
    if raw.is_empty() || raw.len() > 8192 {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            "invalid RDS IAM auth token length",
        ));
    }
    let normalized = if raw.starts_with("https://") || raw.starts_with("http://") {
        raw.to_owned()
    } else {
        format!("https://{raw}")
    };
    let parsed_url = url::Url::parse(&normalized).map_err(|_| {
        RdbError::new(
            RdbErrorCode::InvalidPassword,
            "malformed RDS IAM auth token URL",
        )
    })?;
    let host = parsed_url.host_str().ok_or_else(|| {
        RdbError::new(
            RdbErrorCode::InvalidPassword,
            "RDS IAM auth token missing host",
        )
    })?;
    let host_header = match parsed_url.port() {
        Some(port) => format!("{}:{}", host.to_ascii_lowercase(), port),
        None => host.to_ascii_lowercase(),
    };
    if parsed_url.path() != "/" && !parsed_url.path().is_empty() {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            "RDS IAM auth token must target root path '/'",
        ));
    }
    let query = parsed_url.query().unwrap_or("").to_owned();
    let mut action: Option<String> = None;
    let mut db_user: Option<String> = None;
    let mut signed_headers: Option<String> = None;
    for (k, v) in parsed_url.query_pairs() {
        match k.as_ref() {
            "Action" => action = Some(v.into_owned()),
            "DBUser" => db_user = Some(v.into_owned()),
            "X-Amz-SignedHeaders" => signed_headers = Some(v.into_owned()),
            _ => {}
        }
    }
    if action.as_deref() != Some("connect") {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            "RDS IAM auth token Action must be 'connect'",
        ));
    }
    if signed_headers.as_deref() != Some("host") {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            "RDS IAM auth token SignedHeaders must be 'host'",
        ));
    }
    let db_user = db_user.filter(|u| !u.is_empty()).ok_or_else(|| {
        RdbError::new(
            RdbErrorCode::InvalidPassword,
            "RDS IAM auth token missing DBUser",
        )
    })?;

    Ok(ParsedRdsAuthToken {
        host_header,
        db_user,
        query,
    })
}

fn map_sigv4_session_error(err: SigV4SessionError) -> RdbError {
    match err {
        SigV4SessionError::Backend(e) => {
            RdbError::new(RdbErrorCode::InvalidAuthorization, e.to_string())
        }
        SigV4SessionError::SigV4(e) => RdbError::new(RdbErrorCode::InvalidPassword, e.message),
        SigV4SessionError::InvalidHeader(msg) => RdbError::new(RdbErrorCode::InvalidPassword, msg),
        SigV4SessionError::UnknownAccessKey => RdbError::new(
            RdbErrorCode::InvalidPassword,
            "invalid or expired AWS access key",
        ),
        SigV4SessionError::Expired => {
            RdbError::new(RdbErrorCode::InvalidPassword, "AWS security token expired")
        }
        SigV4SessionError::InvalidSecurityToken => {
            RdbError::new(RdbErrorCode::InvalidPassword, "invalid AWS session token")
        }
    }
}

async fn authorize_rds_connect(
    authorizer: Arc<Authorizer>,
    principal: Principal,
    resource_arn: String,
    policies: (Option<String>, Option<String>),
    source_ip: Option<IpAddr>,
    is_tls: bool,
) -> RdbResult<()> {
    let decision = tokio::task::spawn_blocking(move || {
        let mut req = AuthzRequest::new(rds_db::CONNECT, &resource_arn);
        req.source_ip = source_ip;
        req.secure_transport = Some(is_tls);
        req.inline_policy_json = policies.0.as_deref();
        req.session_policy_json = policies.1.as_deref();
        authorizer.authorize(&principal, &req)
    })
    .await
    .map_err(|_| RdbError::new(RdbErrorCode::InvalidAuthorization, "authz worker failed"))?
    .map_err(|e| RdbError::new(RdbErrorCode::InvalidAuthorization, e.to_string()))?;

    if !decision.is_allow() {
        return Err(RdbError::new(
            RdbErrorCode::InvalidAuthorization,
            "IAM caller is not authorized to perform rds-db:connect",
        ));
    }
    Ok(())
}
