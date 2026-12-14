//! AWS ECR boundary for `gamja-gw-registry`: SigV4 (`service = "ecr"`) authentication,
//! `ecr:*` IAM authorization over canonical `arn:gamja:registry:{region}:{ns}:...` resources,
//! and the `GetAuthorizationToken` -> OCI v2 `Basic AWS:<token>` login bridge.
//!
//! Login tokens are sealed with a key derived from the caller's live signing secret and are
//! re-validated against the live `Authority` session on every use, so revoking or quarantining
//! the IAM user / STS session invalidates them immediately with no secondary session store.

use crate::identity::{FrontDoor, registry_arn};
use auth::http::front_door::{BasicCredentials, FrontDoorTransport, ParsedAuthorization};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use contracts::{authz::Arn, iam_actions::ecr};
use gateway_kit::{
    security::SecuritySyncTracker,
    sigv4::{
        GatewaySigV4Authorizer, GatewaySigV4Error, QuarantineMode, SigV4AuthzInput,
        VerifiedSigV4Session,
    },
};
use http::HeaderMap;
use model::{
    Error, Result,
    crypto::{ct_eq, hmac_sha256, sha256},
    time::now_secs,
};
use registry::{
    ClientPeer, EcrAuthzRequest, EcrGrant,
    ecr::{AuthorizationData, EcrError, EcrHook, EcrRequestContext},
};
use std::sync::Arc;

const ALLOWED_SERVICES: &[&str] = &["ecr"];
const MAX_CLOCK_SKEW_SECS: u64 = 300;
/// AWS ECR authorization tokens are valid for at most 12 hours.
pub(crate) const TOKEN_TTL_SECS: u64 = 12 * 3600;
pub(crate) const TOKEN_PREFIX: &str = "gecr1.";
const TOKEN_USERNAME: &str = "AWS";
const TOKEN_KEY_DOMAIN: &[u8] = b"gamja-ecr-authorization-token-v1";
const MAX_TOKEN_BYTES: usize = 1024;
const NO_SESSION_TOKEN: &str = "-";

/// Map an ECR JSON 1.1 operation name to its canonical `ecr:*` IAM action.
pub(crate) fn ecr_iam_action(operation: &str) -> Option<&'static str> {
    Some(match operation {
        "GetAuthorizationToken" => ecr::GET_AUTHORIZATION_TOKEN,
        "CreateRepository" => ecr::CREATE_REPOSITORY,
        "DescribeRepositories" => ecr::DESCRIBE_REPOSITORIES,
        "DeleteRepository" => ecr::DELETE_REPOSITORY,
        "ListImages" => ecr::LIST_IMAGES,
        "DescribeImages" => ecr::DESCRIBE_IMAGES,
        "BatchGetImage" => ecr::BATCH_GET_IMAGE,
        "BatchDeleteImage" => ecr::BATCH_DELETE_IMAGE,
        "BatchCheckLayerAvailability" => ecr::BATCH_CHECK_LAYER_AVAILABILITY,
        "PutImage" => ecr::PUT_IMAGE,
        _ => return None,
    })
}

fn is_write_operation(operation: &str) -> bool {
    matches!(
        operation,
        "CreateRepository" | "DeleteRepository" | "BatchDeleteImage" | "PutImage"
    )
}

/// Decoded, not yet verified `gecr1.` login token claims.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TokenClaims {
    pub access_key: String,
    pub session_binding: String,
    pub expires_at: u64,
}

fn token_key(secret: &str) -> [u8; 32] {
    hmac_sha256(secret.as_bytes(), TOKEN_KEY_DOMAIN)
}

fn session_binding(session_token: Option<&str>) -> String {
    session_token.map_or_else(
        || NO_SESSION_TOKEN.to_owned(),
        |token| model::hex::encode(&sha256(token.as_bytes())),
    )
}

/// Seal `claims` into `gecr1.<payload>.<mac>` with the caller's signing `secret`.
pub(crate) fn seal_token(claims: &TokenClaims, secret: &str) -> String {
    let payload = format!(
        "{}.{}.{}",
        claims.access_key, claims.session_binding, claims.expires_at
    );
    let body = format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(payload));
    let mac = hmac_sha256(&token_key(secret), body.as_bytes());
    format!("{body}.{}", URL_SAFE_NO_PAD.encode(mac))
}

/// Split and decode a `gecr1.` token without verifying its MAC.
pub(crate) fn open_token(token: &str) -> Option<(TokenClaims, &str, Vec<u8>)> {
    if token.len() > MAX_TOKEN_BYTES {
        return None;
    }
    let (body, mac) = token.rsplit_once('.')?;
    let payload = URL_SAFE_NO_PAD
        .decode(body.strip_prefix(TOKEN_PREFIX)?)
        .ok()?;
    let mac = URL_SAFE_NO_PAD.decode(mac).ok()?;
    let mut parts = std::str::from_utf8(&payload).ok()?.split('.');
    let (access_key, binding, expires) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || access_key.is_empty() || binding.is_empty() {
        return None;
    }
    let claims = TokenClaims {
        access_key: access_key.to_owned(),
        session_binding: binding.to_owned(),
        expires_at: expires.parse().ok()?,
    };
    Some((claims, body, mac))
}

/// Verify the MAC and session binding of opened token claims against the live session.
pub(crate) fn token_matches(
    body: &str,
    mac: &[u8],
    claims: &TokenClaims,
    secret: &str,
    session_token: Option<&str>,
) -> bool {
    let expected = hmac_sha256(&token_key(secret), body.as_bytes());
    ct_eq(&expected, mac)
        && ct_eq(
            claims.session_binding.as_bytes(),
            session_binding(session_token).as_bytes(),
        )
}

/// Extract a `gecr1.` login token from `Authorization: Basic base64("AWS:<token>")`.
/// Returns `None` for every other credential so native callers keep their own path.
pub(crate) fn login_token(headers: &HeaderMap) -> Option<String> {
    let Ok(Some(ParsedAuthorization::Basic(BasicCredentials { username, password }))) =
        ParsedAuthorization::from_headers(headers)
    else {
        return None;
    };
    let token = password.expose_secret();
    (username == TOKEN_USERNAME && token.starts_with(TOKEN_PREFIX)).then(|| token.to_owned())
}

/// Shared ECR SigV4 verifier, `ecr:*` authorizer and login-token bridge.
pub(crate) struct EcrAuth {
    sigv4: GatewaySigV4Authorizer,
    front_door: FrontDoor,
    region: String,
    host: String,
    proxy_endpoint: String,
}

impl EcrAuth {
    pub(crate) fn new(
        authority: Arc<auth::Authority>,
        region: String,
        front_door: FrontDoor,
        sync_tracker: Arc<SecuritySyncTracker>,
    ) -> Self {
        let sigv4 = GatewaySigV4Authorizer::new(
            region.clone(),
            ALLOWED_SERVICES,
            MAX_CLOCK_SKEW_SECS,
            Some(authority),
        )
        .with_sync_tracker(sync_tracker);
        let host = front_door.host().to_owned();
        Self {
            sigv4,
            proxy_endpoint: format!("https://{host}"),
            front_door,
            region,
            host,
        }
    }

    /// Cheap pre-body admission: fresh security state and an active SigV4 credential.
    pub(crate) async fn admit(&self, peer: &ClientPeer, headers: &HeaderMap) -> Result<bool> {
        self.front_door.transport(peer, headers)?;
        if self.sigv4.check_sync_freshness().is_err() {
            return Ok(false);
        }
        self.sigv4.has_active_credential(headers).await
    }

    async fn verify_signed(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        operation: &str,
    ) -> std::result::Result<VerifiedSigV4Session, GatewaySigV4Error> {
        let request = auth::sigv4::SigV4Request {
            method: "POST",
            path: "/",
            query: "",
            headers,
            body,
        };
        self.sigv4
            .verify_session_at_with_freshness(
                request,
                QuarantineMode::WriteOrConfiguredReads {
                    is_write: is_write_operation(operation),
                },
                now_secs(),
                crate::plane::freshness(is_write_operation(operation) && operation != "PutImage"),
            )
            .await
    }

    /// Authorize `verified` for `action` on `resource_arn`.
    pub(crate) async fn allow(
        &self,
        verified: &VerifiedSigV4Session,
        action: &str,
        resource_arn: String,
        transport: FrontDoorTransport,
    ) -> std::result::Result<(), GatewaySigV4Error> {
        self.allow_any(verified, action, &[], resource_arn, transport)
            .await
    }

    /// Authorize `verified` when `action` or any `equivalent` alias is allowed and none of
    /// them is explicitly denied (see [`GatewaySigV4Authorizer::authorize_session_any_action`]).
    pub(crate) async fn allow_any(
        &self,
        verified: &VerifiedSigV4Session,
        action: &str,
        equivalent: &'static [&'static str],
        resource_arn: String,
        transport: FrontDoorTransport,
    ) -> std::result::Result<(), GatewaySigV4Error> {
        let input = SigV4AuthzInput {
            action: action.to_owned(),
            resource_arn,
            transport,
            deny_message: "caller policy denies requested ECR operation",
            ..SigV4AuthzInput::default()
        };
        self.sigv4
            .authorize_session_any_action(verified, input, equivalent)
            .await
    }

    /// SigV4-authenticate and `ecr:*`-authorize one ECR JSON 1.1 operation.
    pub(crate) async fn authorize_ecr(
        &self,
        peer: &ClientPeer,
        headers: &HeaderMap,
        request: &EcrAuthzRequest<'_>,
    ) -> Result<Option<EcrGrant>> {
        let transport = self.front_door.transport(peer, headers)?;
        let action = ecr_iam_action(request.operation).ok_or(Error::Unauthorized)?;
        let verified = match self
            .verify_signed(headers, request.body, request.operation)
            .await
        {
            Ok(verified) => verified,
            Err(err) => return unauthenticated(err),
        };
        let ns = verified.namespace().to_owned();
        if request.repositories.is_empty() {
            let arn = registry_arn(&self.region, &ns, None);
            self.allow(&verified, action, arn, transport)
                .await
                .map_err(denied)?;
        }
        for repo in request.repositories {
            let arn = registry_arn(&self.region, &ns, Some(repo));
            self.allow(&verified, action, arn, transport)
                .await
                .map_err(denied)?;
        }
        Ok(Some(EcrGrant {
            principal: verified.principal_name().to_owned(),
            account: ns,
        }))
    }

    /// Re-validate a `gecr1.` login token against the live signing session.
    ///
    /// The token MAC and session binding are proven against the live secret before any
    /// expiry or quarantine state is consulted, so unauthenticated callers only see 401.
    pub(crate) async fn verify_login(
        &self,
        token: &str,
        action: registry::Action,
    ) -> Result<Option<VerifiedSigV4Session>> {
        let Some((claims, body, mac)) = open_token(token) else {
            return Ok(None);
        };
        let now = now_secs();
        let binding = |session: &auth::sts::SigningSession| {
            let credential = &session.credential;
            token_matches(
                body,
                &mac,
                &claims,
                credential.secret_key.expose_secret(),
                credential.session_token.as_deref(),
            ) && claims.expires_at > now
        };
        let mode = QuarantineMode::WriteOrConfiguredReads {
            is_write: matches!(action, registry::Action::Delete | registry::Action::Push),
        };
        match self
            .sigv4
            .resume_session_at(
                &claims.access_key,
                binding,
                mode,
                now,
                crate::plane::freshness(matches!(action, registry::Action::Delete)),
            )
            .await
        {
            Ok(verified) => Ok(Some(verified)),
            Err(err) => unauthenticated(err),
        }
    }

    async fn mint(
        &self,
        peer: &ClientPeer,
        headers: &HeaderMap,
        body: &[u8],
    ) -> std::result::Result<AuthorizationData, EcrError> {
        let transport = self
            .front_door
            .transport(peer, headers)
            .map_err(|_| EcrError::access_denied("registry access denied"))?;
        let verified = self
            .verify_signed(headers, body, "GetAuthorizationToken")
            .await
            .map_err(ecr_error)?;
        self.allow(
            &verified,
            ecr::GET_AUTHORIZATION_TOKEN,
            "*".to_owned(),
            transport,
        )
        .await
        .map_err(ecr_error)?;
        let credential = &verified.session.credential;
        let now = now_secs();
        let expires_at = credential
            .expires_at
            .map_or(now + TOKEN_TTL_SECS, |exp| exp.min(now + TOKEN_TTL_SECS));
        if expires_at <= now {
            return Err(EcrError::unrecognized_client("security token expired"));
        }
        let claims = TokenClaims {
            access_key: verified.access_key.clone(),
            session_binding: session_binding(credential.session_token.as_deref()),
            expires_at,
        };
        let token = seal_token(&claims, credential.secret_key.expose_secret());
        Ok(AuthorizationData {
            authorization_token: STANDARD.encode(format!("{TOKEN_USERNAME}:{token}")),
            expires_at,
            proxy_endpoint: self.proxy_endpoint.clone(),
        })
    }
}

fn unauthenticated<T>(err: GatewaySigV4Error) -> Result<Option<T>> {
    match err {
        GatewaySigV4Error::Quarantined | GatewaySigV4Error::AccessDenied(_) => {
            Err(Error::Unauthorized)
        }
        GatewaySigV4Error::Backend(msg) => Err(Error::OutcomeUnknown(msg.into())),
        _ => Ok(None),
    }
}

fn denied(err: GatewaySigV4Error) -> Error {
    match err {
        GatewaySigV4Error::Backend(msg) => Error::OutcomeUnknown(msg.into()),
        _ => Error::Unauthorized,
    }
}

fn ecr_error(err: GatewaySigV4Error) -> EcrError {
    match err {
        GatewaySigV4Error::Quarantined => EcrError::access_denied(contracts::QUARANTINED_MSG),
        GatewaySigV4Error::AccessDenied(msg) => EcrError::access_denied(msg),
        GatewaySigV4Error::Backend(_) => EcrError::server("registry authorization unavailable"),
        GatewaySigV4Error::StaleSecuritySync => {
            EcrError::access_denied("security state synchronization is stale")
        }
        _ => EcrError::unrecognized_client("invalid or expired AWS credentials"),
    }
}

/// ECR wire context: `registryId` and `arn:aws:ecr:...` ARNs derived from the canonical ARN.
struct EcrWireContext {
    registry_id: String,
    region: String,
    namespace: String,
    host: String,
}

impl EcrRequestContext for EcrWireContext {
    fn registry_id(&self) -> &str {
        &self.registry_id
    }

    fn repository_uri(&self, repo: &str) -> String {
        format!("{}/{repo}", self.host)
    }

    fn repository_arn(&self, repo: &str) -> String {
        Arn::registry_repo(&self.region, &self.namespace, repo).to_aws_arn()
    }
}

#[async_trait::async_trait]
impl EcrHook for EcrAuth {
    fn context(&self, _headers: &HeaderMap, account: &str) -> Arc<dyn EcrRequestContext> {
        let catalog = Arn::registry_catalog(&self.region, account);
        Arc::new(EcrWireContext {
            registry_id: catalog.aws_account().to_owned(),
            region: self.region.clone(),
            namespace: account.to_owned(),
            host: self.host.clone(),
        })
    }

    async fn get_authorization_token(
        &self,
        peer: &ClientPeer,
        headers: &HeaderMap,
        body: &[u8],
        _registry_ids: Option<&[String]>,
    ) -> std::result::Result<Vec<AuthorizationData>, EcrError> {
        Ok(vec![self.mint(peer, headers, body).await?])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(binding: Option<&str>) -> TokenClaims {
        TokenClaims {
            access_key: "ASIAEXAMPLE".into(),
            session_binding: session_binding(binding),
            expires_at: 1_900_000_000,
        }
    }

    #[test]
    fn sealed_token_round_trips_and_binds_secret_and_session_token() {
        let claims = claims(Some("sts-token"));
        let token = seal_token(&claims, "secret");
        assert!(token.starts_with(TOKEN_PREFIX));
        let (opened, body, mac) = open_token(&token).unwrap();
        assert_eq!(opened, claims);
        assert!(token_matches(
            body,
            &mac,
            &opened,
            "secret",
            Some("sts-token")
        ));
        // Rotated secret, replaced/removed STS session token, or a static-key binding all fail.
        assert!(!token_matches(
            body,
            &mac,
            &opened,
            "other",
            Some("sts-token")
        ));
        assert!(!token_matches(
            body,
            &mac,
            &opened,
            "secret",
            Some("new-token")
        ));
        assert!(!token_matches(body, &mac, &opened, "secret", None));
        let static_claims = self::claims(None);
        let token = seal_token(&static_claims, "secret");
        let (opened, body, mac) = open_token(&token).unwrap();
        assert!(token_matches(body, &mac, &opened, "secret", None));
        assert!(!token_matches(body, &mac, &opened, "secret", Some("x")));
    }

    #[test]
    fn tampered_or_malformed_tokens_fail_closed() {
        let token = seal_token(&claims(None), "secret");
        let (body, mac) = token.rsplit_once('.').unwrap();
        let forged = TokenClaims {
            expires_at: u64::MAX,
            ..claims(None)
        };
        let forged_body = seal_token(&forged, "attacker");
        let (forged_body, _) = forged_body.rsplit_once('.').unwrap();
        let spliced = format!("{forged_body}.{mac}");
        let (opened, b, m) = open_token(&spliced).unwrap();
        assert!(!token_matches(b, &m, &opened, "secret", None));
        assert!(open_token(body).is_none());
        for bad in [
            "",
            "gecr1.",
            "gecr2.YQ.YQ",
            "gecr1.!!.YQ",
            &format!("gecr1.{}.YQ", URL_SAFE_NO_PAD.encode("a.b")),
            &format!("gecr1.{}.YQ", URL_SAFE_NO_PAD.encode("a.b.c.d")),
            &format!("gecr1.{}.YQ", URL_SAFE_NO_PAD.encode("a.b.notanumber")),
            &format!("gecr1.{}", "A".repeat(MAX_TOKEN_BYTES)),
        ] {
            assert!(open_token(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn login_token_only_matches_aws_basic_gecr1_credentials() {
        let mut headers = HeaderMap::new();
        let mut set = |v: String| {
            headers.insert(http::header::AUTHORIZATION, v.parse().unwrap());
            login_token(&headers)
        };
        assert_eq!(
            set(format!("Basic {}", STANDARD.encode("AWS:gecr1.a.b"))).as_deref(),
            Some("gecr1.a.b")
        );
        assert!(set(format!("Basic {}", STANDARD.encode("builder:jwt"))).is_none());
        assert!(set(format!("Basic {}", STANDARD.encode("AWS:jwt"))).is_none());
        assert!(set("Bearer gecr1.a.b".into()).is_none());
        assert!(login_token(&HeaderMap::new()).is_none());
    }

    #[test]
    fn every_ecr_operation_maps_to_a_catalogued_action() {
        for op in [
            "GetAuthorizationToken",
            "CreateRepository",
            "DescribeRepositories",
            "DeleteRepository",
            "ListImages",
            "DescribeImages",
            "BatchGetImage",
            "BatchDeleteImage",
            "BatchCheckLayerAvailability",
            "PutImage",
        ] {
            let action = ecr_iam_action(op).unwrap();
            assert!(
                contracts::iam_actions::lookup_action(action).is_some(),
                "{op}"
            );
        }
        assert!(ecr_iam_action("SetRepositoryPolicy").is_none());
        assert!(is_write_operation("PutImage") && !is_write_operation("ListImages"));
    }
}
