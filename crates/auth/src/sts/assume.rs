//! SigV4-authenticated STS `AssumeRole` (with role chaining & trust checks) and `GetCallerIdentity`.

use super::{
    DEFAULT_ACCOUNT_ID, Issued, SigningSession, TemporaryCredentials, ValidatedAssumeRoleInput,
    trust,
};
use crate::{
    Authority, VerificationFreshness,
    authz::RoleRecord,
    identity::{Identity, IdentityProvider},
    sigv4::{SigV4PresignedRequest, SigV4Request, SigV4Verifier},
};
use contracts::authz::{Arn, canonical_role_key, parse_arn, validate_sts_session_name};
use http::HeaderMap;
use model::{Error, Result, crypto::ct_eq};
use std::collections::BTreeMap;

const STS_SIGV4_REGION: &str = "us-east-1";
const STS_SIGV4_CLOCK_SKEW_SECS: u64 = 300;
/// Maximum allowed role-chaining depth (`chain_depth < 2`, yielding at most depth 2).
pub const MAX_ROLE_CHAIN_DEPTH: u8 = 2;

/// Detailed error returned by [`Authority::verify_sigv4_session_detailed`].
#[derive(Debug)]
pub enum SigV4SessionError {
    SigV4(crate::sigv4::SigV4Error),
    InvalidHeader(&'static str),
    UnknownAccessKey,
    Expired,
    InvalidSecurityToken,
    Backend(Error),
}

impl From<SigV4SessionError> for Error {
    fn from(err: SigV4SessionError) -> Self {
        match err {
            SigV4SessionError::Backend(e) => e,
            _ => Error::Unauthorized,
        }
    }
}

/// Input parameters for SigV4-authenticated `sts:AssumeRole`.
#[derive(Clone, Copy, Debug, Default)]
pub struct AssumeRoleRequest<'a> {
    pub role_arn: &'a str,
    pub role_session_name: &'a str,
    pub duration_seconds: Option<u64>,
    pub policy_json: Option<&'a str>,
    pub external_id: Option<&'a str>,
    pub tags: &'a [(String, String)],
    pub transitive_tag_keys: &'a [String],
    pub source_identity: Option<&'a str>,
}

/// Issued credentials and AWS STS assumed-role identifiers returned by `AssumeRole`.
#[derive(Debug)]
pub struct AssumedRoleCredentials {
    pub credentials: TemporaryCredentials,
    pub assumed_role_id: String,
    pub assumed_role_arn: String,
}

/// Caller metadata returned by `sts:GetCallerIdentity`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerIdentity {
    pub account_id: String,
    pub arn: String,
    pub user_id: String,
}

impl Authority {
    /// Verify a SigV4 request against any allowed AWS service(s) (`sts`, `secretsmanager`, `kms`, etc.)
    /// using the unified `_gamja.auth.sessions` (`ASIA...` STS + `AKIA...` static IAM keys) store.
    pub async fn verify_sigv4_session(
        &self,
        request: SigV4Request<'_>,
        region: &str,
        allowed_services: &[&str],
    ) -> Result<(String, SigningSession)> {
        let _permit = self.enter()?;
        let now_secs = self.authorizer.clock().now_secs();
        self.verify_sigv4_session_at(request, region, allowed_services, now_secs)
            .await
    }

    /// Verify a SigV4 request with explicit clock skew and timestamp, returning a typed
    /// [`SigV4SessionError`] so stateless gateways can map exact AWS protocol errors without
    /// duplicating credential/token/signature verification logic.
    pub async fn verify_sigv4_session_detailed(
        &self,
        request: SigV4Request<'_>,
        region: &str,
        allowed_services: &[&str],
        max_clock_skew_secs: u64,
        now_secs: u64,
    ) -> std::result::Result<(String, SigningSession), SigV4SessionError> {
        let _permit = self.enter().map_err(SigV4SessionError::Backend)?;
        self.verify_sigv4_session_detailed_inner(
            request,
            region,
            allowed_services,
            max_clock_skew_secs,
            now_secs,
            VerificationFreshness::CachedDataPlane,
        )
        .await
    }

    /// Verify a query-string presigned SigV4 request (e.g. AWS RDS `rds-db:connect` auth token)
    /// against `_gamja.auth.sessions` (`ASIA...` STS + `AKIA...` static IAM keys).
    pub async fn verify_presigned_sigv4_session_detailed(
        &self,
        request: SigV4PresignedRequest<'_>,
        region: &str,
        allowed_services: &[&str],
        max_clock_skew_secs: u64,
        now_secs: u64,
    ) -> std::result::Result<(String, SigningSession), SigV4SessionError> {
        let _permit = self.enter().map_err(SigV4SessionError::Backend)?;
        let verifier = SigV4Verifier::new(region, allowed_services, max_clock_skew_secs);
        let validated = verifier
            .parse_and_validate_presigned_at(request, now_secs)
            .map_err(SigV4SessionError::SigV4)?;
        let access_key = validated.access_key().to_owned();
        let session = self
            .load_and_check_sigv4_session(
                &access_key,
                validated.session_token(),
                now_secs,
                VerificationFreshness::CachedDataPlane,
            )
            .await?;
        validated
            .verify_signature(session.credential.secret_key.expose_secret())
            .map_err(SigV4SessionError::SigV4)?;
        Ok((access_key, session))
    }

    /// Assume a target IAM role using an already-authenticated [`SigningSession`]
    /// (invoked by `gamja-id` `StsService`).
    pub async fn assume_role_with_session(
        &self,
        caller_access_key: &str,
        caller: &SigningSession,
        params: AssumeRoleRequest<'_>,
    ) -> Result<AssumedRoleCredentials> {
        let _permit = self.enter()?;
        let now_secs = self.authorizer.clock().now_secs();
        self.assume_role_with_session_at(caller_access_key, caller, params, now_secs)
            .await
    }

    /// Assume a target IAM role on behalf of an internal Gamja platform service
    /// (e.g. `"lambda.amazonaws.com"`), enforcing the role's trust policy for
    /// `sts:AssumeRole` and persisting `ASIA...` credentials in `_gamja.auth.sessions`.
    pub async fn assume_role_as_service(
        &self,
        service_principal: &str,
        params: AssumeRoleRequest<'_>,
    ) -> Result<AssumedRoleCredentials> {
        let _permit = self.enter()?;
        let now_secs = self.authorizer.clock().now_secs();
        self.assume_role_as_service_at(service_principal, params, now_secs)
            .await
    }

    pub(crate) async fn assume_role_as_service_at(
        &self,
        service_principal: &str,
        params: AssumeRoleRequest<'_>,
        now_secs: u64,
    ) -> Result<AssumedRoleCredentials> {
        let validated = ValidatedAssumeRoleInput::from_assume_role(params)?;
        let role = self.resolve_enabled_role(validated.role_arn)?;
        let effective_duration = validated.effective_duration(&role)?;
        let merged = trust::validate_and_merge_tags(
            &BTreeMap::new(),
            &[],
            validated.tags,
            validated.transitive_tag_keys,
        )?;
        let trust_caller = trust::build_service_trust_caller(
            service_principal,
            validated.source_identity,
            &merged.request,
        )?;
        let require_tag_session =
            !merged.request.is_empty() || !validated.transitive_tag_keys.is_empty();
        trust::evaluate_role_trust(
            &self.authorizer,
            &role,
            &trust_caller,
            &trust::TrustEvalParams {
                action: contracts::iam_actions::sts::ASSUME_ROLE,
                role_arn: validated.role_arn,
                now_secs,
                request_tags: &merged.request,
                external_id: validated.external_id,
                email_verified: None,
                require_tag_session,
            },
        )?;

        let mut next_identity = Identity {
            provider: IdentityProvider::Local,
            issuer: service_principal.to_owned(),
            subject: validated.role_session_name.to_owned(),
            ..Identity::default()
        };
        next_identity.tags = merged.merged;
        next_identity.transitive_tag_keys = merged.transitive;
        next_identity.source_identity = validated.source_identity.map(str::to_owned);
        next_identity.validate()?;

        let expires = now_secs
            .checked_add(effective_duration)
            .ok_or(Error::InvalidArgument("STS expiration overflow".into()))?;
        let credentials = self
            .persist_issued_credentials(Issued {
                session_policy_json: validated.policy_json.map(str::to_owned),
                ..Issued::new(
                    next_identity,
                    validated.role_arn,
                    validated.role_session_name,
                    expires,
                )?
            })
            .await?;

        validated.into_assumed_role_credentials(credentials)
    }

    async fn assume_role_with_session_at(
        &self,
        caller_access_key: &str,
        caller: &SigningSession,
        params: AssumeRoleRequest<'_>,
        now_secs: u64,
    ) -> Result<AssumedRoleCredentials> {
        caller.check_quarantine(contracts::iam_actions::sts::ASSUME_ROLE)?;
        let validated = ValidatedAssumeRoleInput::from_assume_role(params)?;

        if caller.chain_depth() >= MAX_ROLE_CHAIN_DEPTH {
            return Err(Error::Unauthorized);
        }

        if !caller.allows(contracts::iam_actions::sts::ASSUME_ROLE, validated.role_arn)? {
            return Err(Error::Unauthorized);
        }

        let role = self.resolve_enabled_role(validated.role_arn)?;
        self.assume_role_with_session_authz(caller_access_key, caller, validated, now_secs, role)
            .await
    }

    async fn assume_role_with_session_authz(
        &self,
        caller_access_key: &str,
        caller: &SigningSession,
        validated: ValidatedAssumeRoleInput<'_>,
        now_secs: u64,
        role: RoleRecord,
    ) -> Result<AssumedRoleCredentials> {
        let effective_duration = validated.effective_duration(&role)?;
        let caller_identity = caller.payload.identity.as_ref();
        let mut inherited_tags = BTreeMap::new();
        let mut inherited_transitive = Vec::new();
        if let Some(cid) = caller_identity {
            for k in &cid.transitive_tag_keys {
                if validated.tags.iter().any(|(ek, _)| ek == k) {
                    return Err(Error::Unauthorized);
                }
                if let Some(v) = cid.tags.get(k) {
                    inherited_tags.insert(k.clone(), v.clone());
                    inherited_transitive.push(k.clone());
                }
            }
        }
        if validated.source_identity.is_some()
            && !caller.allows(
                contracts::iam_actions::sts::SET_SOURCE_IDENTITY,
                validated.role_arn,
            )?
        {
            return Err(Error::Unauthorized);
        }
        let merged = trust::validate_and_merge_tags(
            &inherited_tags,
            &inherited_transitive,
            validated.tags,
            validated.transitive_tag_keys,
        )?;
        let caller_src = caller_identity.and_then(|c| c.source_identity.clone());
        let final_source_identity = match (caller_src, validated.source_identity) {
            (Some(existing), Some(explicit)) if existing != explicit => {
                return Err(Error::Unauthorized);
            }
            (Some(existing), _) => Some(existing),
            (None, Some(explicit)) => Some(explicit.to_owned()),
            (None, None) => None,
        };
        let trust_caller = trust::build_sigv4_trust_caller(
            caller_access_key,
            caller,
            final_source_identity.as_deref(),
            &merged.request,
        )?;
        let require_tag_session = !merged.request.is_empty()
            || !inherited_tags.is_empty()
            || !validated.transitive_tag_keys.is_empty();
        trust::evaluate_role_trust(
            &self.authorizer,
            &role,
            &trust_caller,
            &trust::TrustEvalParams {
                action: contracts::iam_actions::sts::ASSUME_ROLE,
                role_arn: validated.role_arn,
                now_secs,
                request_tags: &merged.request,
                external_id: validated.external_id,
                email_verified: caller.email_verified(),
                require_tag_session,
            },
        )?;

        let mut next_identity = caller_identity.cloned().unwrap_or_else(|| Identity {
            provider: IdentityProvider::Local,
            issuer: "sts".to_owned(),
            subject: caller.user_id().chars().take(256).collect(),
            ..Identity::default()
        });
        next_identity.tags = merged.merged;
        next_identity.transitive_tag_keys = merged.transitive;
        next_identity.source_identity = final_source_identity;
        next_identity.validate()?;
        let expires = now_secs
            .checked_add(effective_duration)
            .ok_or(Error::InvalidArgument("STS expiration overflow".into()))?;
        let next_depth = caller.chain_depth() + 1;
        let credentials = self
            .persist_issued_credentials(Issued {
                session_policy_json: validated.policy_json.map(str::to_owned),
                chain_depth: next_depth,
                user_revocation_gen: caller.payload.user_revocation_gen,
                email_verified: caller.email_verified(),
                ..Issued::new(
                    next_identity,
                    validated.role_arn,
                    validated.role_session_name,
                    expires,
                )?
            })
            .await?;

        validated.into_assumed_role_credentials(credentials)
    }

    /// Authenticate a SigV4 `service="sts"` request and return the caller's identity metadata.
    pub async fn get_caller_identity_sigv4(
        &self,
        request: SigV4Request<'_>,
    ) -> Result<CallerIdentity> {
        let _permit = self.enter()?;
        let now = self.authorizer.clock().now_secs();
        self.get_caller_identity_sigv4_at(request, now).await
    }

    pub(crate) async fn get_caller_identity_sigv4_at(
        &self,
        request: SigV4Request<'_>,
        now_secs: u64,
    ) -> Result<CallerIdentity> {
        let (_, session) = self
            .authenticate_sts_caller_at(
                request,
                contracts::iam_actions::sts::GET_CALLER_IDENTITY,
                now_secs,
            )
            .await?;
        Ok(CallerIdentity {
            account_id: session.account_id().to_owned(),
            arn: session.caller_identity_wire_arn()?,
            user_id: session.user_id().to_owned(),
        })
    }

    pub(crate) async fn verify_sigv4_session_detailed_inner(
        &self,
        request: SigV4Request<'_>,
        region: &str,
        allowed_services: &[&str],
        max_clock_skew_secs: u64,
        now_secs: u64,
        freshness: VerificationFreshness,
    ) -> std::result::Result<(String, SigningSession), SigV4SessionError> {
        let verifier = SigV4Verifier::new(region, allowed_services, max_clock_skew_secs);
        let validated = verifier
            .parse_and_validate_at(request, now_secs)
            .map_err(SigV4SessionError::SigV4)?;
        let supplied_token = single_optional_header_detailed(
            request.headers,
            contracts::headers::amz::SECURITY_TOKEN,
        )?;
        let access_key = validated.access_key().to_owned();
        let session = self
            .load_and_check_sigv4_session(&access_key, supplied_token, now_secs, freshness)
            .await?;
        validated
            .verify_signature(session.credential.secret_key.expose_secret())
            .map_err(SigV4SessionError::SigV4)?;
        Ok((access_key, session))
    }

    async fn load_and_check_sigv4_session(
        &self,
        access_key: &str,
        supplied_token: Option<&str>,
        now_secs: u64,
        freshness: VerificationFreshness,
    ) -> std::result::Result<SigningSession, SigV4SessionError> {
        let session = self
            .signing_session_inner_with_freshness(access_key, freshness)
            .await
            .map_err(SigV4SessionError::Backend)?
            .ok_or(SigV4SessionError::UnknownAccessKey)?;
        if session
            .credential
            .expires_at
            .is_some_and(|exp| exp <= now_secs)
        {
            return Err(SigV4SessionError::Expired);
        }
        match (session.credential.session_token.as_deref(), supplied_token) {
            (Some(expected), Some(actual)) if ct_eq(expected.as_bytes(), actual.as_bytes()) => {}
            (None, None) => {}
            _ => return Err(SigV4SessionError::InvalidSecurityToken),
        }
        Ok(session)
    }

    async fn verify_sigv4_session_at(
        &self,
        request: SigV4Request<'_>,
        region: &str,
        allowed_services: &[&str],
        now_secs: u64,
    ) -> Result<(String, SigningSession)> {
        self.verify_sigv4_session_detailed_inner(
            request,
            region,
            allowed_services,
            STS_SIGV4_CLOCK_SKEW_SECS,
            now_secs,
            VerificationFreshness::CachedDataPlane,
        )
        .await
        .map_err(Error::from)
    }

    async fn authenticate_sts_caller_at(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        now_secs: u64,
    ) -> Result<(String, SigningSession)> {
        let (access_key, session) = self
            .verify_sigv4_session_at(request, STS_SIGV4_REGION, &["sts"], now_secs)
            .await?;
        session.check_quarantine(action)?;
        Ok((access_key, session))
    }
}

/// Raw account section and leaf role name of an IAM role ARN in either partition, parsed by the
/// canonical `contracts::authz::parse_arn`; unparseable or non-role ARNs yield `(None, None)`.
pub(super) fn parse_role_account_and_name(role_arn: &str) -> (Option<String>, Option<String>) {
    let Ok(parsed) = parse_arn(role_arn) else {
        return (None, None);
    };
    if parsed.canonical_service() != "iam" {
        return (None, None);
    }
    let Some(tail) = parsed.resource.strip_prefix("role/") else {
        return (None, None);
    };
    let role_name = tail
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .map(str::to_owned);
    let account = (!parsed.account.is_empty()).then_some(parsed.account);
    (account, role_name)
}

/// Canonical STS session role key (`arn:gamja:iam::{ns}:role/{name}`) for a role ARN in any
/// accepted partition (`aws`/`gamja`) and account (`000000000000`/`root`/`{ns}`) spelling.
pub(super) fn canonical_session_role_arn(role_arn: &str) -> Result<String> {
    let (namespace, role_name) = canonical_role_key(role_arn)?;
    Ok(Arn::iam_role(&namespace, &role_name).to_gamja_arn())
}

/// Canonical assumed-role session ARN (`arn:gamja:sts::{ns}:assumed-role/{role}/{session}`).
///
/// Validate the complete constructed identity through the canonical ARN parser.
pub(super) fn build_assumed_role_arn(role_arn: &str, session_name: &str) -> Result<String> {
    let (namespace, role_name) = canonical_role_key(role_arn)?;
    validate_sts_session_name(session_name)?;
    let canonical = Arn::sts_assumed_role(&namespace, &role_name, session_name).to_gamja_arn();
    Ok(parse_arn(&canonical)?.to_gamja_arn())
}

/// IAM user identity of a static-key / user caller (`{DEFAULT_ACCOUNT_ID}` when unset).
pub(super) fn caller_user_arn(account_id: &str, user_id: &str) -> Arn {
    let account = if account_id.is_empty() {
        DEFAULT_ACCOUNT_ID
    } else {
        account_id
    };
    Arn::iam_user(account, user_id)
}

/// Internal canonical caller identity ARN (`arn:gamja:`); wire rendering happens at the STS edge.
pub(super) fn build_caller_identity_arn(
    account_id: &str,
    role_arn: &str,
    session_name: Option<&str>,
    user_id: &str,
) -> Result<String> {
    if !role_arn.is_empty() {
        if let Some(session_name) = session_name {
            return build_assumed_role_arn(role_arn, session_name);
        }
        return canonical_session_role_arn(role_arn);
    }
    if session_name.is_some() {
        return Err(Error::Corruption(
            "missing STS session role identity".into(),
        ));
    }
    let user = caller_user_arn(account_id, user_id).to_gamja_arn();
    Ok(parse_arn(&user)?.to_gamja_arn())
}

fn single_optional_header_detailed<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> std::result::Result<Option<&'a str>, SigV4SessionError> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(SigV4SessionError::InvalidHeader("duplicate request header"));
    }
    first
        .to_str()
        .map(Some)
        .map_err(|_| SigV4SessionError::InvalidHeader("non-ASCII request header"))
}
