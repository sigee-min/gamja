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

#[cfg(test)]
#[path = "role_key_tests.rs"]
mod role_key_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
        records,
        sts::{CachedSigningSession, VerifiedWebIdentityInput, key as sts_key},
        test_support::{MockOidcIdp, loopback_cfg, mem_tables, signed_sts_headers},
    };
    use contracts::security_shield::QuarantinedPrincipal;
    use serde_json::json;
    use std::{sync::Arc, time::Instant};

    const ENTRY: &str = "arn:gamja:iam::root:role/entry-app";
    const HOP1: &str = "arn:gamja:iam::root:role/hop-one";
    const HOP2: &str = "arn:gamja:iam::root:role/hop-two";
    const HOP3: &str = "arn:gamja:iam::root:role/hop-three";
    const DATA: &str = "arn:gamja:iam::root:role/multi-service";

    fn seed_role_opts(
        auth: &Authority,
        name: &str,
        trust_policy_json: &str,
        inline_policy_json: &str,
        max_session_secs: u64,
        enabled: bool,
    ) {
        let actor = ActorAuthority::root();
        if auth.authz_store().get_namespace("root").unwrap().is_none() {
            auth.authz_store()
                .upsert_namespace(
                    &actor,
                    UpsertNamespaceInput {
                        namespace: "root".into(),
                        display_name: None,
                        description: None,
                        boundary_policy_json: None,
                    },
                )
                .unwrap();
        }
        auth.authz_store()
            .upsert_role(
                &actor,
                UpsertRoleInput {
                    namespace: "root".into(),
                    name: name.into(),
                    description: None,
                    trust_policy_json: trust_policy_json.into(),
                    attached_policies: vec![],
                    inline_policy_json: Some(inline_policy_json.into()),
                    permission_boundary: None,
                    max_session_secs,
                    allow_console_admin: false,
                    enabled,
                },
            )
            .unwrap();
    }

    fn seed_role(auth: &Authority, name: &str, trust_policy_json: &str, inline_policy_json: &str) {
        seed_role_opts(
            auth,
            name,
            trust_policy_json,
            inline_policy_json,
            3600,
            true,
        );
    }

    async fn oidc_auth(with_admin: bool) -> (MockOidcIdp, Arc<Authority>) {
        let idp = MockOidcIdp::start().await;
        let mut cfg = loopback_cfg();
        if with_admin {
            cfg.providers.bootstrap_admin_password =
                Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        }
        cfg.providers.oidc = Some(idp.oidc_config());
        let auth = Authority::new(mem_tables(), cfg).await.unwrap();
        seed_role(
            &auth,
            "entry-app",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":"alice"}}}]}"#,
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*","sts:AssumeRole"],"Resource":"*"}]}"#,
        );
        (idp, auth)
    }

    type Creds<'a> = (&'a str, &'a str, Option<&'a str>);

    fn creds(c: &TemporaryCredentials) -> Creds<'_> {
        (
            c.access_key_id.as_str(),
            c.secret_access_key.expose_secret(),
            Some(c.session_token.as_str()),
        )
    }

    fn assume_req<'a>(role_arn: &'a str, role_session_name: &'a str) -> AssumeRoleRequest<'a> {
        AssumeRoleRequest {
            role_arn,
            role_session_name,
            ..Default::default()
        }
    }

    async fn call_assume(
        auth: &Authority,
        c: Creds<'_>,
        params: AssumeRoleRequest<'_>,
    ) -> Result<AssumedRoleCredentials> {
        let body = b"Action=AssumeRole&Version=2011-06-15";
        let hdrs = signed_sts_headers(c.0, c.1, c.2, body);
        let (ak, sess) = auth
            .verify_sigv4_session(
                SigV4Request {
                    method: "POST",
                    path: "/sts",
                    query: "",
                    headers: &hdrs,
                    body,
                },
                STS_SIGV4_REGION,
                &["sts"],
            )
            .await?;
        auth.assume_role_with_session(&ak, &sess, params).await
    }

    async fn call_web_id(
        auth: &Authority,
        token: &str,
        role_arn: &str,
        session_name: &str,
        duration_seconds: Option<u64>,
        session_policy_json: Option<&str>,
    ) -> Result<TemporaryCredentials> {
        let (identity, token_exp) = auth.verify_external_workload_token(token).await?;
        let email_verified = identity
            .claims
            .get("email_verified")
            .and_then(|v| v.first())
            .and_then(|s| s.parse::<bool>().ok());
        Ok(auth
            .issue_verified_web_identity(VerifiedWebIdentityInput {
                identity,
                token_exp,
                email_verified,
                role_arn,
                session_name,
                duration_seconds,
                session_policy_json,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            })
            .await?
            .credentials)
    }

    async fn call_gci(auth: &Authority, c: Creds<'_>) -> Result<CallerIdentity> {
        let body = b"Action=GetCallerIdentity&Version=2011-06-15";
        let hdrs = signed_sts_headers(c.0, c.1, c.2, body);
        auth.get_caller_identity_sigv4(SigV4Request {
            method: "POST",
            path: "/sts",
            query: "",
            headers: &hdrs,
            body,
        })
        .await
    }

    #[tokio::test]
    async fn sts_assumerole_chaining_session_policy_external_id_quarantine_and_caller_id() {
        let (idp, auth) = oidc_auth(true).await;
        let hop1_trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:gamja:sts::root:assumed-role/entry-app/*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:ExternalId":"ext-123"}}}]}"#;
        let hop1_pol = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject","sts:AssumeRole"],"Resource":"*"}]}"#;
        seed_role(&auth, "hop-one", hop1_trust, hop1_pol);
        seed_role(
            &auth,
            "hop-two",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:gamja:sts::root:assumed-role/hop-one/*"},"Action":"sts:AssumeRole"}]}"#,
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","sts:AssumeRole"],"Resource":"*"}]}"#,
        );
        seed_role(
            &auth,
            "hop-three",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}"#,
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#,
        );

        // Verify embedded POST /sts and POST / are purged from Authority HTTP (404).
        let srv = auth
            .clone()
            .serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let client = transport::http_client::HttpClient::new(Default::default()).unwrap();
        for path in ["/", "/sts"] {
            let resp = client
                .send(
                    transport::http_client::HttpRequest::post(format!(
                        "http://{}{path}",
                        srv.local_addr()
                    ))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .unwrap()
                    .body(b"Action=GetCallerIdentity&Version=2011-06-15".to_vec()),
                )
                .await
                .unwrap();
            assert_eq!(resp.status, 404, "expected 404 on purged {path}");
        }
        srv.shutdown().await.unwrap();

        // 1. AssumeRoleWithWebIdentity + narrowing Policy -> AWS-standard ASIA... key.
        let epol = json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","sts:AssumeRole"],"Resource":"*"}]}).to_string();
        let jwt0 = idp.sign_jwt("alice", &["devs"]);
        let w0 = call_web_id(&auth, &jwt0, ENTRY, "web-entry", Some(1800), Some(&epol))
            .await
            .unwrap();
        assert!(crate::sts::is_sts_access_key(&w0.access_key_id));
        let c0 = creds(&w0);
        let s0 = auth
            .signing_session(&w0.access_key_id)
            .await
            .unwrap()
            .unwrap();
        use contracts::iam_actions::s3 as s3_actions;
        assert!(
            s0.chain_depth() == 0
                && s0
                    .allows(s3_actions::GET_OBJECT, "arn:aws:s3:::f/r")
                    .unwrap()
                && !s0
                    .allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::f/r")
                    .unwrap()
        );
        assert!(
            auth.authorize(
                &w0.access_key_id,
                Some(&w0.session_token),
                s3_actions::GET_OBJECT,
                "arn:aws:s3:::f/r"
            )
            .await
            .unwrap()
                && !auth
                    .authorize(
                        &w0.access_key_id,
                        Some(&w0.session_token),
                        s3_actions::PUT_OBJECT,
                        "arn:aws:s3:::f/r"
                    )
                    .await
                    .unwrap()
        );

        // 2. GetCallerIdentity via SigV4.
        let gci = call_gci(&auth, c0).await.unwrap();
        assert_eq!(
            (
                gci.account_id.as_str(),
                gci.arn.as_str(),
                gci.user_id.as_str()
            ),
            (
                "root",
                "arn:gamja:sts::root:assumed-role/entry-app/web-entry",
                format!("{}:web-entry", w0.access_key_id).as_str()
            )
        );

        // 3. ExternalId missing/wrong (Unauthorized), bad TTL (InvalidArgument), untrusted caller (Unauthorized).
        for (req, is_invalid_arg) in [
            (assume_req(HOP1, "h1"), false),
            (
                AssumeRoleRequest {
                    external_id: Some("wrong"),
                    ..assume_req(HOP1, "h1")
                },
                false,
            ),
            (
                AssumeRoleRequest {
                    external_id: Some("ext-123"),
                    duration_seconds: Some(43201),
                    ..assume_req(HOP1, "h1")
                },
                true,
            ),
            (assume_req(HOP2, "h1"), false),
        ] {
            let err = call_assume(&auth, c0, req).await.unwrap_err();
            if is_invalid_arg {
                assert!(matches!(err, Error::InvalidArgument(_)), "got {err:?}");
            } else {
                assert!(matches!(err, Error::Unauthorized), "got {err:?}");
            }
        }

        // 4. Hop 0->1 narrowing + non-escalation, hop 1->2, hop 2->3 denied (depth >= 2).
        let h1_pol = json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:DeleteObject","sts:AssumeRole"],"Resource":"*"}]}).to_string();
        let h1 = call_assume(
            &auth,
            c0,
            AssumeRoleRequest {
                duration_seconds: Some(3600),
                policy_json: Some(&h1_pol),
                external_id: Some("ext-123"),
                ..assume_req(HOP1, "hop1-sess")
            },
        )
        .await
        .unwrap();
        assert_eq!(
            h1.assumed_role_arn,
            "arn:gamja:sts::root:assumed-role/hop-one/hop1-sess"
        );
        let c1 = creds(&h1.credentials);
        let s1 = auth
            .signing_session(&h1.credentials.access_key_id)
            .await
            .unwrap()
            .unwrap();
        assert!(
            s1.chain_depth() == 1
                && s1
                    .allows(s3_actions::GET_OBJECT, "arn:aws:s3:::f/a")
                    .unwrap()
                && !s1
                    .allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::f/a")
                    .unwrap()
                && !s1
                    .allows(s3_actions::DELETE_OBJECT, "arn:aws:s3:::f/a")
                    .unwrap()
        );

        let h2 = call_assume(
            &auth,
            c1,
            AssumeRoleRequest {
                duration_seconds: Some(900),
                ..assume_req(HOP2, "hop2-sess")
            },
        )
        .await
        .unwrap();
        let c2 = creds(&h2.credentials);
        assert_eq!(
            auth.signing_session(&h2.credentials.access_key_id)
                .await
                .unwrap()
                .unwrap()
                .chain_depth(),
            2
        );
        assert!(matches!(
            call_assume(&auth, c2, assume_req(HOP3, "h3")).await,
            Err(Error::Unauthorized)
        ));

        // 5. Quarantine blocks GetCallerIdentity & AssumeRole, unquarantine restores.
        auth.quarantine_principal(QuarantinedPrincipal {
            target: contracts::security_shield::QuarantineTarget {
                principal_id: "alice".into(),
                reason: "c".into(),
                worm_lock_id: None,
            },
            incident_id: "i".into(),
            quarantined_at_ms: 1000,
            quarantined_by: "t".into(),
        })
        .unwrap();
        assert!(
            call_gci(&auth, c1)
                .await
                .unwrap_err()
                .to_string()
                .contains(contracts::QUARANTINED_MSG)
        );
        assert!(
            call_assume(&auth, c1, assume_req(HOP2, "blk"))
                .await
                .unwrap_err()
                .to_string()
                .contains(contracts::QUARANTINED_MSG)
        );
        assert!(
            auth.unquarantine_principal("alice").is_some() && call_gci(&auth, c1).await.is_ok()
        );

        // 6. Expiry rejects GetCallerIdentity; disabling role revokes hop1.
        let k2 = sts_key(&h2.credentials.access_key_id).unwrap();
        let mut issued2: Issued =
            records::decode(&auth.records.load(&k2).unwrap().unwrap()).unwrap();
        issued2.expires = crate::now().unwrap().saturating_sub(1);
        auth.records
            .save(&k2, &records::encode(&issued2).unwrap())
            .unwrap();
        auth.sts_cache
            .invalidate_access(&h2.credentials.access_key_id);
        assert!(matches!(
            call_gci(&auth, c2).await,
            Err(Error::Unauthorized)
        ));

        seed_role_opts(&auth, "hop-one", hop1_trust, hop1_pol, 3600, false);
        auth.sts_cache.invalidate_role(HOP1);
        assert!(
            auth.signing_session(&h1.credentials.access_key_id)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn dynamodb_vector_role_intersection_and_static_session_caller_id() {
        let (idp, auth) = oidc_auth(false).await;
        seed_role(
            &auth,
            "multi-service",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:gamja:sts::root:assumed-role/entry-app/*"},"Action":"sts:AssumeRole"}]}"#,
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*","gamjavector:*","s3:GetObject"],"Resource":"*"},{"Effect":"Deny","Action":"dynamodb:DeleteTable","Resource":"arn:aws:dynamodb:*:*:table/locked"}]}"#,
        );
        let entry = call_web_id(
            &auth,
            &idp.sign_jwt("alice", &["devs"]),
            ENTRY,
            "e1",
            Some(900),
            None,
        )
        .await
        .unwrap();
        let narrow = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:GetItem","dynamodb:PutItem","gamjavector:QueryVectors","gamjavector:CompactVectors"],"Resource":"*"}]}"#;
        let data = call_assume(
            &auth,
            creds(&entry),
            AssumeRoleRequest {
                duration_seconds: Some(900),
                policy_json: Some(narrow),
                ..assume_req(DATA, "w1")
            },
        )
        .await
        .unwrap();
        let sess = auth
            .signing_session(&data.credentials.access_key_id)
            .await
            .unwrap()
            .unwrap();
        use contracts::iam_actions::{
            dynamodb as ddb_actions, gamjavector as vec_actions, s3 as s3_actions,
        };
        for (act, res, ok) in [
            (
                ddb_actions::GET_ITEM,
                "arn:aws:dynamodb:us-east-1:0:table/orders_pub",
                true,
            ),
            (
                ddb_actions::PUT_ITEM,
                "arn:aws:dynamodb:us-east-1:0:table/orders_pub",
                true,
            ),
            (
                vec_actions::QUERY_VECTORS,
                "arn:aws:gamjavector:us-east-1:0:index/docs_main",
                true,
            ),
            (
                vec_actions::QUERY_VECTORS,
                "arn:aws:dynamodb:us-east-1:0:table/orders_pub",
                true,
            ),
            (
                ddb_actions::GET_ITEM,
                "arn:aws:dynamodb:us-east-1:0:table/orders_secret",
                true,
            ),
            (
                vec_actions::COMPACT_VECTORS,
                "arn:aws:gamjavector:us-east-1:0:index/docs_main",
                true,
            ),
            (s3_actions::GET_OBJECT, "arn:aws:s3:::bucket/obj", false),
        ] {
            assert_eq!(sess.allows(act, res).unwrap(), ok, "{act} {res}");
        }

        let (sak, ssk) = (
            "AKIA0000000000000001",
            "static-secret-key-for-sts-caller-id-test",
        );
        auth.sts_cache.insert_if_epoch(sak, Arc::new(CachedSigningSession {
            secret_key: contracts::SecretString::new(ssk), session_token: None, expires_at: None, principal: format!("static:{sak}"),
            payload: Arc::new(crate::sts::SigningSessionPayload {
                operator_revision: None,
                inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"}]}"#.into()),
                session_policy_json: None, identity: None, authz_principal: None, user_revocation_gen: None, chain_depth: 0, role_arn: String::new(),
                wire_caller_arn: None, account_id: DEFAULT_ACCOUNT_ID.into(), user_id: sak.into(), session_name: None, email_verified: None,
            }),
            cached_at: Instant::now(),
        }), auth.sts_cache.epoch());
        let caller = call_gci(&auth, (sak, ssk, None)).await.unwrap();
        assert_eq!(
            (
                caller.account_id.as_str(),
                caller.user_id.as_str(),
                caller.arn.as_str()
            ),
            (
                DEFAULT_ACCOUNT_ID,
                sak,
                format!("arn:aws:iam::{DEFAULT_ACCOUNT_ID}:user/{sak}").as_str()
            )
        );
    }

    #[tokio::test]
    async fn assume_role_as_service_enforces_trust_issues_asia_and_authorizes() {
        let auth = Authority::new(mem_tables(), loopback_cfg()).await.unwrap();
        let role_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:gamja:s3:::allowed-bucket/*"}]}"#;
        for (name, principal) in [
            ("lambda-exec", r#"{"Service":"lambda.amazonaws.com"}"#),
            ("aws-only-role", r#"{"AWS":"*"}"#),
            ("ec2-only-role", r#"{"Service":"ec2.amazonaws.com"}"#),
        ] {
            let trust = format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{principal},"Action":"sts:AssumeRole"}}]}}"#
            );
            seed_role(&auth, name, &trust, role_policy);
        }

        // 1. Role trusting lambda.amazonaws.com succeeds and issues ASIA... credentials
        let assumed = auth
            .assume_role_as_service(
                "lambda.amazonaws.com",
                AssumeRoleRequest {
                    duration_seconds: Some(900),
                    ..assume_req("arn:gamja:iam::root:role/lambda-exec", "my-fn-inv-1")
                },
            )
            .await
            .unwrap();
        assert!(assumed.credentials.access_key_id.starts_with("ASIA"));
        assert_eq!(
            assumed.assumed_role_arn,
            "arn:gamja:sts::root:assumed-role/lambda-exec/my-fn-inv-1"
        );

        // 2. Roles NOT trusting lambda.amazonaws.com are strictly denied
        for denied_role in [
            "arn:gamja:iam::root:role/aws-only-role",
            "arn:gamja:iam::root:role/ec2-only-role",
        ] {
            let err = auth
                .assume_role_as_service(
                    "lambda.amazonaws.com",
                    AssumeRoleRequest {
                        duration_seconds: Some(900),
                        ..assume_req(denied_role, "my-fn-inv-1")
                    },
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::Unauthorized),
                "expected Unauthorized for {denied_role}, got {err:?}"
            );
        }

        // 3. Issued ASIA... credentials resolve via signing_session and enforce Authorizer::authorize
        let session = auth
            .signing_session(&assumed.credentials.access_key_id)
            .await
            .unwrap()
            .expect("issued service STS session must be stored and resolvable");
        assert_eq!(session.chain_depth(), 0);
        let principal = session
            .authz_principal()
            .expect("STS session must carry authz_principal");

        let is_allowed = |p, sp: Option<&str>, act, res| {
            let mut req = crate::authz::AuthzRequest::new(act, res);
            req.session_policy_json = sp;
            auth.authorizer().authorize(p, &req).unwrap().is_allow()
        };
        assert!(is_allowed(
            principal,
            None,
            "s3:GetObject",
            "arn:gamja:s3:::allowed-bucket/item.json"
        ));
        assert!(!is_allowed(
            principal,
            None,
            "s3:GetObject",
            "arn:gamja:s3:::forbidden-bucket/secret.json"
        ));
        assert!(!is_allowed(
            principal,
            None,
            "s3:DeleteObject",
            "arn:gamja:s3:::allowed-bucket/item.json"
        ));

        // 4. Session policy narrowing is respected
        let narrow_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:gamja:s3:::allowed-bucket/readonly/*"}]}"#;
        let narrowed = auth
            .assume_role_as_service(
                "lambda.amazonaws.com",
                AssumeRoleRequest {
                    duration_seconds: Some(900),
                    policy_json: Some(narrow_policy),
                    ..assume_req("arn:gamja:iam::root:role/lambda-exec", "my-fn-narrow")
                },
            )
            .await
            .unwrap();
        let narrow_session = auth
            .signing_session(&narrowed.credentials.access_key_id)
            .await
            .unwrap()
            .unwrap();
        let narrow_principal = narrow_session.authz_principal().unwrap();
        let sp = narrow_session.session_policy_json();
        assert!(is_allowed(
            narrow_principal,
            sp,
            "s3:GetObject",
            "arn:gamja:s3:::allowed-bucket/readonly/a.txt"
        ));
        assert!(!is_allowed(
            narrow_principal,
            sp,
            "s3:PutObject",
            "arn:gamja:s3:::allowed-bucket/readonly/a.txt"
        ));

        // 5. Revocation is scoped to the minting service principal and idempotent.
        let access = assumed.credentials.access_key_id.as_str();
        let err = auth
            .revoke_service_sts_credential("ec2.amazonaws.com", access)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Unauthorized), "got {err:?}");
        assert!(auth.signing_session(access).await.unwrap().is_some());
        auth.revoke_service_sts_credential("lambda.amazonaws.com", access)
            .await
            .unwrap();
        assert!(auth.signing_session(access).await.unwrap().is_none());
        auth.revoke_service_sts_credential("lambda.amazonaws.com", access)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn shared_assume_role_input_validation_parity_across_sts_entry_points() {
        let auth = Authority::new(mem_tables(), loopback_cfg()).await.unwrap();
        let trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"},{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"},{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#;
        let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["sts:AssumeRole","s3:GetObject"],"Resource":"*"}]}"#;
        for (name, max_session_secs, enabled) in
            [("capped-role", 1800, true), ("disabled-role", 3600, false)]
        {
            seed_role_opts(&auth, name, trust, policy, max_session_secs, enabled);
        }
        let capped_arn = "arn:gamja:iam::root:role/capped-role";
        let disabled_arn = "arn:gamja:iam::root:role/disabled-role";

        let now = crate::now().unwrap();
        let web_input = |role_arn, session_name, duration_seconds, session_policy_json| {
            VerifiedWebIdentityInput {
                identity: Identity {
                    provider: IdentityProvider::Oidc,
                    issuer: "https://idp.example.test".into(),
                    subject: "alice".into(),
                    ..Identity::default()
                },
                token_exp: now + 7200,
                email_verified: Some(true),
                role_arn,
                session_name,
                duration_seconds,
                session_policy_json,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            }
        };

        let base = auth
            .issue_verified_web_identity(web_input(capped_arn, "base-sess", Some(3600), None))
            .await
            .unwrap();
        // Web-identity duration > role.max_session_secs is clamped to 1800s.
        assert!(base.credentials.expiration <= now + 1805);
        assert!(base.credentials.expiration >= now + 1795);

        let caller_session = auth
            .signing_session(&base.credentials.access_key_id)
            .await
            .unwrap()
            .unwrap();
        async fn call_both(
            auth: &Authority,
            ak: &str,
            sess: &crate::sts::SigningSession,
            now: u64,
            req: AssumeRoleRequest<'_>,
        ) -> (
            Result<AssumedRoleCredentials>,
            Result<AssumedRoleCredentials>,
        ) {
            let svc = auth
                .assume_role_as_service_at("lambda.amazonaws.com", req, now)
                .await;
            let signed = auth.assume_role_with_session_at(ak, sess, req, now).await;
            (svc, signed)
        }

        // Service & signed-caller duration > role.max_session_secs are clamped identically.
        let (svc_clamped, signed_clamped) = call_both(
            &auth,
            &base.credentials.access_key_id,
            &caller_session,
            now,
            AssumeRoleRequest {
                duration_seconds: Some(3600),
                ..assume_req(capped_arn, "clamped")
            },
        )
        .await;
        assert_eq!(svc_clamped.unwrap().credentials.expiration, now + 1800);
        assert_eq!(signed_clamped.unwrap().credentials.expiration, now + 1800);

        let expected_bad_policy_msg =
            match contracts::authz::compile_policy("{bad", contracts::authz::PolicyKind::Session) {
                Err(Error::InvalidArgument(msg)) => msg,
                other => panic!("expected InvalidArgument from compile_policy, got {other:?}"),
            };

        // Shared field validation and path-specific error/precedence contracts across
        // service, signed-caller, and web-identity entry points.
        let dur_err = "invalid STS duration or role session name";
        type InvalidCase<'a> = (
            &'a str,
            &'a str,
            Option<u64>,
            Option<&'a str>,
            &'a str,
            &'a str,
        );
        let cases: [InvalidCase<'_>; 11] = [
            (
                "not-a-role",
                "valid-sess",
                Some(900),
                None,
                "invalid STS RoleArn",
                "ARN must begin with 'arn:'",
            ),
            (
                "arn:gamja:s3:::not-a-role",
                "valid-sess",
                Some(900),
                None,
                "invalid STS RoleArn",
                "expected IAM role ARN",
            ),
            (
                "arn:gamja:iam::root:user/alice",
                "valid-sess",
                Some(900),
                None,
                "invalid STS RoleArn",
                "expected IAM role/<name> ARN",
            ),
            (
                "arn:gamja:iam::root:policy/read-only",
                "valid-sess",
                Some(900),
                None,
                "invalid STS RoleArn",
                "expected IAM role/<name> ARN",
            ),
            (capped_arn, "x", Some(900), None, dur_err, dur_err),
            (
                capped_arn,
                "valid-sess",
                Some(crate::authz::MIN_SESSION_SECS - 1),
                None,
                dur_err,
                dur_err,
            ),
            (
                capped_arn,
                "valid-sess",
                Some(crate::authz::MAX_SESSION_SECS + 1),
                None,
                dur_err,
                dur_err,
            ),
            (
                capped_arn,
                "valid-sess",
                Some(900),
                Some("{bad"),
                &expected_bad_policy_msg,
                &expected_bad_policy_msg,
            ),
            // Multi-invalid-field precedence: AssumeRole validates ARN first, whereas
            // web-identity validates session name -> session policy -> ARN.
            (
                "not-a-role",
                "x",
                Some(900),
                Some("{bad"),
                "invalid STS RoleArn",
                dur_err,
            ),
            (
                "not-a-role",
                "valid-sess",
                Some(900),
                Some("{bad"),
                "invalid STS RoleArn",
                &expected_bad_policy_msg,
            ),
            (capped_arn, "x", Some(900), Some("{bad"), dur_err, dur_err),
        ];

        for (role_arn, session_name, duration_seconds, policy_json, assume_msg, web_msg) in cases {
            let (svc_res, signed_res) = call_both(
                &auth,
                &base.credentials.access_key_id,
                &caller_session,
                now,
                AssumeRoleRequest {
                    duration_seconds,
                    policy_json,
                    ..assume_req(role_arn, session_name)
                },
            )
            .await;
            let web_err = auth
                .issue_verified_web_identity(web_input(
                    role_arn,
                    session_name,
                    duration_seconds,
                    policy_json,
                ))
                .await
                .unwrap_err();
            for (label, err, expected_msg) in [
                ("service", svc_res.unwrap_err(), assume_msg),
                ("signed-caller", signed_res.unwrap_err(), assume_msg),
                ("web-identity", web_err, web_msg),
            ] {
                match err {
                    Error::InvalidArgument(msg) => {
                        assert_eq!(msg, expected_msg, "{label} error message mismatch");
                    }
                    other => panic!("expected InvalidArgument for {label}, got {other:?}"),
                }
            }
        }

        // Policy validation precedes ExternalId validation, and ExternalId validation has parity.
        for (policy_json, external_id, expected_msg) in [
            (Some("{bad"), Some(""), &*expected_bad_policy_msg),
            (None, Some(""), "invalid STS ExternalId"),
            (None, Some("bad\nid"), "invalid STS ExternalId"),
        ] {
            let (svc_res, signed_res) = call_both(
                &auth,
                &base.credentials.access_key_id,
                &caller_session,
                now,
                AssumeRoleRequest {
                    policy_json,
                    external_id,
                    ..assume_req(capped_arn, "valid-sess")
                },
            )
            .await;
            for err in [svc_res.unwrap_err(), signed_res.unwrap_err()] {
                assert!(
                    matches!(err, Error::InvalidArgument(ref msg) if msg == expected_msg),
                    "expected {expected_msg:?}, got {err:?}"
                );
            }
        }

        // Disabled role returns Unauthorized across all three entry points.
        let (svc_dis, signed_dis) = call_both(
            &auth,
            &base.credentials.access_key_id,
            &caller_session,
            now,
            assume_req(disabled_arn, "valid-sess"),
        )
        .await;
        let web_dis = auth
            .issue_verified_web_identity(web_input(disabled_arn, "valid-sess", Some(900), None))
            .await;
        for res in [
            svc_dis.map(|_| ()),
            signed_dis.map(|_| ()),
            web_dis.map(|_| ()),
        ] {
            assert!(matches!(res, Err(Error::Unauthorized)));
        }
    }
}
