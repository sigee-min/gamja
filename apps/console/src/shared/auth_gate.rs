//! Shared HTTP authentication, Origin/cookie/CSRF checks, and Role-First `Authorizer` gate.

use super::error_mapper::{ApiResult, UserApiError};
#[cfg(feature = "user")]
use auth::sts::SigningCredential;
use auth::{
    Authority,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    http::front_door::{CsrfOriginGuard, ParsedAuthorization},
};
use contracts::authz::Principal;
#[cfg(feature = "user")]
use contracts::authz::{normalize_account_to_namespace, parse_arn};
use gateway_kit::security::SecuritySyncTracker;
use http::{HeaderMap, Method};
pub(crate) use model::crypto::ct_eq;
#[cfg(test)]
pub(crate) use model::pattern::glob_match;
use model::{Error, Result};

pub(crate) const ROOT_ADMIN_TRUST_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#;
const ROOT_ADMIN_INLINE_POLICY: &str =
    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#;

/// Verified console HTTP caller extracted from Bearer STS `RoleSession` or signed session cookie.
#[derive(Clone, Debug)]
pub struct ConsoleHttpAuth {
    pub principal: String,
    pub cookie: String,
    pub csrf_token: String,
    pub signing_access_key: Option<String>,
    /// STS session credential for user-scoped SigV4 re-signing (User Portal only).
    #[cfg(feature = "user")]
    pub signing_credential: Option<SigningCredential>,
    pub authz_principal: Option<Principal>,
}

pub(crate) fn request_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get("cookie")?.to_str().ok()?;
    if raw.len() > 2048 {
        return None;
    }
    let mut found = None;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=')
            && k == name
        {
            if found.is_some() {
                return None;
            }
            found = Some(v.to_owned());
        }
    }
    found
}

/// Idempotently ensure `root` namespace and `Administrator` role exist in `AuthzStore`
/// so local bootstrap admin sessions resolve cleanly through `Authorizer`.
pub async fn ensure_root_admin_role(authority: &Authority) -> Result<()> {
    let store = authority.authz_store().clone();
    tokio::task::spawn_blocking(move || {
        let actor = ActorAuthority::root();
        if store.get_namespace("root")?.is_none() {
            store.upsert_namespace(
                &actor,
                UpsertNamespaceInput {
                    namespace: "root".to_owned(),
                    display_name: Some("Root".to_owned()),
                    description: Some("Built-in root authorization namespace".to_owned()),
                    boundary_policy_json: None,
                },
            )?;
        }
        if store.get_role("root", "Administrator")?.is_none() {
            store.upsert_role(
                &actor,
                UpsertRoleInput {
                    namespace: "root".to_owned(),
                    name: "Administrator".to_owned(),
                    description: Some("Built-in cluster administrator role".to_owned()),
                    trust_policy_json: ROOT_ADMIN_TRUST_POLICY.to_owned(),
                    attached_policies: Vec::new(),
                    inline_policy_json: Some(ROOT_ADMIN_INLINE_POLICY.to_owned()),
                    permission_boundary: None,
                    max_session_secs: 3_600,
                    allow_console_admin: true,
                    enabled: true,
                },
            )?;
        }
        Ok(())
    })
    .await
    .map_err(|_| Error::ResourceExhausted("authz seed task failed".into()))?
}

/// Deny (`Unauthorized`) while the canonical security sync never ran or is staler than the
/// tracker bound, matching the gateway `SecuritySyncTracker::is_stale_configured` deny.
pub(crate) fn ensure_security_fresh(security_sync: &SecuritySyncTracker) -> Result<()> {
    if security_sync.is_stale_configured(model::time::now_ms()) {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

// Preserve the Console label even when the selected branch identity is invalid.
// This best-effort display value must never authorize branch access.
pub(crate) fn display_principal(principal: &Principal) -> String {
    [
        principal.sub(),
        principal.role_session_name(),
        Some(principal.userid()),
    ]
    .into_iter()
    .flatten()
    .find(|value| contracts::branch::BranchOwner::validate_str(value).is_ok())
    .unwrap_or_else(|| principal.userid().trim())
    .to_owned()
}

/// Authenticate a console HTTP request via either STS Bearer `RoleSession` (`Authorization: Bearer`)
/// or signed `gamja_session` cookie + Origin/CSRF validation.
///
/// Fails closed with `Unauthorized` while `security_sync` reports the quarantine/revocation/authz
/// state as never synced or stale, matching the gateway `is_stale_configured` deny.
pub async fn authorize_http_caller(
    authority: &Authority,
    security_sync: &SecuritySyncTracker,
    method: &Method,
    headers: &HeaderMap,
    public_origin: &str,
) -> Result<ConsoleHttpAuth> {
    ensure_security_fresh(security_sync)?;
    if let Some(ParsedAuthorization::Bearer(bearer)) = ParsedAuthorization::from_headers(headers)? {
        let access_key = bearer.expose_secret();
        let sess = authority
            .signing_session(access_key)
            .await?
            .ok_or(Error::Unauthorized)?;
        if let Some(hdr_token) = headers
            .get(contracts::headers::amz::SECURITY_TOKEN)
            .and_then(|v| v.to_str().ok())
            && !sess
                .credential
                .session_token
                .as_deref()
                .is_some_and(|expected| ct_eq(hdr_token.as_bytes(), expected.as_bytes()))
        {
            return Err(Error::Unauthorized);
        }
        if sess.is_quarantined() {
            return Err(contracts::QuarantineSet::denied_error());
        }
        let principal_obj = sess.authz_principal().cloned().ok_or(Error::Unauthorized)?;
        let display_principal = display_principal(&principal_obj);
        return Ok(ConsoleHttpAuth {
            principal: display_principal,
            cookie: String::new(),
            csrf_token: String::new(),
            signing_access_key: Some(access_key.to_owned()),
            #[cfg(feature = "user")]
            signing_credential: Some(sess.credential.clone()),
            authz_principal: Some(principal_obj),
        });
    }

    let origin_guard = CsrfOriginGuard::new(public_origin)?;
    origin_guard.verify_mutation_origin(method, headers)?;
    let cookie =
        request_cookie(headers, contracts::headers::CONSOLE_SESSION_COOKIE).unwrap_or_default();
    let session = authority.user_session(&cookie).await?;
    CsrfOriginGuard::verify_mutation_csrf(method, headers, &session.csrf_token)?;
    Ok(ConsoleHttpAuth {
        principal: session.principal,
        cookie,
        csrf_token: session.csrf_token,
        signing_access_key: None,
        #[cfg(feature = "user")]
        signing_credential: None,
        authz_principal: None,
    })
}

/// Resolve the caller's authoritative normalized namespace from the verified principal or session.
#[cfg(feature = "user")]
pub(crate) async fn resolve_caller_namespace(
    authority: &Authority,
    caller: &ConsoleHttpAuth,
) -> ApiResult<String> {
    let ns = if let Some(principal) = &caller.authz_principal {
        normalize_account_to_namespace(principal.namespace()).to_owned()
    } else {
        let session = authority.user_session(&caller.cookie).await?;
        match session.role.as_deref() {
            Some(role_arn) => {
                let parsed = parse_arn(role_arn).map_err(|_| Error::Unauthorized)?;
                normalize_account_to_namespace(&parsed.namespace).to_owned()
            }
            None if session.is_admin && session.principal == "admin" => "root".to_owned(),
            None => return Err(Error::Unauthorized.into()),
        }
    };
    (!ns.is_empty())
        .then_some(ns)
        .ok_or_else(|| Error::Unauthorized.into())
}

/// Evaluate one `(action, resource)` check through `auth::authz::Authorizer`.
#[cfg(feature = "user")]
pub(crate) async fn authorize_action(
    authority: &Authority,
    caller: &ConsoleHttpAuth,
    action: &str,
    resource: &str,
) -> ApiResult<bool> {
    let results = authorize_batch(
        authority,
        caller,
        &[(action.to_owned(), resource.to_owned())],
    )
    .await?;
    Ok(results.into_iter().next().unwrap_or(false))
}

/// Require `(action, resource)` to be allowed by `Authorizer`, returning `403 Forbidden` otherwise.
pub(crate) async fn require_authorized(
    authority: &Authority,
    caller: &ConsoleHttpAuth,
    action: &str,
    resource: &str,
    denied_msg: &'static str,
) -> ApiResult<()> {
    require_ordered(
        authority,
        caller,
        [(action.to_owned(), resource.to_owned())],
        denied_msg,
    )
    .await
}

#[cfg(all(test, feature = "user"))]
#[derive(Default)]
pub(crate) struct AuthorizationTrace {
    pub cookie_resolutions: usize,
    pub branch_sessions: usize,
    pub submissions: usize,
    pub checks: Vec<(String, String, Option<contracts::RequestId>)>,
}

#[cfg(all(test, feature = "user"))]
tokio::task_local! {
    pub(crate) static AUTHORIZATION_TRACE: std::sync::Arc<parking_lot::Mutex<AuthorizationTrace>>;
}

/// Keep the audited authorize path and stop at its first denial or backend error.
pub(crate) async fn require_ordered<A: AsRef<str> + Send + 'static>(
    authority: &Authority,
    caller: &ConsoleHttpAuth,
    checks: impl IntoIterator<Item = (A, String)> + Send + 'static,
    denied_msg: &'static str,
) -> ApiResult<()> {
    #[cfg(all(test, feature = "user"))]
    let trace = AUTHORIZATION_TRACE.try_with(Clone::clone).ok();
    let principal = if let Some(principal) = &caller.authz_principal {
        principal.clone()
    } else {
        #[cfg(all(test, feature = "user"))]
        if let Some(trace) = &trace {
            trace.lock().cookie_resolutions += 1;
        }
        ensure_root_admin_role(authority).await?;
        authority
            .console_action_principal(&caller.cookie, &caller.csrf_token, console_role(caller))
            .await?
    };
    let id = model::log::current_request_id()
        .and_then(|id| contracts::RequestId::parse_strict(&id).ok());
    let authorizer = authority.authorizer().clone();
    #[cfg(all(test, feature = "user"))]
    if let Some(trace) = &trace {
        trace.lock().submissions += 1;
    }
    let allowed = authority
        .run_authz_blocking(move || {
            for (action, resource) in checks {
                let mut req = authorizer.control_plane_request(action.as_ref(), &resource)?;
                req.request_id = id;
                #[cfg(all(test, feature = "user"))]
                if let Some(trace) = &trace {
                    trace.lock().checks.push((
                        req.action.to_owned(),
                        req.resource.to_owned(),
                        req.request_id,
                    ));
                }
                if !authorizer.authorize(&principal, &req)?.is_allow() {
                    return Ok(false);
                }
            }
            Ok(true)
        })
        .await?;
    if !allowed {
        return Err(UserApiError::Forbidden(denied_msg));
    }
    Ok(())
}

/// Evaluate a batch of `(action, resource)` checks through `auth::authz::Authorizer`.
#[cfg(feature = "user")]
pub(crate) async fn authorize_batch(
    authority: &Authority,
    caller: &ConsoleHttpAuth,
    checks: &[(String, String)],
) -> ApiResult<Vec<bool>> {
    if checks.is_empty() {
        return Ok(Vec::new());
    }
    if let Some(principal) = caller.authz_principal.clone() {
        let authorizer = authority.authorizer().clone();
        let owned = checks.to_vec();
        let results = tokio::task::spawn_blocking(move || {
            authorizer.control_plane_capabilities(&principal, &owned)
        })
        .await
        .map_err(|_| {
            UserApiError::Core(Error::ResourceExhausted(
                "authz batch evaluation failed".into(),
            ))
        })??;
        return Ok(results.into_iter().map(|r| r.decision.is_allow()).collect());
    }

    ensure_root_admin_role(authority).await?;
    let role_arn = console_role(caller);
    let mut allowed = Vec::with_capacity(checks.len());
    for chunk in checks.chunks(auth::authz::MAX_CAPABILITIES_BATCH) {
        let chunk_allowed = authority
            .evaluate_session_capabilities(
                &caller.cookie,
                Some(&caller.csrf_token),
                role_arn,
                chunk,
            )
            .await?;
        allowed.extend(chunk_allowed);
    }
    Ok(allowed)
}

/// Bind the exact write to the bucket account. The agent independently
/// compares the catalog instance with the active owner before committing.
pub(crate) async fn authorize_reference(
    authority: &Authority,
    caller: &ConsoleHttpAuth,
    bucket: String,
    reference: Option<&contracts::auto_rag::SecretRef>,
) -> Result<contracts::auto_rag::SourceOwner> {
    let store = authority.authz_store().clone();
    let owner = authority
        .run_authz_blocking(move || {
            let record = store
                .get_bucket_owner(&bucket)?
                .ok_or(Error::Unauthorized)?;
            let instance = record.active_instance(&bucket)?;
            contracts::auto_rag::SourceOwner::verified(record.owner_namespace, instance)
        })
        .await?;
    let Some(reference) = reference else {
        return Ok(owner);
    };
    authorize_provider_secret(authority, caller, &owner.account_id, reference).await?;
    Ok(owner)
}

pub(crate) async fn authorize_provider_secret(
    authority: &Authority,
    caller: &ConsoleHttpAuth,
    account: &str,
    reference: &contracts::auto_rag::SecretRef,
) -> Result<()> {
    reference.verify_owner(account)?;
    let role = reference.role_arn.clone();
    let allowed = if let Some(principal) = caller.authz_principal.clone() {
        let authorizer = authority.authorizer().clone();
        authority
            .run_authz_blocking(move || {
                let mut check = authorizer.control_plane_request("iam:PassRole", &role)?;
                check.passed_to_service = Some(contracts::authz::BEDROCK_SERVICE_PRINCIPAL);
                Ok(authorizer.authorize(&principal, &check)?.is_allow())
            })
            .await?
    } else {
        let checks = [("iam:PassRole".to_string(), role)];
        authority
            .evaluate_session_capabilities(
                &caller.cookie,
                Some(&caller.csrf_token),
                console_role(caller),
                &checks,
            )
            .await?
            .as_slice()
            == [true]
    };
    if !allowed {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

fn console_role(caller: &ConsoleHttpAuth) -> Option<&'static str> {
    (caller.principal == "admin").then_some("arn:gamja:iam::root:role/Administrator")
}

#[cfg(all(test, feature = "user"))]
mod bucket_policy_tests;
