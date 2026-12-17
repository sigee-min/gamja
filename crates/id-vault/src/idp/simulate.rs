//! Token & IAM policy simulation (`POST /v1/idp/simulate-token`).

use crate::{
    authz_bridge::IamBridge,
    idp::{
        domain::is_email_allowed,
        jwks::{ClaimsInput, OidcClaims, build_claims_struct},
        oauth::OidcIdp,
        types::{SimulateTokenReq, SimulateTokenResp, UserStatus},
        vault_token::{evaluate_role_trust_by_arn, extract_effective_tags},
    },
};
use auth::authz::{AuthzRequest, pure_eval::mint_principal};
use contracts::authz::{
    AuthMethod, AuthenticatedPrincipalSpec, Decision, DenyKind, PrincipalKind,
    format_assumed_role_user_arn,
};
use model::{Error, ErrorKind, Result};
use std::collections::BTreeMap;

fn trust_decision<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.kind() == ErrorKind::Unauthorized => Ok(None),
        Err(err) => Err(err),
    }
}

fn action_decision(decision: Decision) -> Result<bool> {
    match decision {
        Decision::Allow => Ok(true),
        Decision::Deny(reason) if reason.kind() == DenyKind::Staleness => {
            Err(Error::Backend("authorization state stale".into()))
        }
        Decision::Deny(_) => Ok(false),
    }
}

pub fn simulate_token(
    idp: &OidcIdp,
    iam: &IamBridge,
    req: &SimulateTokenReq,
) -> Result<SimulateTokenResp> {
    let mut user = idp
        .dir
        .get_user(&req.tenant, &req.user_id)?
        .ok_or(Error::NotFound)?;
    let tenant = idp.dir.get_or_default_tenant(&req.tenant)?;
    let email_allowed = is_email_allowed(&user.email, &tenant.email_policy.allowed_email_domains)?;
    let (groups, tags) = idp
        .dir
        .user_groups_and_tags(&req.tenant, &req.user_id, &mut user)?;
    let scope = if req.scopes.is_empty() {
        "openid profile email".to_owned()
    } else {
        req.scopes.join(" ")
    };
    let claims = build_claims_struct(&ClaimsInput {
        issuer: &idp.issuer,
        tenant: &req.tenant,
        sub: &user.user_id,
        aud: req.client_id.as_deref().unwrap_or("simulator"),
        token_use: crate::idp::jwks::TOKEN_USE_ACCESS,
        token_purpose: crate::idp::jwks::TOKEN_PURPOSE_INTERACTIVE,
        auth_time: Some(model::time::now_secs()),
        source_aud: None,
        vault_role: None,
        email: Some(user.email.clone()),
        email_verified: Some(user.email_verified),
        groups: groups.clone(),
        scope: Some(scope),
        nonce: None,
        tags: &tags,
        session_tags: &req.session_tags,
        transitive_tag_keys: &user.transitive_tag_keys,
    })?;

    let mut role_trust_allowed = None;
    let mut action_allowed = None;
    if let Some(role_arn) = &req.role_arn {
        // Trust-only simulations never reach the action authorization freshness check.
        iam.check_sync_freshness()?;
        let role = if user.status == UserStatus::Active {
            trust_decision(evaluate_role_trust_by_arn(iam, &claims, role_arn))?
        } else {
            None
        };
        role_trust_allowed = Some(role.is_some());
        if let (Some(action), Some(resource)) = (&req.action, &req.resource) {
            action_allowed = Some(match role {
                Some(role) => simulate_action(iam, &claims, role_arn, role.name, action, resource)?,
                None => false,
            });
        }
    }
    Ok(SimulateTokenResp {
        claims: serde_json::to_value(claims).map_err(Error::backend)?,
        groups,
        email_allowed,
        role_trust_allowed,
        action_allowed,
    })
}

fn simulate_action(
    iam: &IamBridge,
    claims: &OidcClaims,
    role_arn: &str,
    role_name: String,
    action: &str,
    resource: &str,
) -> Result<bool> {
    let (tags, transitive_tag_keys) = extract_effective_tags(claims);
    let session_name = format!("vault-jwt-{}", claims.sub);
    let principal = mint_principal(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: format_assumed_role_user_arn(role_arn, &session_name)?,
        namespace: claims.tenant.clone(),
        userid: claims.sub.clone(),
        role_name: Some(role_name),
        role_session_name: Some(session_name),
        source_identity: None,
        issuer: Some(claims.iss.clone()),
        sub: Some(claims.sub.clone()),
        aud: vec![claims.aud.clone()],
        tags,
        transitive_tag_keys,
        claims: BTreeMap::new(),
        auth_method: AuthMethod::OidcBearer,
        expires_at: Some(claims.exp),
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })?;
    let mut request = AuthzRequest::new(action, resource);
    request.request_tags = &claims.session_tags;
    request.email_verified = claims.email_verified;
    // Explain evaluates the same stages without emitting persistent denial records.
    action_decision(
        iam.authority
            .authorizer()
            .explain(&principal, &request)?
            .decision,
    )
}

