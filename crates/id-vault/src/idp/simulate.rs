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
    let user = idp
        .dir
        .get_user(&req.tenant, &req.user_id)?
        .ok_or(Error::NotFound)?;
    let tenant = idp.dir.get_or_default_tenant(&req.tenant)?;
    let email_allowed = is_email_allowed(&user.email, &tenant.email_policy.allowed_email_domains)?;
    let (groups, tags) =
        idp.dir
            .user_groups_and_tags(&req.tenant, &req.user_id, user.principal_tags)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::StaticAutoUnseal,
        idp::directory::CreateUserReq,
        tests::open_test_vault,
        tests_peer_rpc::{EXEC_ROLE, seed_lambda_exec_role},
    };
    use contracts::iam_actions::kms;
    use gateway_kit::security::SecuritySyncTracker;
    use std::sync::Arc;

    #[test]
    fn only_authorization_denials_become_false() -> Result<()> {
        assert_eq!(trust_decision(Ok(()))?, Some(()));
        assert_eq!(trust_decision::<()>(Err(Error::Unauthorized))?, None);
        for error in [
            Error::Backend("unavailable".into()),
            Error::NotFound,
            Error::InvalidArgument("invalid policy".into()),
        ] {
            let kind = error.kind();
            assert_eq!(trust_decision::<()>(Err(error)).unwrap_err().kind(), kind);
        }
        Ok(())
    }

    #[test]
    fn stale_authorizer_decision_is_unavailable_even_with_a_fresh_bridge() -> Result<()> {
        use contracts::authz::DenyReason;
        assert!(action_decision(Decision::Allow)?);
        assert!(!action_decision(Decision::Deny(DenyReason::EXPLICIT_DENY))?);
        assert!(matches!(
            action_decision(Decision::Deny(DenyReason::STALENESS)),
            Err(Error::Backend(_))
        ));
        Ok(())
    }

    async fn fixture() -> Result<(crate::tests::TestVaultHandle, SimulateTokenReq)> {
        let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([1; 32]))).await?;
        h.svc.bootstrap_auto_unseal()?;
        seed_lambda_exec_role(&h.svc.authority);
        h.svc.dir.create_user(&CreateUserReq {
            tenant: "root".into(),
            user_id: "alice".into(),
            email: "alice@example.org".into(),
            password: None,
            principal_tags: BTreeMap::from([("team".into(), "blue".into())]),
            transitive_tag_keys: vec![],
            email_verified: true,
        })?;
        let req = SimulateTokenReq {
            tenant: "root".into(),
            user_id: "alice".into(),
            role_arn: Some(EXEC_ROLE.into()),
            action: Some(kms::ENCRYPT.into()),
            resource: Some("*".into()),
            client_id: None,
            scopes: vec![],
            session_tags: BTreeMap::new(),
        };
        Ok((h, req))
    }

    #[tokio::test]
    async fn preview_matches_issuance_before_assuming_the_role() -> Result<()> {
        use crate::idp::vault_token::evaluate_vault_role_trust;
        use auth::authz::{ActorAuthority, UpsertRoleInput};
        use contracts::iam_actions::sts;
        use serde_json::json;
        let (h, mut req) = fixture().await?;
        let svc = &h.svc;
        req.session_tags.insert("project".into(), "test".into());
        svc.dir.create_user(&CreateUserReq {
            tenant: "other".into(),
            user_id: req.user_id.clone(),
            email: "alice@example.org".into(),
            password: None,
            principal_tags: BTreeMap::new(),
            transitive_tag_keys: vec![],
            email_verified: true,
        })?;
        // The foreign subject matches the policy, isolating the namespace guard.
        for (tenant, arn, enabled, conflict, expected) in [
            ("root", "arn:gamja:oidc::root:sub/alice", true, false, true),
            ("root", "arn:gamja:oidc::root:sub/bob", true, false, false),
            (
                "other",
                "arn:gamja:oidc::other:sub/alice",
                true,
                false,
                false,
            ),
            (
                "root",
                "arn:gamja:oidc::root:sub/alice",
                false,
                false,
                false,
            ),
            ("root", "arn:gamja:oidc::root:sub/alice", true, true, false),
        ] {
            let mut req = req.clone();
            req.tenant = tenant.into();
            if conflict {
                req.session_tags.insert("team".into(), "blue".into());
            }
            let role = UpsertRoleInput {
                namespace: "root".into(),
                name: "lambda-exec".into(),
                description: None,
                trust_policy_json: json!({"Version":"2012-10-17","Statement":[{
                    "Effect":"Allow","Principal":"*",
                    "Action":[sts::ASSUME_ROLE_WITH_WEB_IDENTITY,sts::TAG_SESSION],
                    "Condition":{"StringEquals":{"aws:PrincipalArn":arn}}
                }]}).to_string(),
                attached_policies: vec![],
                inline_policy_json: Some(json!({"Version":"2012-10-17","Statement":[{
                    "Effect":"Allow","Action":kms::ENCRYPT,"Resource":"*",
                    "Condition":{"StringEquals":{
                        "aws:PrincipalArn":"arn:gamja:sts::root:assumed-role/lambda-exec/vault-jwt-alice",
                        "aws:PrincipalTag/project":"test"
                    }}
                }]}).to_string()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled,
            };
            svc.authority
                .authz_store()
                .upsert_role(&ActorAuthority::root(), role)?;
            svc.authority.sync_authz_epoch()?;
            let preview = simulate_token(&svc.idp, &svc.iam, &req)?;
            let claims = serde_json::from_value(preview.claims).map_err(Error::backend)?;
            let issued =
                trust_decision(evaluate_vault_role_trust(&svc.iam, &claims, "lambda-exec"))?;
            assert_eq!(issued.is_some(), expected);
            assert_eq!(preview.role_trust_allowed, Some(expected));
            assert_eq!(preview.action_allowed, Some(expected));
        }
        req.role_arn = Some("invalid".into());
        assert!(matches!(
            simulate_token(&svc.idp, &svc.iam, &req),
            Err(Error::InvalidArgument(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn service_only_role_denies_oidc_trust_and_encryption() -> Result<()> {
        let (h, req) = fixture().await?;
        let response = simulate_token(&h.svc.idp, &h.svc.iam, &req)?;
        assert_eq!(response.role_trust_allowed, Some(false));
        assert_eq!(response.action_allowed, Some(false));
        Ok(())
    }

    #[tokio::test]
    async fn stale_sync_aborts_role_simulation_without_partial_results() -> Result<()> {
        let (h, mut req) = fixture().await?;
        let stale = h
            .svc
            .iam
            .as_ref()
            .clone()
            .with_sync_tracker(Arc::new(SecuritySyncTracker::new(0, 1_000)));
        assert!(matches!(
            simulate_token(&h.svc.idp, &stale, &req),
            Err(Error::Backend(_))
        ));
        req.action = None;
        assert!(matches!(
            simulate_token(&h.svc.idp, &stale, &req),
            Err(Error::Backend(_))
        ));
        req.role_arn = None;
        let claims_only = simulate_token(&h.svc.idp, &stale, &req)?;
        assert_eq!(claims_only.role_trust_allowed, None);
        assert_eq!(claims_only.action_allowed, None);
        Ok(())
    }
}
