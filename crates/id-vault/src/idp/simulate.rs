//! Token & IAM policy simulation (`POST /v1/idp/simulate-token`).

use crate::{
    authz_bridge::{IamBridge, RoleTrustCheck, VerifiedCaller, account_for_ns},
    idp::{
        domain::is_email_allowed,
        jwks::{ClaimsInput, build_claims_struct},
        oauth::OidcIdp,
        types::{SimulateTokenReq, SimulateTokenResp, UserStatus},
    },
};
use auth::authz::pure_eval::mint_principal;
use contracts::{
    authz::{AuthMethod, AuthenticatedPrincipalSpec, Decision, DenyKind, PrincipalKind},
    iam_actions::sts,
};
use model::{Error, ErrorKind, Result, time::now_secs};
use std::collections::BTreeMap;

fn trust_decision(result: Result<()>) -> Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == ErrorKind::Unauthorized => Ok(false),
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
        if let Some(role) = iam.get_role_by_arn(role_arn)? {
            let mut claim_map = BTreeMap::new();
            claim_map.insert("groups".to_owned(), groups.clone());
            claim_map.insert(
                "email_verified".to_owned(),
                vec![user.email_verified.to_string()],
            );
            let principal = mint_principal(AuthenticatedPrincipalSpec {
                kind: PrincipalKind::RoleSession,
                arn: format!("arn:gamja:sts::000000000000:assumed-role/{}/sim", role.name),
                namespace: role.namespace.clone(),
                userid: user.user_id.clone(),
                role_name: Some(role.name.clone()),
                role_session_name: Some("sim".to_owned()),
                source_identity: None,
                issuer: Some(idp.issuer.clone()),
                sub: Some(user.user_id.clone()),
                aud: vec![
                    req.client_id
                        .clone()
                        .unwrap_or_else(|| "simulator".to_owned()),
                ],
                tags: tags.clone(),
                transitive_tag_keys: user.transitive_tag_keys.clone(),
                claims: claim_map,
                auth_method: AuthMethod::OidcBearer,
                expires_at: Some(now_secs() + 3600),
                revocation_epoch: None,
                scim_active: user.status == UserStatus::Active,
                access_key_id: None,
                service_account_id: None,
                peer_node_id: None,
            })?;
            role_trust_allowed = Some(trust_decision(iam.check_role_trust(RoleTrustCheck {
                role: &role,
                trust_principal: &principal,
                action: sts::ASSUME_ROLE_WITH_WEB_IDENTITY,
                role_arn,
                req_tags: &req.session_tags,
                external_id: None,
                email_verified: Some(user.email_verified),
                require_tag_session: !req.session_tags.is_empty(),
            }))?);
            if let (Some(action), Some(resource)) = (&req.action, &req.resource) {
                let caller = VerifiedCaller {
                    principal,
                    account_id: account_for_ns(&role.namespace),
                    role_arn: Some(role_arn.clone()),
                    inline_policy_json: None,
                    session_policy_json: None,
                    email_verified: Some(user.email_verified),
                    chain_depth: 0,
                    expires_at_sec: None,
                    access_key_id: None,
                    signing_session: None,
                    source_ip: None,
                    secure_transport: None,
                };
                action_allowed = Some(action_decision(iam.evaluate_caller(
                    &caller,
                    action,
                    resource,
                    &req.session_tags,
                    None,
                    None,
                )?)?);
            }
        } else {
            role_trust_allowed = Some(false);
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
        assert!(trust_decision(Ok(()))?);
        assert!(!trust_decision(Err(Error::Unauthorized))?);
        for error in [
            Error::Backend("unavailable".into()),
            Error::NotFound,
            Error::InvalidArgument("invalid policy".into()),
        ] {
            let kind = error.kind();
            assert_eq!(trust_decision(Err(error)).unwrap_err().kind(), kind);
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
            principal_tags: BTreeMap::new(),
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
