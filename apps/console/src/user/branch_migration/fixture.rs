use super::*;
use crate::router::user::UserHttpAuth;
use auth::authz::{
    ActorAuthority, UpsertNamespaceInput, UpsertRoleInput, pure_eval::mint_principal,
};
use contracts::authz::{Arn, AuthMethod, AuthenticatedPrincipalSpec, PrincipalKind};
use contracts::{branch_stack::stack_arn, iam_actions::branch};
use std::collections::BTreeMap;

pub(super) fn setup_roles(
    ops: &UserOpsService,
) -> Result<(UserHttpAuth, UserHttpAuth, UserHttpAuth)> {
    let actor = ActorAuthority::root();
    let store = ops.authority.authorizer().store();
    for ns in ["tenant-a", "tenant-b", "root"] {
        store.upsert_namespace(
            &actor,
            UpsertNamespaceInput {
                namespace: ns.into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
    }
    let make_role = |ns: &str, name: &str, policy: &str, admin: bool| -> Result<()> {
        store.upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: ns.into(),
                name: name.into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(policy.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: admin,
                enabled: true,
            },
        )?;
        Ok(())
    };
    for (ns, role) in [("tenant-a", "dev-a"), ("tenant-b", "dev-b")] {
        let mut statements = vec![
            serde_json::json!({"Effect":"Allow", "Action":"branch:*", "Resource":stack_arn("*", ns, "*")}),
            serde_json::json!({"Effect":"Allow", "Action":"s3:*", "Resource":[
                Arn::s3_bucket("shared-bucket").to_gamja_arn(),
                Arn::s3_object("shared-bucket", "*").to_gamja_arn()
            ]}),
        ];
        if ns == "tenant-a" {
            // Projection branches use the namespace projection:<id> as the stack account.
            statements.push(serde_json::json!({
                "Effect":"Allow", "Action":branch::GET_BRANCH, "Resource":stack_arn("*", "projection:*", "*")
            }));
        }
        let policy = serde_json::json!({"Version":"2012-10-17", "Statement":statements});
        make_role(ns, role, &policy.to_string(), false)?;
    }
    make_role(
        "root",
        "ops-admin",
        r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"*","Resource":"*"}
            ]}"#,
        true,
    )?;

    let mk_auth = |ns: &str, role: &str, user: &str| -> Result<UserHttpAuth> {
        let principal = mint_principal(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: Arn::iam_role(ns, role).to_gamja_arn(),
            namespace: ns.into(),
            userid: user.into(),
            role_name: Some(role.into()),
            role_session_name: Some(user.into()),
            source_identity: None,
            issuer: Some("https://idp".into()),
            sub: Some(user.into()),
            aud: Vec::new(),
            tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            claims: BTreeMap::new(),
            auth_method: AuthMethod::OidcCookie,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        })?;
        Ok(UserHttpAuth {
            principal: crate::shared::auth_gate::display_principal(&principal),
            cookie: String::new(),
            csrf_token: String::new(),
            signing_access_key: None,
            signing_credential: None,
            authz_principal: Some(principal),
        })
    };

    Ok((
        mk_auth("tenant-a", "dev-a", "alice")?,
        mk_auth("tenant-b", "dev-b", "bob")?,
        mk_auth("root", "ops-admin", "admin-user")?,
    ))
}

/// Exercise the real Console catalogs without starting the background migration loop.
#[cfg(feature = "test-support")]
pub struct BranchMigrationFixture {
    ops: UserOpsService,
    alice: UserHttpAuth,
    pub projection_owner: String,
}

#[cfg(feature = "test-support")]
impl BranchMigrationFixture {
    pub fn new(authority: Arc<auth::Authority>, pool: transport::AgentPool) -> Result<Self> {
        let ops = crate::user_ops::fixture_user_ops(authority, pool)?;
        let (alice, bob, _) = setup_roles(&ops)?;
        Ok(Self {
            ops,
            alice,
            projection_owner: bob.principal,
        })
    }

    pub async fn seed_owner(&self, id: &BranchId) -> Result<BranchOwner> {
        let owner = BranchOwner::try_from(
            self.alice
                .authz_principal
                .as_ref()
                .ok_or(model::Error::Unauthorized)?,
        )?;
        self.ops
            .catalogs
            .owners
            .save_legacy_branch_owner(id.as_str(), self.alice.principal.as_bytes())?;
        assert!(matches!(
            self.ops
                .validate_user_branch_selector(&self.alice, Some(id.as_str()))
                .await,
            Err(crate::user_ops::UserApiError::Forbidden(_))
        ));
        Ok(owner)
    }

    pub fn interrupt_retirement(&self, id: &BranchId) -> Result<contracts::branch::OrphanHold> {
        let catalogs = &self.ops.catalogs;
        let value = self.alice.principal.as_bytes();
        catalogs
            .owners
            .save_legacy_branch_owner(id.as_str(), value)?;
        catalogs.owners.record_branch_delete(id)?;
        let observation = LegacyObservation::new(id.clone(), value);
        let hold = catalogs
            .branches
            .inspect_orphan(&observation)?
            .ok_or(model::Error::NotFound)?;
        catalogs.owners.consume_legacy_row(&hold, value, &|| {
            assert_eq!(
                catalogs.branches.inspect_orphan(&observation)?.as_ref(),
                Some(&hold)
            );
            Ok(())
        })?;
        assert!(
            catalogs
                .owners
                .find_legacy_branch_owner(id.as_str())?
                .is_none()
        );
        assert!(!catalogs.owners.branch_owner_migration_done()?);
        Ok(hold)
    }

    pub async fn recover_retirement(&self) -> Result<()> {
        assert_eq!(
            self.ops.run_branch_owner_migration().await?,
            MigrationOutcome::AlreadyDone
        );
        assert!(self.ops.catalogs.owners.branch_owner_migration_done()?);
        Ok(())
    }

    pub async fn migrate(&self) -> Result<()> {
        assert_eq!(
            self.ops.run_branch_owner_migration().await?,
            MigrationOutcome::Unresolved
        );
        let metrics = self.ops.branch_migration_metrics();
        assert_eq!(metrics.unqualified_total.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.missing_branch_total.load(Ordering::Relaxed), 0);
        Ok(())
    }

    pub async fn assert_denied(&self, branch: &contracts::branch::BranchRef) -> Result<()> {
        use crate::user_ops::UserApiError;
        use contracts::branch::DeleteBranchReq;
        let id = &branch.branch_id;
        let ops = &self.ops;
        let alice = &self.alice;
        assert_eq!(
            ops.catalogs
                .owners
                .find_legacy_branch_owner(id.as_str())?
                .as_deref(),
            Some(alice.principal.as_bytes())
        );
        assert_eq!(ops.catalogs.branches.get_branch(id)?, *branch);
        assert!(
            ops.authorize_branch_scope(alice, &branch.scope, false)
                .await
                .is_ok()
        );
        assert!(matches!(
            ops.validate_user_branch_selector(alice, Some(id.as_str()))
                .await,
            Err(UserApiError::Forbidden("cross-tenant branch access denied"))
        ));
        assert!(
            matches!(ops.user_list_branches(alice, None).await, Ok(branches) if branches.is_empty())
        );
        assert!(matches!(
            ops.user_delete_branch(
                alice,
                &DeleteBranchReq {
                    branch_id: id.clone()
                }
            )
            .await,
            Err(UserApiError::Forbidden("cross-tenant branch access denied"))
        ));
        Ok(())
    }
}
