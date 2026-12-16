#![forbid(unsafe_code)]
//! IAM-scoped User Space Auto-RAG policy ACLs and operations for `gamja-console`.
//!
//! Enforces fail-closed caller ACLs on BOTH `source_bucket` AND `target_table`
//! (denying cross-tenant access with `403 Forbidden`), and omits execution roles.

use crate::{
    autorag_ops::AutoRagReplayReply,
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService},
};
use contracts::authz::Arn;
use contracts::auto_rag::{
    AutoRagDlqPage, AutoRagPolicySnapshot, AutoRagStatusReply, CreateAutoRagPolicyReq, PolicyOwner,
    validate_policy_id,
};

fn autorag_arn(policy_id: &str) -> String {
    format!("arn:gamja:storage:::autorag/{policy_id}")
}

impl UserOpsService {
    /// Fail-closed authorization check verifying the caller can access BOTH
    /// `source_bucket` (`s3:ListBucket` + `s3:GetObject` under `prefix_filter`)
    /// AND `target_table` (`put` on mutations, `query` on reads).
    pub(crate) async fn authorize_autorag_resources(
        &self,
        auth: &UserHttpAuth,
        source_bucket: &str,
        prefix_filter: &str,
        target_table: &str,
        write: bool,
    ) -> ApiResult<()> {
        self.require_authz(
            auth,
            "s3:ListBucket",
            &Arn::s3_bucket(source_bucket).to_gamja_arn(),
            "Auto-RAG source bucket access denied by IAM policy",
        )
        .await?;

        let trimmed_prefix = prefix_filter.trim_start_matches('/');
        let obj_resource =
            Arn::s3_object(source_bucket, &format!("{trimmed_prefix}*")).to_gamja_arn();
        self.require_authz(
            auth,
            contracts::iam_actions::s3::GET_OBJECT,
            &obj_resource,
            "Auto-RAG source object prefix access denied by IAM policy",
        )
        .await?;

        let table_action = if write { "put" } else { "query" };
        self.authorize_table(auth, target_table, table_action)
            .await?;
        Ok(())
    }

    async fn authorize_snapshot(
        &self,
        auth: &UserHttpAuth,
        policy: &AutoRagPolicySnapshot,
        write: bool,
    ) -> ApiResult<()> {
        let binding = policy
            .binding
            .as_ref()
            .ok_or(UserApiError::Forbidden("Auto-RAG ownership unavailable"))?;
        binding.validate()?;
        if !matches!(&binding.owner,PolicyOwner::User(owner) if owner==&auth.principal) {
            self.require_authz(
                auth,
                "system:ConfigPut",
                "*",
                "cross-tenant Auto-RAG policy access denied",
            )
            .await?;
        }
        self.authorize_autorag_resources(
            auth,
            &policy.source_bucket,
            &policy.prefix_filter,
            &policy.target_table,
            write,
        )
        .await
    }

    async fn require_autorag(&self, auth: &UserHttpAuth, id: &str, write: bool) -> ApiResult<()> {
        validate_policy_id(id)?;
        self.require_authz(
            auth,
            if write {
                "storage:AutoRagManage"
            } else {
                "storage:AutoRagList"
            },
            &autorag_arn(id),
            "Auto-RAG policy access denied by IAM policy",
        )
        .await
    }

    pub async fn user_list_autorag(
        &self,
        auth: &UserHttpAuth,
        bucket: Option<&str>,
    ) -> ApiResult<Vec<AutoRagStatusReply>> {
        let mut out = Vec::new();
        for status in self.catalogs.autorag.list_statuses(bucket, None)? {
            if bucket.is_some_and(|b| b != status.policy.source_bucket)
                || !self
                    .authorize_authz(
                        auth,
                        "storage:AutoRagList",
                        &autorag_arn(&status.policy.policy_id),
                    )
                    .await?
            {
                continue;
            }
            if crate::user_ops::list_filter(self.authorize_snapshot(
                auth,
                &(&status.policy).into(),
                false,
            ))
            .await
            .is_ok()
            {
                out.push(status);
            }
        }
        Ok(out)
    }

    async fn authorized_status(
        &self,
        auth: &UserHttpAuth,
        id: &str,
        write: bool,
    ) -> ApiResult<AutoRagStatusReply> {
        self.require_autorag(auth, id, write).await?;
        let status = self.catalogs.autorag.get_status(id)?;
        self.authorize_snapshot(auth, &(&status.policy).into(), write)
            .await?;
        Ok(status)
    }

    pub async fn user_get_autorag_status(
        &self,
        auth: &UserHttpAuth,
        policy_id: &str,
    ) -> ApiResult<AutoRagStatusReply> {
        self.authorized_status(auth, policy_id, false).await
    }

    pub async fn user_list_autorag_dlq(
        &self,
        auth: &UserHttpAuth,
        policy_id: &str,
        limit: Option<usize>,
        after: Option<&str>,
    ) -> ApiResult<AutoRagDlqPage> {
        self.require_autorag(auth, policy_id, false).await?;
        let reply = self
            .catalogs
            .autorag
            .list_policy_dlq(policy_id, limit, after)?;
        self.authorize_snapshot(auth, &reply.policy, false).await?;
        Ok(reply.page)
    }

    pub async fn user_upsert_autorag(
        &self,
        auth: &UserHttpAuth,
        req: CreateAutoRagPolicyReq,
    ) -> ApiResult<AutoRagStatusReply> {
        req.validate()?;
        self.require_autorag(auth, &req.policy_id, true).await?;
        let catalog = &self.catalogs.autorag;
        let expected = match catalog.get_status(&req.policy_id) {
            Ok(status) => {
                self.authorize_snapshot(auth, &(&status.policy).into(), true)
                    .await?;
                status.policy.binding
            }
            Err(model::Error::NotFound) => None,
            Err(e) => return Err(e.into()),
        };
        self.authorize_autorag_resources(
            auth,
            &req.source_bucket,
            &req.prefix_filter,
            &req.target_table,
            true,
        )
        .await?;
        Ok(catalog
            .authorized_upsert(&self.authority, auth, &req, expected)
            .await?)
    }

    pub async fn user_delete_autorag(&self, auth: &UserHttpAuth, policy_id: &str) -> ApiResult<()> {
        let status = self.authorized_status(auth, policy_id, true).await?;
        Ok(self.catalogs.autorag.delete_policy(status.policy)?)
    }

    pub async fn user_replay_autorag_dlq(
        &self,
        auth: &UserHttpAuth,
        policy_id: &str,
        entry_id: Option<&str>,
    ) -> ApiResult<AutoRagReplayReply> {
        let status = self.authorized_status(auth, policy_id, true).await?;
        Ok(self.catalogs.autorag.replay_dlq(status.policy, entry_id)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        autorag_ops::AutoRagCatalogService, shared::tests::test_tables,
        user_ops::tests::test_user_ops,
    };
    use contracts::{
        authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind},
        auto_rag::{
            AutoRagDlqEntry, AutoRagPolicyDlqPage, AutoRagPolicySnapshot, PolicyBinding,
            rpc::{AutoRagRpcReq, AutoRagRpcResp},
        },
    };
    use model::{Error, Result};
    use parking_lot::Mutex;
    use std::{collections::BTreeMap, sync::Arc};
    use transport::{
        AgentEndpoint, AgentPool, AutoRagRpcExtension, AutoRagRpcHandler, MultiplexServices,
    };

    const POLICY_ID: &str = "rag-1";
    const OWNER: &str = "alice";

    struct DlqRpcFixture {
        policy: Mutex<AutoRagPolicySnapshot>,
        change_bucket: bool,
        owner_change: Option<Option<&'static str>>,
        calls: Mutex<Vec<AutoRagRpcReq>>,
    }

    impl AutoRagRpcHandler for DlqRpcFixture {
        fn handle(&self, req: AutoRagRpcReq) -> Result<AutoRagRpcResp> {
            self.calls.lock().push(req.clone());
            let AutoRagRpcReq::ListPolicyDlq { policy_id, .. } = req else {
                return Err(Error::InvalidArgument("unexpected Auto-RAG call".into()));
            };
            let mut policy = self.policy.lock();
            if let Some(owner) = self.owner_change {
                policy.binding = owner
                    .map(|name| PolicyBinding::new(PolicyOwner::User(name.into())))
                    .transpose()?;
            }
            if self.change_bucket {
                policy.source_bucket = "restricted-bucket".into();
            }
            Ok(AutoRagRpcResp::PolicyDlq(AutoRagPolicyDlqPage {
                policy: policy.clone(),
                page: AutoRagDlqPage {
                    entries: vec![AutoRagDlqEntry {
                        entry_id: "failure-2".into(),
                        policy_id,
                        event_type: "PutObject".into(),
                        bucket: policy.source_bucket.clone(),
                        object_key: "public/doc".into(),
                        error: "index failed".into(),
                        retry_count: 1,
                        failed_at_ms: 1,
                    }],
                    next_cursor: Some("rag-1/failure-2".into()),
                },
            }))
        }
    }

    fn tenant_auth(ops: &UserOpsService) -> UserHttpAuth {
        let actor = auth::authz::ActorAuthority::root();
        let store = ops.authority.authorizer().store();
        store
            .record_bucket_owner("public-bucket", "team-a", "3:1")
            .unwrap();
        store
            .upsert_namespace(
                &actor,
                auth::authz::UpsertNamespaceInput {
                    namespace: "root".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
        store
            .upsert_role(
                &actor,
                auth::authz::UpsertRoleInput {
                    namespace: "root".into(),
                    name: "dlq-reader".into(),
                    description: None,
                    trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                    attached_policies: vec![],
                    inline_policy_json: Some(
                        r#"{"Version":"2012-10-17","Statement":[
                            {"Effect":"Allow","Action":["storage:AutoRagList","storage:AutoRagManage","tables-console:Write","tables-console:Query"],"Resource":"*"},
                            {"Effect":"Allow","Action":["s3:ListBucket","s3:GetObject"],"Resource":["arn:gamja:s3:::public-bucket","arn:gamja:s3:::public-bucket/*"]}
                        ]}"#.into(),
                    ),
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();
        let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: "arn:gamja:iam::root:role/dlq-reader".into(),
            namespace: "root".into(),
            userid: OWNER.into(),
            role_name: Some("dlq-reader".into()),
            role_session_name: Some(OWNER.into()),
            source_identity: None,
            issuer: Some("https://idp".into()),
            sub: Some(OWNER.into()),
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
        })
        .unwrap();
        UserHttpAuth {
            principal: OWNER.into(),
            cookie: String::new(),
            csrf_token: String::new(),
            signing_access_key: None,
            signing_credential: None,
            authz_principal: Some(principal),
        }
    }

    async fn read_dlq(
        initial_owner: Option<&str>,
        change_bucket: bool,
        owner_change: Option<Option<&'static str>>,
    ) -> ApiResult<AutoRagDlqPage> {
        let mut ops = test_user_ops(Some(test_tables())).await;
        let auth = tenant_auth(&ops);
        ops.authorize_autorag_resources(&auth, "public-bucket", "public/", "chunks", false)
            .await
            .unwrap();
        let fixture = Arc::new(DlqRpcFixture {
            policy: Mutex::new(AutoRagPolicySnapshot {
                binding: initial_owner
                    .map(|name| PolicyBinding::new(PolicyOwner::User(name.into())).unwrap()),
                policy_id: POLICY_ID.into(),
                source_bucket: "public-bucket".into(),
                prefix_filter: "public/".into(),
                target_table: "chunks".into(),
            }),
            change_bucket,
            owner_change,
            calls: Mutex::default(),
        });
        let mtls = crate::test_mtls::get();
        let extension = AutoRagRpcExtension::new(fixture.clone());
        let server = mtls
            .serve(
                MultiplexServices::default()
                    .with_extension(&extension)
                    .unwrap(),
            )
            .unwrap();
        let pool =
            AgentPool::direct(AgentEndpoint::direct(server.address()), mtls.pool_cfg()).unwrap();
        ops.catalogs.autorag = AutoRagCatalogService::new(Some(pool.autorag_client().unwrap()));

        let after = "rag-1/failure-1";
        let result = ops
            .user_list_autorag_dlq(&auth, POLICY_ID, Some(1), Some(after))
            .await;
        assert_eq!(
            fixture.calls.lock().as_slice(),
            &[AutoRagRpcReq::ListPolicyDlq {
                policy_id: POLICY_ID.into(),
                limit: Some(1),
                after: Some(after.into()),
            }],
        );
        server.shutdown().unwrap();
        result
    }

    #[tokio::test]
    async fn dlq_authorizes_the_resources_returned_by_the_agent() {
        let result = read_dlq(Some(OWNER), true, None).await;
        assert!(
            matches!(
                result,
                Err(UserApiError::Forbidden(
                    "Auto-RAG source bucket access denied by IAM policy"
                ))
            ),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn dlq_rejects_an_owner_change_during_the_fetch() {
        for (initial, after) in [
            (Some(OWNER), Some("bob")),
            (None, Some("bob")),
            (Some(OWNER), None),
        ] {
            let result = read_dlq(initial, false, Some(after)).await;
            assert!(
                matches!(
                    result,
                    Err(UserApiError::Forbidden(
                        "cross-tenant Auto-RAG policy access denied"
                            | "Auto-RAG ownership unavailable"
                    ))
                ),
                "{result:?}"
            );
        }
    }

    #[tokio::test]
    async fn dlq_returns_the_requested_page_from_one_agent_call() {
        let page = read_dlq(Some(OWNER), false, None).await.unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].entry_id, "failure-2");
        assert_eq!(page.next_cursor.as_deref(), Some("rag-1/failure-2"));
    }
}
