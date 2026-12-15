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

        #[cfg(test)]
        tests::step();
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

        #[cfg(test)]
        tests::step();
        let table_action = if write { "put" } else { "query" };
        self.authorize_table(auth, target_table, table_action)
            .await?;
        #[cfg(test)]
        tests::step();
        Ok(())
    }

    async fn authorize_snapshot(
        &self,
        auth: &UserHttpAuth,
        policy: &AutoRagPolicySnapshot,
        write: bool,
    ) -> ApiResult<()> {
        #[cfg(test)]
        tests::step();
        let binding = policy
            .binding
            .as_ref()
            .ok_or(UserApiError::Forbidden("Auto-RAG ownership unavailable"))?;
        binding.validate()?;
        if matches!(binding.owner, PolicyOwner::Staged(_)) {
            return Err(UserApiError::Forbidden("Auto-RAG ownership unavailable"));
        }
        if !matches!(&binding.owner,PolicyOwner::User(owner) if owner==&auth.principal) {
            self.require_authz(
                auth,
                "system:ConfigPut",
                "*",
                "cross-tenant Auto-RAG policy access denied",
            )
            .await?;
        }
        #[cfg(test)]
        tests::step();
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
        #[cfg(test)]
        tests::step();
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
        #[cfg(test)]
        tests::step();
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
        #[cfg(test)]
        tests::step();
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
        #[cfg(test)]
        tests::step();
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

    use crate::{autorag_ops::InMemoryAutoRagBackend, shared::owner_state::TableOwnerStateBackend};
    use contracts::auto_rag::codec::{decode_policy, encode_policy};
    use std::cell::Cell;
    tokio::task_local! {
        static SEAM: Box<dyn Fn()>;
    }
    pub(super) fn step() {
        let _ = SEAM.try_with(|f| f());
    }

    fn request() -> CreateAutoRagPolicyReq {
        serde_json::from_str(
            r#"{"policy_id":"rag-1","source_bucket":"public-bucket","target_table":"chunks"}"#,
        )
        .unwrap()
    }

    fn record(name: &str) -> AutoRagStatusReply {
        let mut policy = request().into_policy(1).unwrap();
        policy.binding = Some(PolicyBinding::new(PolicyOwner::User(name.into())).unwrap());
        AutoRagStatusReply {
            policy,
            stats: Default::default(),
            dlq_entries: vec![AutoRagDlqEntry {
                entry_id: "same-id".into(),
                policy_id: POLICY_ID.into(),
                event_type: "PutObject".into(),
                bucket: "public-bucket".into(),
                object_key: name.into(),
                error: "failed".into(),
                retry_count: 0,
                failed_at_ms: 1,
            }],
            dlq_next_cursor: None,
        }
    }

    #[derive(Debug, Copy, Clone)]
    enum Route {
        List,
        Status,
        Dlq,
        Upsert,
        Delete,
        Replay,
    }
    async fn race(route: Route) {
        let mut ops = test_user_ops(Some(test_tables())).await;
        let auth = tenant_auth(&ops);
        let db = Arc::new(InMemoryAutoRagBackend::default());
        ops.catalogs.autorag = AutoRagCatalogService::with_backend(db.clone());
        let last = if matches!(route, Route::Upsert) { 9 } else { 6 };
        for inject in 1..=last {
            let initial = record(OWNER);
            let replacement = record("bob");
            db.records.lock().insert(POLICY_ID.into(), initial.clone());
            let change = db.clone();
            let next = replacement.clone();
            let index = Cell::new(0);
            let seam = move || {
                index.set(index.get() + 1);
                if index.get() == inject {
                    let mut records = change.records.lock();
                    records.remove(POLICY_ID).unwrap();
                    records.insert(POLICY_ID.into(), next.clone());
                }
            };
            SEAM.scope(Box::new(seam), async {
                match route {
                    Route::List => {
                        let rows = ops.user_list_autorag(&auth, None).await.unwrap();
                        if inject == 1 {
                            assert!(rows.is_empty())
                        } else {
                            assert_eq!(rows, [initial]);
                        }
                    }
                    Route::Status => {
                        let result = ops.user_get_autorag_status(&auth, POLICY_ID).await;
                        if inject == 1 {
                            assert!(matches!(result, Err(UserApiError::Forbidden(_))))
                        } else {
                            assert_eq!(result.unwrap(), initial);
                        }
                    }
                    Route::Dlq => {
                        let result = ops
                            .user_list_autorag_dlq(&auth, POLICY_ID, None, None)
                            .await;
                        if inject == 1 {
                            assert!(matches!(result, Err(UserApiError::Forbidden(_))))
                        } else {
                            assert_eq!(result.unwrap().entries, initial.dlq_entries);
                        }
                    }
                    _ => {
                        let result = match route {
                            Route::Upsert => {
                                ops.user_upsert_autorag(&auth, request()).await.map(drop)
                            }
                            Route::Delete => ops.user_delete_autorag(&auth, POLICY_ID).await,
                            Route::Replay => ops
                                .user_replay_autorag_dlq(&auth, POLICY_ID, Some("same-id"))
                                .await
                                .map(drop),
                            _ => unreachable!(),
                        };
                        if inject == 1 {
                            assert!(
                                matches!(result, Err(UserApiError::Forbidden(_))),
                                "{route:?}: {result:?}"
                            );
                        } else {
                            assert!(
                                matches!(result, Err(UserApiError::Core(Error::Conflict(_)))),
                                "{route:?}/{inject}: {result:?}"
                            );
                        }
                    }
                }
            })
            .await;
            assert_eq!(
                db.records.lock().get(POLICY_ID),
                Some(&replacement),
                "{route:?}/{inject}"
            );
        }
    }

    #[tokio::test]
    async fn list_recreation() {
        race(Route::List).await
    }
    #[tokio::test]
    async fn status_recreation() {
        race(Route::Status).await
    }
    #[tokio::test]
    async fn dlq_recreation() {
        race(Route::Dlq).await
    }
    #[tokio::test]
    async fn upsert_recreation() {
        race(Route::Upsert).await
    }
    #[tokio::test]
    async fn delete_recreation() {
        race(Route::Delete).await
    }
    #[tokio::test]
    async fn replay_recreation() {
        race(Route::Replay).await
    }

    #[test]
    fn interrupted_migration_is_one_way_and_preserves_incarnation() -> Result<()> {
        let source = TableOwnerStateBackend::new(test_tables());
        let backend = Arc::new(InMemoryAutoRagBackend::default());
        let catalog = AutoRagCatalogService::with_backend(backend.clone());
        let mut old = record(OWNER);
        old.policy.binding = None;
        let mut isolated = old.clone();
        isolated.policy.policy_id = "isolated".into();
        backend
            .records
            .lock()
            .insert("isolated".into(), isolated.clone());
        source.seed_rag_row("isolated", "carol")?;
        catalog.migrate_owners(&source)?;
        assert_eq!(catalog.get_status("isolated")?, isolated);
        old.policy.source_owner = Some(contracts::auto_rag::SourceOwner {
            account_id: "team-a".into(),
            dataset: 3,
            revision: 1,
            owner_generation: 7,
        });
        old.policy = decode_policy(&encode_policy(&old.policy)?)?;
        backend.records.lock().insert(POLICY_ID.into(), old.clone());
        assert!(catalog.migrate_owners(&source).is_err());
        assert_eq!(catalog.get_status(POLICY_ID)?, old);
        source.seed_rag_row(POLICY_ID, OWNER)?;
        let mut other = old.clone();
        other.policy.policy_id = "rag-2".into();
        backend.records.lock().insert("rag-2".into(), other);
        assert!(catalog.migrate_owners(&source).is_err());
        assert_eq!(catalog.get_status(POLICY_ID)?, old);
        let staged = PolicyBinding::new(PolicyOwner::Staged(OWNER.into()))?;
        old.policy.binding = Some(staged.clone());
        old.policy = decode_policy(&encode_policy(&old.policy)?)?;
        backend.records.lock().insert(POLICY_ID.into(), old.clone());
        source.seed_rag_row(POLICY_ID, "bob")?;
        assert!(catalog.migrate_owners(&source).is_err());
        assert_eq!(catalog.get_status(POLICY_ID)?, old);
        source.seed_rag_row(POLICY_ID, OWNER)?;
        source.seed_rag_row("rag-2", "bob")?;
        source.retire_rag_row(POLICY_ID)?;
        catalog.migrate_owners(&source)?;
        old.policy.binding = Some(staged.activate()?);
        assert_eq!(catalog.get_status(POLICY_ID)?, old);
        assert_eq!(
            source.legacy_rag_rows()?,
            std::collections::BTreeMap::from([("isolated".into(), "carol".into())])
        );
        assert_eq!(catalog.get_status("isolated")?, isolated);
        source.retire_rag_row("isolated")?;
        assert!(source.legacy_rag_rows()?.is_empty());
        let second = catalog.get_status("rag-2")?.policy.binding.unwrap();
        assert_eq!(second.owner, PolicyOwner::User("bob".into()));
        assert_eq!(second.revision, 2);
        source.seed_rag_row(POLICY_ID, "bob")?;
        catalog.migrate_owners(&source)?;
        assert_eq!(catalog.get_status(POLICY_ID)?, old);
        Ok(())
    }

    #[tokio::test]
    async fn absent_policy_created_during_upsert_cannot_be_overwritten() {
        let mut ops = test_user_ops(Some(test_tables())).await;
        let auth = tenant_auth(&ops);
        let db = Arc::new(InMemoryAutoRagBackend::default());
        ops.catalogs.autorag = AutoRagCatalogService::with_backend(db.clone());
        let replacement = record("bob");
        let changed = db.clone();
        let next = replacement.clone();
        let step = Cell::new(0);
        let seam = move || {
            step.set(step.get() + 1);
            if step.get() == 2 {
                changed
                    .records
                    .lock()
                    .insert(POLICY_ID.into(), next.clone());
            }
        };
        let result = SEAM
            .scope(Box::new(seam), ops.user_upsert_autorag(&auth, request()))
            .await;
        assert!(matches!(
            result,
            Err(UserApiError::Core(Error::Conflict(_)))
        ));
        assert_eq!(db.records.lock().get(POLICY_ID), Some(&replacement));
    }
}
