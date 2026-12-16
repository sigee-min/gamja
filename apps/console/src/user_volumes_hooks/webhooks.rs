//! Tenant-scoped Webhook CRUD, synthetic test delivery, and DLQ replay operations.

use crate::{
    router::user::UserHttpAuth,
    shared::{
        auth_gate::resolve_caller_namespace,
        hooks_client::{HookTestRequest, HooksClient},
        proxy_transport::ProxyTransport,
    },
    user_ops::{ApiResult, UserApiError, UserOpsService},
    user_tables_ops::{list_all_tables, table_arn},
};
use auth::user::storage::Storage;
use contracts::authz::Arn;
use contracts::{
    events::{
        HookConfig, HookDlqPage, HookDlqQuery, HookEventFilter, HookUpsertRequest,
        MAX_HOOK_FILTER_PATTERNS, is_user_scoped_hook_id, scope_user_hook_id, user_hook_prefix,
        validate_hook_scope_binding, validate_tenant_subject_pattern,
    },
    iam_actions,
    table::is_platform_table_name,
    validation::{MAX_IDENTIFIER_BYTES, oci_repo, validate_bucket_name, validate_identifier},
};
use model::{Error, Result};
use serde_json::Value;
use std::{collections::BTreeSet, sync::Arc};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum UserHookCategory {
    Object,
    File,
    Table,
    Registry,
    Volume,
}

fn classify_user_event_type(pattern: &str) -> Option<UserHookCategory> {
    if pattern.starts_with("object.") || pattern.starts_with("s3.") {
        Some(UserHookCategory::Object)
    } else if pattern.starts_with("file.") || pattern.starts_with("files.") {
        Some(UserHookCategory::File)
    } else if pattern.starts_with("table.") {
        Some(UserHookCategory::Table)
    } else if pattern.starts_with("registry.") {
        Some(UserHookCategory::Registry)
    } else if pattern.starts_with("volume.") || pattern.starts_with("snapshot.") {
        Some(UserHookCategory::Volume)
    } else {
        None
    }
}

impl UserOpsService {
    async fn run_ops_blocking<T, F>(&self, label: &'static str, task: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&HooksClient) -> Result<T> + Send + 'static,
    {
        let hooks = Arc::clone(&self.hooks);
        ProxyTransport::run_blocking(label, move || task(&hooks)).await
    }

    pub async fn list_webhooks(&self, auth: &UserHttpAuth) -> ApiResult<Vec<HookConfig>> {
        let prefix = user_hook_prefix(&auth.principal);
        let list = self
            .run_ops_blocking("list hooks failed", |ops| ops.list_hooks())
            .await?;
        Ok(list
            .into_iter()
            .filter_map(|mut h| {
                let raw = h.id.strip_prefix(&prefix)?.to_owned();
                h.id = raw;
                Some(h)
            })
            .collect())
    }

    pub async fn upsert_webhook(
        &self,
        auth: &UserHttpAuth,
        mut req: HookUpsertRequest,
    ) -> ApiResult<HookConfig> {
        let raw_id = self.prepare_user_hook_upsert(auth, &mut req).await?;
        let mut saved = self
            .run_ops_blocking("upsert hook failed", move |ops| ops.upsert_hook(req))
            .await?;
        saved.id = raw_id;
        Ok(saved)
    }

    pub async fn test_webhook(
        &self,
        auth: &UserHttpAuth,
        mut req: HookTestRequest,
    ) -> ApiResult<Value> {
        if let Some(id) = req.hook_id.as_deref() {
            if is_user_scoped_hook_id(id) {
                return Err(UserApiError::Forbidden("cross-tenant hook access denied"));
            }
            req.hook_id = Some(scope_user_hook_id(&auth.principal, id)?);
        }
        if let Some(hook) = req.hook.as_mut() {
            let _ = self.prepare_user_hook_upsert(auth, hook).await?;
        }
        Ok(self.hooks.test_hook(req).await?)
    }

    pub async fn delete_webhook(&self, auth: &UserHttpAuth, id: &str) -> ApiResult<Value> {
        if is_user_scoped_hook_id(id) {
            return Err(UserApiError::Forbidden("cross-tenant hook access denied"));
        }
        let scoped = scope_user_hook_id(&auth.principal, id)?;
        let scoped_check = scoped.clone();
        let exists = self
            .run_ops_blocking("hook lookup failed", move |ops| {
                Ok(ops.list_hooks()?.into_iter().any(|h| h.id == scoped_check))
            })
            .await?;
        if !exists {
            return Err(Error::NotFound.into());
        }
        let _ = self
            .run_ops_blocking("delete hook failed", move |ops| ops.delete_hook(&scoped))
            .await?;
        Ok(serde_json::json!({ "deleted": true, "hook_id": id }))
    }

    pub async fn list_webhook_dlq(
        &self,
        auth: &UserHttpAuth,
        mut query: HookDlqQuery,
    ) -> ApiResult<HookDlqPage> {
        let prefix = user_hook_prefix(&auth.principal);
        query.hook_prefix = prefix.clone();
        let mut page = self
            .run_ops_blocking("list hook dlq failed", move |ops| ops.list_hook_dlq(query))
            .await?;
        page.entries.retain_mut(|e| {
            if let Some(raw) = e.hook_id.strip_prefix(&prefix) {
                e.hook_id = raw.to_owned();
                true
            } else {
                false
            }
        });
        Ok(page)
    }

    pub async fn replay_webhook_dlq(
        &self,
        auth: &UserHttpAuth,
        entry_id: &str,
    ) -> ApiResult<Value> {
        let prefix = user_hook_prefix(&auth.principal);
        let target_id = entry_id.to_owned();
        let matched = self
            .run_ops_blocking("dlq lookup failed", move |ops| {
                Ok(ops
                    .list_hook_dlq(HookDlqQuery {
                        entry_id: Some(target_id.clone()),
                        ..Default::default()
                    })?
                    .entries
                    .into_iter()
                    .find(|e| e.entry_id == target_id))
            })
            .await?;
        let Some(entry) = matched else {
            return Err(Error::NotFound.into());
        };
        if !entry.hook_id.starts_with(&prefix) {
            return Err(UserApiError::Forbidden("cross-tenant DLQ replay denied"));
        }
        let mut record = self.hooks.replay_hook_dlq(entry_id).await?;
        if let Some(raw) = record.hook_id.strip_prefix(&prefix) {
            record.hook_id = raw.to_owned();
        }
        Ok(serde_json::to_value(record).map_err(Error::backend)?)
    }

    async fn prepare_user_hook_upsert(
        &self,
        auth: &UserHttpAuth,
        req: &mut HookUpsertRequest,
    ) -> ApiResult<String> {
        if is_user_scoped_hook_id(&req.id) {
            return Err(UserApiError::Forbidden("reserved user hook id prefix"));
        }
        self.bind_user_hook_filter(auth, &mut req.filter).await?;
        let raw_id = req.id.clone();
        req.id = scope_user_hook_id(&auth.principal, &raw_id)?;
        validate_hook_scope_binding(&req.id, &req.filter)?;
        Ok(raw_id)
    }

    async fn bind_user_hook_filter(
        &self,
        auth: &UserHttpAuth,
        filter: &mut HookEventFilter,
    ) -> ApiResult<()> {
        if let Some(requested_scope) = filter.tenant_scope.as_deref()
            && requested_scope != auth.principal
        {
            return Err(UserApiError::Forbidden("cross-tenant webhook scope denied"));
        }
        filter.tenant_scope = None;
        filter.validate()?;

        if filter.event_types.is_empty() {
            return Err(UserApiError::Forbidden(
                "non-admin webhooks must specify user-space event_types",
            ));
        }
        let mut categories = BTreeSet::new();
        for pat in &filter.event_types {
            let Some(category) = classify_user_event_type(pat) else {
                return Err(UserApiError::Forbidden(
                    "admin-only or wildcard event filter rejected for non-admin tenant",
                ));
            };
            categories.insert(category);
        }

        if filter.subjects.is_empty() {
            if categories.len() != 1 {
                return Err(UserApiError::Forbidden(
                    "non-admin webhooks spanning multiple resource categories must specify explicit subjects",
                ));
            }
            let Some(&category) = categories.iter().next() else {
                return Err(UserApiError::Forbidden(
                    "non-admin webhooks must specify user-space event_types",
                ));
            };
            let resolved = self.resolve_authorized_subjects(auth, category).await?;
            if resolved.is_empty() {
                return Err(UserApiError::Forbidden(
                    "no authorized subjects available for non-admin webhook filter",
                ));
            }
            if resolved.len() > MAX_HOOK_FILTER_PATTERNS {
                return Err(UserApiError::Forbidden(
                    "too many authorized subjects; specify explicit tenant-scoped subjects",
                ));
            }
            filter.subjects = resolved;
        } else {
            for subj in &filter.subjects {
                validate_tenant_subject_pattern(subj).map_err(|_| {
                    UserApiError::Forbidden(
                        "wildcard or admin-only subject filter rejected for non-admin tenant",
                    )
                })?;
                for &category in &categories {
                    self.authorize_subject_for_category(auth, category, subj)
                        .await?;
                }
            }
        }

        filter.tenant_scope = Some(auth.principal.clone());
        filter.validate()?;
        Ok(())
    }

    async fn resolve_authorized_subjects(
        &self,
        auth: &UserHttpAuth,
        category: UserHookCategory,
    ) -> ApiResult<Vec<String>> {
        let mut subjects = BTreeSet::new();
        match category {
            UserHookCategory::Object => {
                let buckets = Arc::clone(&self.bucket_storage);
                let names: Vec<String> = ProxyTransport::run_blocking(
                    "list buckets for webhook scope failed",
                    move || Ok(buckets.shares()?.into_iter().map(|s| s.name).collect()),
                )
                .await?;
                let checks: Vec<(String, String)> = names
                    .iter()
                    .map(|b| {
                        (
                            iam_actions::s3::GET_OBJECT.to_owned(),
                            Arn::s3_object(b, "*").to_gamja_arn(),
                        )
                    })
                    .collect();
                let allowed = self.authorize_authz_batch(auth, &checks).await?;
                for (name, ok) in names.into_iter().zip(allowed) {
                    if ok && validate_bucket_name(&name).is_ok() {
                        subjects.insert(format!("{name}/*"));
                    }
                }
            }
            UserHookCategory::File => {
                let files = Arc::clone(&self.file_share_storage);
                let names: Vec<String> = ProxyTransport::run_blocking(
                    "list shares for webhook scope failed",
                    move || Ok(files.shares()?.into_iter().map(|s| s.name).collect()),
                )
                .await?;
                let checks: Vec<(String, String)> = names
                    .iter()
                    .map(|s| {
                        (
                            "webdav:Read".to_owned(),
                            format!("arn:gamja:webdav:::share/{s}/*"),
                        )
                    })
                    .collect();
                let allowed = self.authorize_authz_batch(auth, &checks).await?;
                for (name, ok) in names.into_iter().zip(allowed) {
                    if ok
                        && validate_identifier(&name, MAX_IDENTIFIER_BYTES, "invalid share").is_ok()
                    {
                        subjects.insert(format!("{name}/*"));
                    }
                }
            }
            UserHookCategory::Table => {
                let pool = self.pool.clone();
                let ctrl = self.controller.clone();
                let tables = ProxyTransport::run_blocking(
                    "list tables for webhook scope failed",
                    move || Ok(list_all_tables(&pool, ctrl.as_ref())),
                )
                .await?;
                let user_tables: Vec<String> = tables
                    .into_iter()
                    .map(|t| t.name)
                    .filter(|name| !is_platform_table_name(name))
                    .collect();
                let checks: Vec<(String, String)> = user_tables
                    .iter()
                    .map(|name| ("tables-console:Describe".to_owned(), table_arn(name)))
                    .collect();
                let allowed = self.authorize_authz_batch(auth, &checks).await?;
                for (name, ok) in user_tables.into_iter().zip(allowed) {
                    if ok {
                        subjects.insert(format!("{name}/*"));
                    }
                }
            }
            UserHookCategory::Registry => {
                let Some(port) = self.user_registry.clone() else {
                    return Ok(Vec::new());
                };
                let ns = resolve_caller_namespace(&self.authority, auth).await?;
                let page = ProxyTransport::run_blocking(
                    "list repositories for webhook scope failed",
                    move || port.repositories("", None, MAX_HOOK_FILTER_PATTERNS + 1),
                )
                .await?;
                let checks: Vec<(String, String)> = page
                    .items
                    .iter()
                    .map(|r| {
                        (
                            "registry:Pull".to_owned(),
                            Arn::registry_repo(&self.registry_region, &ns, r).to_gamja_arn(),
                        )
                    })
                    .collect();
                let allowed = self.authorize_authz_batch(auth, &checks).await?;
                for (repo, ok) in page.items.into_iter().zip(allowed) {
                    if ok && oci_repo(&repo).is_ok() {
                        subjects.insert(format!("{repo}:*"));
                    }
                }
            }
            UserHookCategory::Volume => {
                let volumes = self.list_volumes(auth).await?.volumes;
                for vol in volumes {
                    if validate_identifier(&vol.id, MAX_IDENTIFIER_BYTES, "invalid volume").is_ok()
                    {
                        subjects.insert(format!("{}/*", vol.id));
                    }
                }
            }
        }
        Ok(subjects.into_iter().collect())
    }

    async fn authorize_subject_for_category(
        &self,
        auth: &UserHttpAuth,
        category: UserHookCategory,
        subject: &str,
    ) -> ApiResult<()> {
        match category {
            UserHookCategory::Object => {
                if let Some((bucket, key_pat)) = subject.split_once('/') {
                    validate_bucket_name(bucket).map_err(|_| {
                        UserApiError::Forbidden("invalid bucket subject for non-admin tenant")
                    })?;
                    self.require_authz(
                        auth,
                        iam_actions::s3::GET_OBJECT,
                        &Arn::s3_object(bucket, key_pat).to_gamja_arn(),
                        "cross-tenant bucket webhook subject denied",
                    )
                    .await
                } else {
                    validate_bucket_name(subject).map_err(|_| {
                        UserApiError::Forbidden("invalid bucket subject for non-admin tenant")
                    })?;
                    self.require_authz(
                        auth,
                        iam_actions::s3::LIST_BUCKET,
                        &Arn::s3_bucket(subject).to_gamja_arn(),
                        "cross-tenant bucket webhook subject denied",
                    )
                    .await
                }
            }
            UserHookCategory::File => {
                if let Some((share, path_pat)) = subject.split_once('/') {
                    validate_identifier(share, MAX_IDENTIFIER_BYTES, "invalid share").map_err(
                        |_| UserApiError::Forbidden("invalid share subject for non-admin tenant"),
                    )?;
                    self.require_authz(
                        auth,
                        "webdav:Read",
                        &format!("arn:gamja:webdav:::share/{share}/{path_pat}"),
                        "cross-tenant share webhook subject denied",
                    )
                    .await
                } else {
                    validate_identifier(subject, MAX_IDENTIFIER_BYTES, "invalid share").map_err(
                        |_| UserApiError::Forbidden("invalid share subject for non-admin tenant"),
                    )?;
                    self.require_authz(
                        auth,
                        "webdav:List",
                        &format!("arn:gamja:webdav:::share/{subject}"),
                        "cross-tenant share webhook subject denied",
                    )
                    .await
                }
            }
            UserHookCategory::Table => {
                let table = subject.split_once('/').map_or(subject, |(t, _)| t);
                self.authorize_table(auth, table, "get").await.map_err(|_| {
                    UserApiError::Forbidden("cross-tenant table webhook subject denied")
                })
            }
            UserHookCategory::Registry => {
                let repo_part = subject.split_once(':').map_or(subject, |(r, _)| r);
                if let Some(prefix) = repo_part.strip_suffix("/*") {
                    oci_repo(prefix).map_err(|_| {
                        UserApiError::Forbidden("invalid registry subject for non-admin tenant")
                    })?;
                } else {
                    oci_repo(repo_part).map_err(|_| {
                        UserApiError::Forbidden("invalid registry subject for non-admin tenant")
                    })?;
                }
                let repo_arn = self.registry_repo_arn(auth, repo_part).await?;
                self.require_authz(
                    auth,
                    "registry:Pull",
                    &repo_arn,
                    "cross-tenant registry webhook subject denied",
                )
                .await
            }
            UserHookCategory::Volume => {
                let vol_id = subject.split_once('/').map_or(subject, |(v, _)| v);
                validate_identifier(vol_id, MAX_IDENTIFIER_BYTES, "invalid volume").map_err(
                    |_| UserApiError::Forbidden("invalid volume subject for non-admin tenant"),
                )?;
                let Some(vol) = self.resolve_real_volume(vol_id)? else {
                    return Err(UserApiError::Forbidden(
                        "cross-tenant volume webhook subject denied",
                    ));
                };
                self.require_volume(
                    auth,
                    &vol,
                    "get",
                    "cross-tenant volume webhook subject denied",
                )
                .await?;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        shared::{
            auth_gate::{AUTHORIZATION_TRACE, AuthorizationTrace},
            tests::test_tables,
        },
        user_ops::tests::test_user_ops_with_authority,
        user_storage::registry::{Grants, Registry as ConsoleRegistry},
    };
    use auth::{
        Authority, Config,
        authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
        identity::Identity,
    };
    use contracts::{
        authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind},
        registry::{Image, Manifest, Page, Registry as RegPort},
    };
    use std::collections::BTreeMap;

    struct StubRegistry(Vec<String>);

    impl RegPort for StubRegistry {
        fn repositories(&self, _: &str, _: Option<&str>, _: usize) -> Result<Page<String>> {
            Ok(Page {
                items: self.0.clone(),
                next_cursor: None,
            })
        }
        fn images(&self, _: &str, _: bool, _: Option<&str>, _: usize) -> Result<Page<Image>> {
            Err(Error::NotFound)
        }
        fn manifest(&self, _: &str, _: &str) -> Result<Manifest> {
            Err(Error::NotFound)
        }
        fn create_repository(&self, _: &str) -> Result<()> {
            Ok(())
        }
        fn delete(&self, _: &str, _: &str, _: &str) -> Result<()> {
            Ok(())
        }
    }

    impl ConsoleRegistry for StubRegistry {
        fn endpoint(&self) -> &str {
            "https://registry.test"
        }
        fn policy_revision(&self) -> &str {
            "1"
        }
        fn grants(&self, _: &Identity, _: Option<&str>) -> Grants {
            Grants::default()
        }
    }

    fn seed_role(auth: &Authority, ns: &str, name: &str, resource: &str) -> UserHttpAuth {
        let actor = ActorAuthority::root();
        if auth.authz_store().get_namespace(ns).unwrap().is_none() {
            auth.authz_store()
                .upsert_namespace(
                    &actor,
                    UpsertNamespaceInput {
                        namespace: ns.into(),
                        display_name: None,
                        description: None,
                        boundary_policy_json: None,
                    },
                )
                .unwrap();
        }
        let policy_json = format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"registry:Pull","Resource":"{resource}"}}]}}"#
        );
        auth.authz_store()
            .upsert_role(
                &actor,
                UpsertRoleInput {
                    namespace: ns.into(),
                    name: name.into(),
                    description: None,
                    trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}]}"#.into(),
                    attached_policies: Vec::new(),
                    inline_policy_json: Some(policy_json),
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();
        let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: format!("arn:gamja:iam::{ns}:role/{name}"),
            namespace: ns.into(),
            userid: name.into(),
            role_name: Some(name.into()),
            role_session_name: Some(name.into()),
            source_identity: None,
            issuer: Some("https://idp".into()),
            sub: Some(name.into()),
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
            principal: name.into(),
            cookie: String::new(),
            csrf_token: String::new(),
            signing_access_key: None,
            signing_credential: None,
            authz_principal: Some(principal),
        }
    }

    #[tokio::test]
    async fn registry_webhooks_emit_scoped_arns_and_reject_unscoped_or_mismatched_scope() {
        let mut cfg = Config::new("http://127.0.0.1:33338").unwrap();
        cfg.network.allow_insecure_loopback = true;
        let authority = Authority::new(test_tables(), cfg).await.unwrap();
        let stub = Arc::new(StubRegistry(vec!["team/app".into(), "other/app".into()]));
        let ops = test_user_ops_with_authority(authority.clone())
            .with_registry(Some(stub.clone()), "eu-west-1");

        let exact = seed_role(
            &authority,
            "acme",
            "hook-exact",
            "arn:gamja:registry:eu-west-1:acme:repository/team/*",
        );
        let subjects = ops
            .resolve_authorized_subjects(&exact, UserHookCategory::Registry)
            .await
            .unwrap();
        assert_eq!(subjects, vec!["team/app:*".to_owned()]);

        let trace = Arc::new(parking_lot::Mutex::new(AuthorizationTrace::default()));
        AUTHORIZATION_TRACE
            .scope(trace.clone(), async {
                ops.authorize_subject_for_category(
                    &exact,
                    UserHookCategory::Registry,
                    "team/app:v1",
                )
                .await
                .unwrap();
                ops.authorize_subject_for_category(&exact, UserHookCategory::Registry, "team/*")
                    .await
                    .unwrap();
            })
            .await;
        assert_eq!(
            trace.lock().checks,
            vec![
                (
                    "registry:Pull".to_owned(),
                    "arn:gamja:registry:eu-west-1:acme:repository/team/app".to_owned(),
                    None,
                ),
                (
                    "registry:Pull".to_owned(),
                    "arn:gamja:registry:eu-west-1:acme:repository/team/*".to_owned(),
                    None,
                ),
            ]
        );

        for (role_name, resource) in [
            (
                "hook-other-region",
                "arn:gamja:registry:us-east-1:acme:repository/team/*",
            ),
            (
                "hook-other-ns",
                "arn:gamja:registry:eu-west-1:root:repository/team/*",
            ),
            ("hook-legacy", "arn:gamja:registry:::repository/team/*"),
            (
                "hook-no-ns",
                "arn:gamja:registry:eu-west-1::repository/team/*",
            ),
            (
                "hook-no-region",
                "arn:gamja:registry::acme:repository/team/*",
            ),
        ] {
            let caller = seed_role(&authority, "acme", role_name, resource);
            assert!(
                ops.resolve_authorized_subjects(&caller, UserHookCategory::Registry)
                    .await
                    .unwrap()
                    .is_empty(),
                "{role_name} must not discover registry webhook subjects"
            );
            assert!(
                matches!(
                    ops.authorize_subject_for_category(
                        &caller,
                        UserHookCategory::Registry,
                        "team/app:v1"
                    )
                    .await
                    .unwrap_err(),
                    UserApiError::Forbidden("cross-tenant registry webhook subject denied")
                ),
                "{role_name} must be denied registry webhook subject"
            );
        }

        let unscoped_ops =
            test_user_ops_with_authority(authority.clone()).with_registry(Some(stub), "");
        let wc = seed_role(
            &authority,
            "acme",
            "hook-wc",
            "arn:gamja:registry:*:*:repository/*",
        );
        assert!(
            unscoped_ops
                .resolve_authorized_subjects(&wc, UserHookCategory::Registry)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            unscoped_ops
                .authorize_subject_for_category(&wc, UserHookCategory::Registry, "team/app:v1")
                .await
                .unwrap_err(),
            UserApiError::Forbidden("cross-tenant registry webhook subject denied")
        ));
    }
}
