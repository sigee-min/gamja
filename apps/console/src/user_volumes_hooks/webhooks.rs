//! Tenant-scoped Webhook CRUD, synthetic test delivery, and DLQ replay operations.

use crate::{
    router::user::UserHttpAuth,
    shared::{
        auth_gate::resolve_caller_namespace,
        hooks_client::{HookTestRequest, HooksClient},
        run_blocking,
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
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UserHookCategory {
    Object,
    File,
    Table,
    Registry,
    Volume,
}

const DENIED_MSG: [&str; 5] = [
    "cross-tenant bucket webhook subject denied",
    "cross-tenant share webhook subject denied",
    "cross-tenant table webhook subject denied",
    "cross-tenant registry webhook subject denied",
    "cross-tenant volume webhook subject denied",
];
const INVALID_MSG: [&str; 5] = [
    "invalid bucket subject for non-admin tenant",
    "invalid share subject for non-admin tenant",
    "",
    "invalid registry subject for non-admin tenant",
    "invalid volume subject for non-admin tenant",
];

impl UserHookCategory {
    const ALL: [Self; 5] = [
        Self::Object,
        Self::File,
        Self::Table,
        Self::Registry,
        Self::Volume,
    ];

    const fn policy(self) -> (char, &'static str, &'static str) {
        use iam_actions::s3::{GET_OBJECT, LIST_BUCKET};
        match self {
            Self::Object => ('/', GET_OBJECT, LIST_BUCKET),
            Self::File => ('/', "webdav:Read", "webdav:List"),
            Self::Table => ('/', "tables-console:Describe", "tables-console:Describe"),
            Self::Registry => (':', "registry:Pull", "registry:Pull"),
            Self::Volume => ('/', "volumes:Get", "volumes:Get"),
        }
    }

    fn classify(pattern: &str) -> Option<Self> {
        match pattern.split_once('.')?.0 {
            "object" | "s3" => Some(Self::Object),
            "file" | "files" => Some(Self::File),
            "table" => Some(Self::Table),
            "registry" => Some(Self::Registry),
            "volume" | "snapshot" => Some(Self::Volume),
            _ => None,
        }
    }

    fn valid(self, name: &str) -> bool {
        match self {
            Self::Object => validate_bucket_name(name).is_ok(),
            Self::File | Self::Volume => {
                validate_identifier(name, MAX_IDENTIFIER_BYTES, "invalid").is_ok()
            }
            Self::Table => !is_platform_table_name(name),
            Self::Registry => oci_repo(name).is_ok(),
        }
    }

    fn arn(self, region: &str, ns: &str, name: &str, rest: Option<&str>) -> String {
        match (self, rest) {
            (Self::Object, Some(k)) => Arn::s3_object(name, k).to_gamja_arn(),
            (Self::Object, None) => Arn::s3_bucket(name).to_gamja_arn(),
            (Self::File, Some(p)) => format!("arn:gamja:webdav:::share/{name}/{p}"),
            (Self::File, None) => format!("arn:gamja:webdav:::share/{name}"),
            (Self::Table, _) => table_arn(name),
            (Self::Registry, _) => Arn::registry_repo(region, ns, name).to_gamja_arn(),
            (Self::Volume, _) => String::new(),
        }
    }

    fn project(self, names: Vec<String>, allowed: Option<Vec<bool>>) -> Vec<String> {
        let suffix = if self.policy().0 == ':' { ":*" } else { "/*" };
        let mut it = allowed.map(IntoIterator::into_iter);
        let mut out: Vec<_> = names
            .into_iter()
            .filter(|n| it.as_mut().is_none_or(|i| i.next().unwrap_or(false)) && self.valid(n))
            .map(|mut n| (n.push_str(suffix), n).1)
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}

async fn shares_of(s: &Arc<impl Storage + 'static>, label: &'static str) -> Result<Vec<String>> {
    let s = Arc::clone(s);
    run_blocking(label, move || {
        Ok(s.shares()?.into_iter().map(|s| s.name).collect())
    })
    .await
}

impl UserOpsService {
    async fn run_ops_blocking<T, F>(&self, label: &'static str, task: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&HooksClient) -> Result<T> + Send + 'static,
    {
        let hooks = Arc::clone(&self.hooks);
        run_blocking(label, move || task(&hooks)).await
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
        let (mut mask, mut single) = (0u8, None);
        for pat in &filter.event_types {
            let Some(c) = UserHookCategory::classify(pat) else {
                return Err(UserApiError::Forbidden(
                    "admin-only or wildcard event filter rejected for non-admin tenant",
                ));
            };
            mask |= 1 << (c as u8);
            single = Some(c);
        }

        if filter.subjects.is_empty() {
            let Some(category) = single.filter(|_| mask.is_power_of_two()) else {
                return Err(UserApiError::Forbidden(
                    "non-admin webhooks spanning multiple resource categories must specify explicit subjects",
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
                for c in UserHookCategory::ALL {
                    if mask & (1 << (c as u8)) != 0 {
                        self.authorize_subject_for_category(auth, c, subj).await?;
                    }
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
        let (_, expand_action, _) = category.policy();
        let mut ns = String::new();
        let names = match category {
            UserHookCategory::Object => {
                shares_of(
                    &self.bucket_storage,
                    "list buckets for webhook scope failed",
                )
                .await?
            }
            UserHookCategory::File => {
                shares_of(
                    &self.file_share_storage,
                    "list shares for webhook scope failed",
                )
                .await?
            }
            UserHookCategory::Table => {
                let (pool, ctrl) = (self.pool.clone(), self.controller.clone());
                run_blocking("list tables for webhook scope failed", move || {
                    Ok(list_all_tables(&pool, ctrl.as_ref())
                        .into_iter()
                        .filter_map(|t| (!is_platform_table_name(&t.name)).then_some(t.name))
                        .collect())
                })
                .await?
            }
            UserHookCategory::Registry => {
                let Some(port) = self.user_registry.clone() else {
                    return Ok(Vec::new());
                };
                ns = resolve_caller_namespace(&self.authority, auth).await?;
                run_blocking("list repositories for webhook scope failed", move || {
                    Ok(port
                        .repositories("", None, MAX_HOOK_FILTER_PATTERNS + 1)?
                        .items)
                })
                .await?
            }
            UserHookCategory::Volume => {
                let names = self
                    .list_volumes(auth)
                    .await?
                    .volumes
                    .into_iter()
                    .map(|v| v.id)
                    .collect();
                return Ok(category.project(names, None));
            }
        };
        let checks: Vec<_> = names
            .iter()
            .map(|n| {
                (
                    expand_action.to_owned(),
                    category.arn(&self.registry_region, &ns, n, Some("*")),
                )
            })
            .collect();
        let allowed = self.authorize_authz_batch(auth, &checks).await?;
        Ok(category.project(names, Some(allowed)))
    }

    async fn authorize_subject_for_category(
        &self,
        auth: &UserHttpAuth,
        category: UserHookCategory,
        subject: &str,
    ) -> ApiResult<()> {
        let (sep, expand_action, root_action) = category.policy();
        let (invalid_msg, denied_msg) = (
            INVALID_MSG[category as usize],
            DENIED_MSG[category as usize],
        );
        let (name, rest) = subject
            .split_once(sep)
            .map_or((subject, None), |(n, r)| (n, Some(r)));
        if category == UserHookCategory::Table {
            return self
                .authorize_table(auth, name, "get")
                .await
                .map_err(|_| UserApiError::Forbidden(denied_msg));
        }
        let check = if category == UserHookCategory::Registry {
            name.strip_suffix("/*").unwrap_or(name)
        } else {
            name
        };
        if !category.valid(check) {
            return Err(UserApiError::Forbidden(invalid_msg));
        }
        if category == UserHookCategory::Volume {
            let vol = self
                .resolve_real_volume(name)?
                .ok_or(UserApiError::Forbidden(denied_msg))?;
            return self.require_volume(auth, &vol, "get", denied_msg).await;
        }
        let ns = if category == UserHookCategory::Registry {
            resolve_caller_namespace(&self.authority, auth).await?
        } else {
            String::new()
        };
        let action = if rest.is_some() {
            expand_action
        } else {
            root_action
        };
        let arn = category.arn(&self.registry_region, &ns, name, rest);
        self.require_authz(auth, action, &arn, denied_msg).await
    }
}
