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

