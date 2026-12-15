#![forbid(unsafe_code)]
//! Admin Console unscoped Auto-RAG policy routes (`/console/api/admin/autorag*`).

use super::{
    AdminRouterState,
    catalog_codec::{
        ReplayAutoRagDlqBody, parse_delete_policy_id, parse_dlq_get_policy_id, parse_dlq_limit,
        parse_dlq_replay_policy_id,
    },
    codec::{parse_optional_json, parse_query, query_param, to_val},
};
use crate::autorag_ops::parse_upsert_autorag_payload;
use crate::shared::auth_gate::{authorize_reference, require_ordered};
use contracts::auto_rag::validate_policy_id;
use contracts::{
    authz::Arn,
    auto_rag::{
        PolicyBinding, PolicyOwner, SecretRef, is_bucket_auto_index_policy_id,
        rpc::{RecoveryReview, RecoveryWrite},
    },
};
use model::Error;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Rebind {
    review: RecoveryReview,
    credentials: Option<SecretRef>,
    target_table: String,
}

fn legacy_owner(tables: contracts::table::PlatformTableClient, id: &str) -> model::Result<String> {
    use contracts::table::{
        AttributeValue, GetItemReq, KeyScalar, TableKey, platform_specs::console_owners_spec,
    };
    let table_id = tables.ensure_table(&console_owners_spec())?;
    let mut row = tables
        .tables()
        .get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String("autorag".into()),
                sk: Some(KeyScalar::String(id.into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })?
        .item
        .ok_or_else(|| Error::conflict("legacy policy owner missing"))?;
    match row.remove("val") {
        Some(AttributeValue::B(raw)) => {
            String::from_utf8(raw).map_err(|_| Error::corruption("invalid legacy owner"))
        }
        _ => Err(Error::corruption("invalid legacy owner")),
    }
}

impl AdminRouterState {
    pub(super) async fn handle_admin_autorag(
        &self,
        is_get: bool,
        is_post: bool,
        path: &str,
        query: &str,
        body_bytes: &[u8],
        caller: &crate::shared::auth_gate::ConsoleHttpAuth,
    ) -> model::Result<serde_json::Value> {
        let autorag = &self.catalogs.autorag;
        match (is_get, is_post, path) {
            (false, true, "/console/api/admin/autorag/preflight") => to_val(autorag.preflight()?),
            (false, true, "/console/api/admin/autorag/rebind") => {
                let Rebind {
                    review,
                    credentials,
                    target_table,
                } = serde_json::from_slice(body_bytes).map_err(|_| {
                    Error::InvalidArgument("invalid Auto-RAG recovery request".into())
                })?;
                let record = &review.record;
                let id = &record.policy_id;
                validate_policy_id(id)?;
                let bucket = &record.source_bucket;
                let bucket_arn = Arn::s3_bucket(bucket).to_gamja_arn();
                let table = |name: &str| Arn::table("us-east-1", "root", name).to_gamja_arn();
                let mut checks = vec![
                    (
                        "storage:AutoRagManage",
                        format!("arn:gamja:storage:::autorag/{id}"),
                    ),
                    ("s3:ListBucket", bucket_arn.clone()),
                    (
                        "s3:GetObject",
                        Arn::s3_object(
                            bucket,
                            &format!("{}*", record.prefix_filter.trim_start_matches('/')),
                        )
                        .to_gamja_arn(),
                    ),
                    ("tables-console:Write", table(&record.target_table)),
                    ("tables-console:Write", table(&target_table)),
                    ("tables-console:Create", table(&target_table)),
                ];
                let binding = if is_bucket_auto_index_policy_id(id) {
                    checks.push(("s3:PutBucketAutoIndex", bucket_arn));
                    None
                } else {
                    let next = match &record.binding {
                        Some(old) => old.next_revision()?,
                        None => PolicyBinding::new(PolicyOwner::Staged(legacy_owner(
                            self.ops.provider().agent_pool().platform_tables(),
                            id,
                        )?))?,
                    };
                    if !matches!(&next.owner,PolicyOwner::User(owner)|PolicyOwner::Staged(owner) if owner==&caller.principal)
                    {
                        checks.push(("system:ConfigPut", "*".into()));
                    }
                    Some(next)
                };
                require_ordered(&self.authority, caller, checks, "Auto-RAG recovery denied")
                    .await
                    .map_err(|_| Error::Unauthorized)?;
                let source = authorize_reference(
                    &self.authority,
                    caller,
                    bucket.clone(),
                    credentials.as_ref(),
                )
                .await?;
                autorag.rebind(RecoveryWrite {
                    review,
                    source,
                    credentials,
                    target_table,
                    binding,
                })?;
                Ok(serde_json::json!({"rebound":true}))
            }
            (true, false, "/console/api/admin/autorag") => {
                let params = parse_query(query)?;
                let bucket = query_param(&params, "bucket");
                let policy_id = query_param(&params, "policy_id");
                let policies = autorag.list_statuses(bucket, policy_id)?;
                Ok(serde_json::json!({ "policies": policies }))
            }
            (true, false, "/console/api/admin/autorag/dlq") => {
                let params = parse_query(query)?;
                let policy_id = query_param(&params, "policy_id");
                let limit = parse_dlq_limit(&params)?;
                let after = query_param(&params, "after");
                to_val(autorag.list_dlq(policy_id, limit, after)?)
            }
            (true, false, p)
                if p.starts_with("/console/api/admin/autorag/") && p.ends_with("/dlq") =>
            {
                let policy_id = parse_dlq_get_policy_id(p, "/console/api/admin/autorag/")?;
                let params = parse_query(query)?;
                let limit = parse_dlq_limit(&params)?;
                let after = query_param(&params, "after");
                let page = autorag.list_dlq(Some(&policy_id), limit, after)?;
                Ok(serde_json::json!({
                    "policy_id": policy_id,
                    "entries": page.entries,
                    "next_cursor": page.next_cursor,
                }))
            }
            (true, false, p) if p.starts_with("/console/api/admin/autorag/") => {
                let policy_id = p.trim_start_matches("/console/api/admin/autorag/");
                validate_policy_id(policy_id)?;
                to_val(autorag.get_status(policy_id)?)
            }
            (
                false,
                true,
                "/console/api/admin/autorag"
                | "/console/api/admin/autorag/create"
                | "/console/api/admin/autorag/upsert",
            ) => {
                let req = parse_upsert_autorag_payload(body_bytes)?;
                to_val(
                    autorag
                        .authorized_upsert(
                            &self.authority,
                            caller,
                            &req,
                            autorag.current(&req.policy_id)?,
                        )
                        .await?,
                )
            }
            (false, true, p)
                if p.starts_with("/console/api/admin/autorag/") && p.ends_with("/delete") =>
            {
                let policy_id =
                    parse_delete_policy_id(p, "/console/api/admin/autorag/", body_bytes)?;
                autorag.delete_policy(autorag.get_status(&policy_id)?.policy)?;
                Ok(serde_json::json!({
                    "deleted": true,
                    "policy_id": policy_id,
                }))
            }
            (false, true, p)
                if p.starts_with("/console/api/admin/autorag/") && p.ends_with("/dlq/replay") =>
            {
                let policy_id = parse_dlq_replay_policy_id(p, "/console/api/admin/autorag/")?;
                let body: ReplayAutoRagDlqBody = parse_optional_json(body_bytes)?;
                to_val(autorag.replay_dlq(
                    autorag.get_status(&policy_id)?.policy,
                    body.entry_id.as_deref(),
                )?)
            }
            _ => Err(Error::NotFound),
        }
    }
}
