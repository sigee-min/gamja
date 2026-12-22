//! IAM-scoped User Table operations and ownership persistence.

use super::{ApiResult, UserOpsService};
use crate::{
    router::user::UserHttpAuth,
    shared::run_blocking,
    user_tables_ops::{
        CreateUserTableRequest, DeleteUserTableItemRequest, PutUserTableItemRequest,
        TableItemsQueryRequest, TableItemsResponse, UpdateUserTableItemRequest, UserTablesResponse,
        create_user_table, delete_table_item, delete_user_table, list_all_tables, put_table_item,
        query_table_items, resolve_table_branch_context, table_arn, table_iam_action,
        update_table_item,
    },
};
use contracts::{branch::AsOfPoint, table::TableBranchContext};
use model::{Error, Result};
use serde_json::Value;
use transport::{AgentPool, ControllerClient};

fn merge<T: PartialEq>(h: Option<T>, b: Option<T>, what: &str) -> Result<Option<T>> {
    match (h, b) {
        (Some(h), Some(b)) if h != b => {
            Err(Error::InvalidArgument(format!("conflicting {what}").into()))
        }
        (Some(v), _) | (None, Some(v)) => Ok(Some(v)),
        (None, None) => Ok(None),
    }
}

impl UserOpsService {
    pub(crate) async fn run_table_blocking<T, F>(&self, label: &'static str, task: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&AgentPool, Option<&ControllerClient>) -> Result<T> + Send + 'static,
    {
        let pool = self.pool.clone();
        let ctrl = self.controller.clone();
        run_blocking(label, move || task(&pool, ctrl.as_ref())).await
    }

    pub async fn list_tables(&self, auth: &UserHttpAuth) -> ApiResult<UserTablesResponse> {
        let has_controller = self.controller.is_some();
        let mut tables = self
            .run_table_blocking("list tables failed", |pool, ctrl| {
                Ok(list_all_tables(pool, ctrl))
            })
            .await?;
        let mut checks: Vec<(String, String)> = tables
            .iter()
            .map(|t| ("tables-console:Describe".to_owned(), table_arn(&t.name)))
            .collect();
        let probe_name = auth
            .authz_principal
            .as_ref()
            .and_then(|p| p.tags().get("tenant_id"))
            .map_or_else(|| "*".to_owned(), |t| table_arn(&format!("{t}_probe")));
        checks.push(("tables-console:Create".to_owned(), "*".to_owned()));
        checks.push(("tables-console:Create".to_owned(), probe_name));
        let allowed = self.authorize_authz_batch(auth, &checks).await?;
        let create_probe_ok = allowed.get(tables.len()).copied().unwrap_or(false)
            || allowed.get(tables.len() + 1).copied().unwrap_or(false);
        let mut allowed_iter = allowed.into_iter();
        tables.retain(|_| allowed_iter.next().unwrap_or(false));
        Ok(UserTablesResponse {
            tables,
            can_create: has_controller && create_probe_ok,
        })
    }

    pub async fn create_table(
        &self,
        auth: &UserHttpAuth,
        req: CreateUserTableRequest,
    ) -> ApiResult<Value> {
        self.authorize_table(auth, &req.name, "create").await?;
        let table_name = req.name.clone();
        let namespace =
            crate::shared::auth_gate::resolve_caller_namespace(&self.authority, auth).await?;
        let ctrl = self.controller.clone();
        let view =
            tokio::task::spawn_blocking(move || create_user_table(ctrl.as_ref(), req, &namespace))
                .await
                .map_err(|_| Error::ResourceExhausted("create table failed".into()))??;
        self.save_table_owner(&table_name, &auth.principal)?;
        Ok(serde_json::to_value(view).map_err(Error::backend)?)
    }

    pub async fn authorize_table(
        &self,
        auth: &UserHttpAuth,
        table_name: &str,
        action: &str,
    ) -> ApiResult<()> {
        if contracts::table::is_platform_table_name(table_name) {
            return Err(Error::Unauthorized.into());
        }
        let iam_action = table_iam_action(action);
        self.require_authz(
            auth,
            iam_action,
            &table_arn(table_name),
            "table access denied by IAM policy",
        )
        .await
    }

    pub async fn delete_table(&self, auth: &UserHttpAuth, table_name: &str) -> ApiResult<Value> {
        self.authorize_table(auth, table_name, "delete").await?;
        let ctrl = self.controller.clone();
        let name = table_name.to_owned();
        tokio::task::spawn_blocking(move || delete_user_table(ctrl.as_ref(), &name))
            .await
            .map_err(|_| Error::ResourceExhausted("delete table failed".into()))??;
        self.remove_table_owner(table_name)?;
        Ok(serde_json::json!({ "deleted": true, "table_name": table_name }))
    }

    async fn item_ctx(
        &self,
        auth: &UserHttpAuth,
        table: &str,
        act: &'static str,
        h: (Option<&str>, Option<u64>),
        b: (Option<&str>, Option<u64>),
    ) -> ApiResult<Option<TableBranchContext>> {
        let w = act != "query";
        self.authorize_table(auth, table, act).await?;
        let bb = b.0.map(str::trim).filter(|s| !s.is_empty());
        let br = merge(h.0, bb, "x-gamja-branch header and branch_name field")?
            .filter(|s| *s != contracts::branch::MAIN_BRANCH);
        let ts = if w {
            b.1
        } else {
            merge(h.1, b.1, "x-gamja-as-of header and as_of_ms field")?
        };
        if br.is_some() && br != h.0 {
            self.validate_user_branch_selector(auth, br).await?;
        }
        let ctx = resolve_table_branch_context(br, ts, w)?;
        if let Some(t) = ctx.as_ref().and_then(|c| c.as_of_ms) {
            self.catalogs
                .branches
                .resolve_as_of(AsOfPoint::TimestampMs(t))?;
        }
        Ok(ctx)
    }

    pub async fn query_table_items(
        &self,
        auth: &UserHttpAuth,
        table: &str,
        r: TableItemsQueryRequest,
    ) -> ApiResult<(contracts::table::TableSchema, TableItemsResponse)> {
        let h = (r.branch_name.as_deref(), r.as_of_ms);
        let ctx = self.item_ctx(auth, table, "query", h, (None, None)).await?;
        let n = table.to_owned();
        Ok(self
            .run_table_blocking("table query failed", move |p, c| {
                query_table_items(p, c, &n, r, ctx.as_ref())
            })
            .await?)
    }

    pub(crate) async fn dispatch_table_item(
        &self,
        auth: &UserHttpAuth,
        table: &str,
        act: &'static str,
        body: &[u8],
        h: (Option<&str>, Option<u64>),
    ) -> ApiResult<Value> {
        macro_rules! go {
            ($t:ty, $l:literal, $f:expr) => {{
                let r: $t = crate::shared::http::parse_json(body)?;
                let b = (r.branch_name.as_deref(), r.as_of_ms);
                let ctx = self.item_ctx(auth, table, act, h, b).await?;
                let n = table.to_owned();
                Ok(self
                    .run_table_blocking($l, move |p, c| $f(p, c, &n, r, ctx.as_ref()))
                    .await?)
            }};
        }
        match act {
            "query" => go!(
                TableItemsQueryRequest,
                "table query failed",
                |p, c, n, r, x| {
                    serde_json::to_value(query_table_items(p, c, n, r, x)?.1)
                        .map_err(Error::backend)
                }
            ),
            "put" => go!(PutUserTableItemRequest, "table put failed", put_table_item),
            "update" => go!(
                UpdateUserTableItemRequest,
                "table update failed",
                update_table_item
            ),
            "delete_item" => go!(
                DeleteUserTableItemRequest,
                "table delete failed",
                delete_table_item
            ),
            _ => Err(Error::InvalidArgument("unknown table item action".into()).into()),
        }
    }

    pub(crate) fn save_table_owner(&self, table: &str, owner: &str) -> Result<()> {
        self.catalogs.owners.save_table_owner(table, owner)
    }

    pub(crate) fn remove_table_owner(&self, table: &str) -> Result<()> {
        self.catalogs.owners.remove_table_owner(table)
    }
}
