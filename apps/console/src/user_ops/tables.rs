//! IAM-scoped User Table operations and ownership persistence.

use super::{ApiResult, UserOpsService};
use crate::{
    router::user::UserHttpAuth,
    shared::proxy_transport::ProxyTransport,
    user_tables_ops::{
        CreateUserTableRequest, DeleteUserTableItemRequest, PutUserTableItemRequest,
        TableItemsQueryRequest, TableItemsResponse, UpdateUserTableItemRequest, UserTablesResponse,
        create_user_table, delete_table_item, delete_user_table, list_all_tables, put_table_item,
        query_table_items, resolve_table_branch_context, table_arn, table_iam_action,
        update_table_item,
    },
};
use contracts::branch::AsOfPoint;
use model::{Error, Result};
use serde_json::Value;
#[cfg(test)]
use std::collections::BTreeMap;
use transport::{AgentPool, ControllerClient};

impl UserOpsService {
    pub(crate) async fn run_table_blocking<T, F>(&self, label: &'static str, task: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&AgentPool, Option<&ControllerClient>) -> Result<T> + Send + 'static,
    {
        let pool = self.pool.clone();
        let ctrl = self.controller.clone();
        ProxyTransport::run_blocking(label, move || task(&pool, ctrl.as_ref())).await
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
        let ctrl = self.controller.clone();
        let view = tokio::task::spawn_blocking(move || create_user_table(ctrl.as_ref(), req))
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

    pub async fn query_table_items(
        &self,
        auth: &UserHttpAuth,
        table_name: &str,
        req: TableItemsQueryRequest,
    ) -> ApiResult<(contracts::table::TableSchema, TableItemsResponse)> {
        self.authorize_table(auth, table_name, "query").await?;
        let _ = resolve_table_branch_context(req.branch_name.as_deref(), req.as_of_ms, false)?;
        if let Some(ts) = req.as_of_ms {
            let _ = self
                .catalogs
                .branches
                .resolve_as_of(AsOfPoint::TimestampMs(ts))?;
        }
        let name = table_name.to_owned();
        Ok(self
            .run_table_blocking("table query failed", move |pool, ctrl| {
                query_table_items(pool, ctrl, &name, req)
            })
            .await?)
    }

    pub async fn put_table_item(
        &self,
        auth: &UserHttpAuth,
        table_name: &str,
        req: PutUserTableItemRequest,
    ) -> ApiResult<Value> {
        self.authorize_table(auth, table_name, "put").await?;
        let _ = resolve_table_branch_context(req.branch_name.as_deref(), req.as_of_ms, true)?;
        let name = table_name.to_owned();
        Ok(self
            .run_table_blocking("table put failed", move |pool, ctrl| {
                put_table_item(pool, ctrl, &name, req)
            })
            .await?)
    }

    pub async fn update_table_item(
        &self,
        auth: &UserHttpAuth,
        table_name: &str,
        req: UpdateUserTableItemRequest,
    ) -> ApiResult<Value> {
        self.authorize_table(auth, table_name, "update").await?;
        let _ = resolve_table_branch_context(req.branch_name.as_deref(), req.as_of_ms, true)?;
        let name = table_name.to_owned();
        Ok(self
            .run_table_blocking("table update failed", move |pool, ctrl| {
                update_table_item(pool, ctrl, &name, req)
            })
            .await?)
    }

    pub async fn delete_table_item(
        &self,
        auth: &UserHttpAuth,
        table_name: &str,
        req: DeleteUserTableItemRequest,
    ) -> ApiResult<Value> {
        self.authorize_table(auth, table_name, "delete_item")
            .await?;
        let _ = resolve_table_branch_context(req.branch_name.as_deref(), req.as_of_ms, true)?;
        let name = table_name.to_owned();
        Ok(self
            .run_table_blocking("table delete failed", move |pool, ctrl| {
                delete_table_item(pool, ctrl, &name, req)
            })
            .await?)
    }

    #[cfg(test)]
    pub(crate) fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        self.catalogs.owners.load_table_owners()
    }

    pub(crate) fn save_table_owner(&self, table: &str, owner: &str) -> Result<()> {
        self.catalogs.owners.save_table_owner(table, owner)
    }

    pub(crate) fn remove_table_owner(&self, table: &str) -> Result<()> {
        self.catalogs.owners.remove_table_owner(table)
    }
}
