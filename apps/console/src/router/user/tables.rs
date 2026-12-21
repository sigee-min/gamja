#![forbid(unsafe_code)]
//! User Space Table CRUD, item mutation, and hybrid/multi-vector search route handlers.

use super::{UserHttpAuth, UserRouteCtx};
use crate::{
    router::{
        UserRouterState,
        codec::{parse_json, run_blocking, to_val, validate_segment_id},
    },
    table_view::{
        HybridSearchReq, MultiVecSearchReq, execute_hybrid_search, execute_multivec_search,
    },
    user_ops::ApiResult,
    user_tables_ops::{
        DeleteUserTableItemRequest, PutUserTableItemRequest, TableItemsQueryRequest,
        UpdateUserTableItemRequest,
    },
};
use model::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::router) enum TableAction {
    List,
    Create,
    ItemsQuery,
    ItemsPut,
    ItemsUpdate,
    ItemsDelete,
    Delete,
    HybridSearch,
    MultiVecSearch,
}

impl TableAction {
    pub(super) const fn allows_branch(self) -> bool {
        matches!(
            self,
            Self::ItemsQuery | Self::ItemsPut | Self::ItemsUpdate | Self::ItemsDelete
        )
    }
}

fn browser_kind(query: &str) -> Option<bool> {
    match query {
        "browser=table" => Some(false),
        "browser=vector" => Some(true),
        _ => None,
    }
}

fn merge_branch_selector(header: Option<&str>, body: Option<String>) -> Result<Option<String>> {
    let body_trimmed = body.as_deref().map(str::trim).filter(|s| !s.is_empty());
    match (header, body_trimmed) {
        (Some(h), Some(b)) if h != b => Err(Error::InvalidArgument(
            "conflicting x-gamja-branch header and branch_name field".into(),
        )),
        (Some(h), _) | (None, Some(h)) => {
            Ok((h != contracts::branch::MAIN_BRANCH).then(|| h.to_owned()))
        }
        (None, None) => Ok(None),
    }
}

fn merge_as_of_selector(header: Option<u64>, body: Option<u64>) -> Result<Option<u64>> {
    match (header, body) {
        (Some(h), Some(b)) if h != b => Err(Error::InvalidArgument(
            "conflicting x-gamja-as-of header and as_of_ms field".into(),
        )),
        (Some(h), _) => Ok(Some(h)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

impl UserRouterState {
    async fn resolve_item_branch(
        &self,
        ctx: UserRouteCtx<'_>,
        body: Option<String>,
    ) -> ApiResult<Option<String>> {
        let branch = merge_branch_selector(ctx.branch_hdr, body)?;
        self.user_ops
            .validate_user_branch_selector(ctx.auth, branch.as_deref())
            .await?;
        Ok(branch)
    }

    pub(super) async fn dispatch_user_tables(
        &self,
        ctx: UserRouteCtx<'_>,
        action: TableAction,
        seg: Option<&str>,
    ) -> ApiResult<serde_json::Value> {
        use TableAction::*;
        let (auth, body_bytes) = (ctx.auth, ctx.body_bytes);
        let allows_branch = action.allows_branch();
        let name = if matches!(action, List | Create) {
            ""
        } else {
            seg.ok_or(Error::NotFound)?
        };
        if !matches!(action, List | Create) {
            validate_segment_id(name)?;
        }
        if !allows_branch {
            ctx.reject_unsupported_branch()?;
        }
        match action {
            List => {
                if let Some(vector) = browser_kind(ctx.query) {
                    return self
                        .user_ops
                        .browse_tables(
                            auth,
                            None,
                            vector,
                            None,
                            crate::user::browser::Request::Containers,
                        )
                        .await;
                }
                Ok(to_val(self.user_ops.list_tables(auth).await?)?)
            }
            Create => {
                self.user_ops
                    .create_table(auth, parse_json(body_bytes)?)
                    .await
            }
            ItemsQuery => {
                if let Some(vector) = browser_kind(ctx.query) {
                    if ctx.as_of_hdr.is_some() {
                        ctx.reject_unsupported_branch()?;
                    }
                    return self
                        .user_ops
                        .browse_tables(
                            auth,
                            Some(name),
                            vector,
                            ctx.branch_hdr
                                .filter(|s| *s != contracts::branch::MAIN_BRANCH),
                            parse_json(body_bytes)?,
                        )
                        .await;
                }
                let mut req: TableItemsQueryRequest = parse_json(body_bytes)?;
                req.branch_name = merge_branch_selector(ctx.branch_hdr, req.branch_name)?;
                req.as_of_ms = merge_as_of_selector(ctx.as_of_hdr, req.as_of_ms)?;
                self.user_ops
                    .validate_user_branch_selector(auth, req.branch_name.as_deref())
                    .await?;
                Ok(to_val(
                    self.user_ops.query_table_items(auth, name, req).await?.1,
                )?)
            }
            ItemsPut => {
                ctx.reject_as_of_mutation()?;
                let mut req: PutUserTableItemRequest = parse_json(body_bytes)?;
                req.branch_name = self.resolve_item_branch(ctx, req.branch_name).await?;
                self.user_ops.put_table_item(auth, name, req).await
            }
            ItemsUpdate => {
                ctx.reject_as_of_mutation()?;
                let mut req: UpdateUserTableItemRequest = parse_json(body_bytes)?;
                req.branch_name = self.resolve_item_branch(ctx, req.branch_name).await?;
                self.user_ops.update_table_item(auth, name, req).await
            }
            ItemsDelete => {
                ctx.reject_as_of_mutation()?;
                let mut req: DeleteUserTableItemRequest = parse_json(body_bytes)?;
                req.branch_name = self.resolve_item_branch(ctx, req.branch_name).await?;
                self.user_ops.delete_table_item(auth, name, req).await
            }
            Delete => self.user_ops.delete_table(auth, name).await,
            HybridSearch => {
                self.run_authorized_table_search::<HybridSearchReq, _, _>(
                    auth,
                    name,
                    body_bytes,
                    execute_hybrid_search,
                )
                .await
            }
            MultiVecSearch => {
                self.run_authorized_table_search::<MultiVecSearchReq, _, _>(
                    auth,
                    name,
                    body_bytes,
                    execute_multivec_search,
                )
                .await
            }
        }
    }

    async fn run_authorized_table_search<Req, Resp, F>(
        &self,
        auth: &UserHttpAuth,
        table_name: &str,
        body_bytes: &[u8],
        execute: F,
    ) -> ApiResult<serde_json::Value>
    where
        Req: serde::de::DeserializeOwned + Send + 'static,
        Resp: serde::Serialize + Send + 'static,
        F: FnOnce(
                &transport::AgentPool,
                Option<&transport::ControllerClient>,
                &str,
                Req,
            ) -> Result<Resp>
            + Send
            + 'static,
    {
        self.user_ops
            .authorize_table(auth, table_name, "query")
            .await?;
        let pool = self.user_ops.pool.clone();
        let controller = self.user_ops.controller.clone();
        let table = table_name.to_owned();
        let req: Req = parse_json(body_bytes)?;
        let resp = run_blocking(move || execute(&pool, controller.as_ref(), &table, req)).await?;
        Ok(to_val(resp)?)
    }
}
