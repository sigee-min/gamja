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

impl UserRouterState {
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
            ItemsQuery | ItemsPut | ItemsUpdate | ItemsDelete => {
                if action == ItemsQuery
                    && let Some(vector) = browser_kind(ctx.query)
                {
                    if ctx.as_of_hdr.is_some() {
                        ctx.reject_unsupported_branch()?;
                    }
                    let b = ctx
                        .branch_hdr
                        .filter(|s| *s != contracts::branch::MAIN_BRANCH);
                    return self
                        .user_ops
                        .browse_tables(auth, Some(name), vector, b, parse_json(body_bytes)?)
                        .await;
                }
                let (verb, as_of) = if action == ItemsQuery {
                    ("query", ctx.as_of_hdr)
                } else {
                    ctx.reject_as_of_mutation()?;
                    let v = match action {
                        ItemsPut => "put",
                        ItemsUpdate => "update",
                        _ => "delete_item",
                    };
                    (v, None)
                };
                self.user_ops
                    .dispatch_table_item(auth, name, verb, body_bytes, (ctx.branch_hdr, as_of))
                    .await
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
