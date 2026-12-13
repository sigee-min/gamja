//! SCIM token and user-status administration routes (`/auth/scim/*`).
//!
//! Compiled only with the off-by-default `scim-admin` feature so binaries that must not
//! expose SCIM administration (for example `gamja-console-user`) link zero bytes of it.

use super::AuthRouteContext;
use crate::{
    Authority,
    http::wire::{body_json, json, text},
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use model::{Error, Result};
use serde::Deserialize;

/// `POST` issues a SCIM bearer token.
pub const SCIM_TOKENS_PATH: &str = "/auth/scim/tokens";
/// `POST` revokes a SCIM bearer token.
pub const SCIM_TOKENS_REVOKE_PATH: &str = "/auth/scim/tokens/revoke";
/// `POST` toggles a SCIM-provisioned user's active status.
pub const SCIM_USERS_STATUS_PATH: &str = "/auth/scim/users/status";

impl Authority {
    pub(super) async fn handle_scim_route<B>(
        &self,
        request: Request<B>,
        ctx: &AuthRouteContext<'_>,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        match (ctx.method.as_str(), ctx.path) {
            ("POST", SCIM_TOKENS_PATH) => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct CreateToken {
                    name: String,
                    replace_id: Option<String>,
                }
                let input: CreateToken = body_json(request).await?;
                json(
                    &self
                        .issue_or_rotate_scim_token(
                            ctx.cookie,
                            ctx.csrf,
                            &input.name,
                            input.replace_id.as_deref(),
                        )
                        .await?,
                )
            }
            ("POST", SCIM_TOKENS_REVOKE_PATH) => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct RevokeToken {
                    id: String,
                }
                let input: RevokeToken = body_json(request).await?;
                self.revoke_scim_token(ctx.cookie, ctx.csrf, &input.id)
                    .await?;
                Ok(text(204, ""))
            }
            ("POST", SCIM_USERS_STATUS_PATH) => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct UserStatus {
                    id: String,
                    active: bool,
                }
                let input: UserStatus = body_json(request).await?;
                self.set_scim_user_active(ctx.cookie, ctx.csrf, &input.id, input.active)
                    .await?;
                Ok(text(204, ""))
            }
            _ => Err(Error::NotFound),
        }
    }
}
