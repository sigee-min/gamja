//! Route-domain dispatcher for OIDC/SAML, SCIM, authz, and session endpoints.

mod oidc;
#[cfg(feature = "scim-admin")]
pub mod scim_admin;
mod session;

use crate::Authority;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use model::{Error, Result};
use std::net::IpAddr;

pub(super) struct AuthRouteContext<'a> {
    pub(super) peer: IpAddr,
    pub(super) method: &'a http::Method,
    pub(super) path: &'a str,
    pub(super) query: &'a str,
    pub(super) cookie: &'a str,
    pub(super) pending: &'a str,
    pub(super) saml_pending: &'a str,
    pub(super) csrf: &'a str,
    pub(super) console_navigation: bool,
}

impl Authority {
    pub(super) async fn handle_auth_route<B>(
        &self,
        request: Request<B>,
        ctx: AuthRouteContext<'_>,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        match (ctx.method.as_str(), ctx.path) {
            #[cfg(feature = "scim-admin")]
            ("POST", scim_admin::SCIM_TOKENS_PATH)
            | ("POST", scim_admin::SCIM_TOKENS_REVOKE_PATH)
            | ("POST", scim_admin::SCIM_USERS_STATUS_PATH) => {
                self.handle_scim_route(request, &ctx).await
            }
            ("GET", "/auth/saml/metadata")
            | ("GET", "/auth/saml/start")
            | ("POST", "/auth/saml/acs") => {
                oidc::or_busy(self.handle_saml_route(request, &ctx).await)
            }
            ("GET", "/auth/oidc/start") | ("GET", "/auth/oidc/callback") => {
                oidc::or_busy(self.handle_oidc_route(&ctx).await)
            }
            ("GET", "/auth/status")
            | ("GET", "/auth/session")
            | ("POST", "/auth/local/login")
            | ("POST", "/auth/logout")
            | ("POST", "/auth/admin/disable")
            | ("POST", "/auth/revoke") => self.handle_session_route(request, &ctx).await,
            ("GET", "/auth/v1/denials") => self.handle_list_denials(ctx.query, ctx.cookie).await,
            ("GET", p) if p.starts_with("/auth/v1/denials/") => {
                let request_id = p.strip_prefix("/auth/v1/denials/").unwrap_or("");
                self.handle_get_denial(request_id, ctx.cookie).await
            }
            (_, p) if p.starts_with("/auth/v1/authz/") => {
                Box::pin(self.handle_authz_route(
                    ctx.method, ctx.path, ctx.query, ctx.cookie, ctx.csrf, request,
                ))
                .await
            }
            _ => Err(Error::NotFound),
        }
    }
}
