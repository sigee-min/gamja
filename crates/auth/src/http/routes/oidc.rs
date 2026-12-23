//! OIDC and SAML interactive login routes.

use super::AuthRouteContext;
use crate::{
    Authority,
    http::{
        RETRY_AFTER_SECS,
        wire::{body, field, form, json, set_cookie, text, text_plain_response},
    },
    session::FLOW_TTL_SECS,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use model::{Error, Result};

impl Authority {
    pub(super) async fn handle_saml_route<B>(
        &self,
        request: Request<B>,
        ctx: &AuthRouteContext<'_>,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        match (ctx.method.as_str(), ctx.path) {
            ("GET", "/auth/saml/metadata") => {
                let xml = self.saml_metadata()?;
                let mut response = text(200, &xml);
                response.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/samlmetadata+xml; charset=utf-8"),
                );
                Ok(response)
            }
            ("GET", "/auth/saml/start") => {
                let start = self.saml_start().await?;
                let secure = self.config.network.public_origin.scheme() == "https";
                self.redirect_with_pending_cookie(
                    &start,
                    "gamja_saml_pending",
                    if secure { "None" } else { "Lax" },
                )
            }
            ("POST", "/auth/saml/acs") => {
                let raw = body(request).await?;
                let fields = form(&raw)?;
                let saml_resp = field(&fields, "SAMLResponse")?;
                let relay_state = fields.get("RelayState").map(String::as_str);
                let session = self
                    .saml_acs(saml_resp, relay_state, ctx.saml_pending)
                    .await?;
                let secure = self.config.network.public_origin.scheme() == "https";
                self.complete_external_login_response(
                    &session,
                    ctx.console_navigation,
                    "gamja_saml_pending",
                    if secure { "None" } else { "Lax" },
                )
            }
            _ => Err(Error::NotFound),
        }
    }

    pub(super) async fn handle_oidc_route(
        &self,
        ctx: &AuthRouteContext<'_>,
    ) -> Result<Response<Full<Bytes>>> {
        match (ctx.method.as_str(), ctx.path) {
            ("GET", "/auth/oidc/start") => {
                let start = self.oidc_start().await?;
                self.redirect_with_pending_cookie(&start, "gamja_oidc_pending", "Lax")
            }
            ("GET", "/auth/oidc/callback") => {
                let fields = form(ctx.query.as_bytes())?;
                let session = self
                    .oidc_callback(
                        field(&fields, "state")?,
                        field(&fields, "code")?,
                        ctx.pending,
                    )
                    .await?;
                self.complete_external_login_response(
                    &session,
                    ctx.console_navigation,
                    "gamja_oidc_pending",
                    "Lax",
                )
            }
            _ => Err(Error::NotFound),
        }
    }

    fn redirect_with_pending_cookie(
        &self,
        start: &crate::LoginStart,
        cookie_name: &str,
        samesite: &str,
    ) -> Result<Response<Full<Bytes>>> {
        let mut response = text(302, "");
        response.headers_mut().insert(
            http::header::LOCATION,
            start
                .authorization_url
                .parse()
                .map_err(|_| Error::Unauthorized)?,
        );
        set_cookie(
            &mut response,
            cookie_name,
            &start.pending_cookie,
            samesite,
            self.config.network.public_origin.scheme() == "https",
            FLOW_TTL_SECS,
        )?;
        Ok(response)
    }

    fn complete_external_login_response(
        &self,
        session: &crate::ConsoleSession,
        console_navigation: bool,
        pending_cookie_name: &str,
        pending_samesite: &str,
    ) -> Result<Response<Full<Bytes>>> {
        let mut response = if console_navigation {
            let mut response = text(303, "");
            response.headers_mut().insert(
                http::header::LOCATION,
                http::HeaderValue::from_static("/console/"),
            );
            response
        } else {
            json(session)?
        };
        let secure = self.config.network.public_origin.scheme() == "https";
        set_cookie(
            &mut response,
            contracts::headers::CONSOLE_SESSION_COOKIE,
            &session.cookie,
            "Strict",
            secure,
            self.config.limits.session_ttl.as_secs(),
        )?;
        set_cookie(
            &mut response,
            pending_cookie_name,
            "",
            pending_samesite,
            secure,
            0,
        )?;
        Ok(response)
    }
}

/// Overload at any step of a sign-in reads the same to the person and says when to try again.
pub(super) fn or_busy(reply: Result<Response<Full<Bytes>>>) -> Result<Response<Full<Bytes>>> {
    if !matches!(reply, Err(Error::ResourceExhausted(_))) {
        return reply;
    }
    let mut busy = text_plain_response(
        429,
        "too many sign-in attempts; wait a moment and try again",
    );
    busy.headers_mut()
        .insert(http::header::RETRY_AFTER, RETRY_AFTER_SECS.into());
    Ok(busy)
}
