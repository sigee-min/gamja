//! Console-only HTTP handlers relocated out of `crates/auth`: shared static console asset
//! serving (`assets`) plus the User Portal (`user` feature) shell and `/console/api/user/*`
//! storage, containers, uploads, registry, usage, and catalog routes.

pub mod assets;
#[cfg(feature = "user")]
mod catalog;
#[cfg(feature = "user")]
mod containers;
#[cfg(feature = "user")]
mod registry;
#[cfg(feature = "user")]
mod storage;
#[cfg(all(test, feature = "user"))]
pub(crate) use storage::tests::{idp_config, oidc_trust, start_oidc_idp, upsert_role};
#[cfg(feature = "user")]
mod usage;

pub use assets::{ConsoleAsset, ConsoleUi};

/// User Portal shell mount point served by `gamja-console-user`.
#[cfg(feature = "user")]
pub(crate) const USER_PORTAL_ROOT: &str = "/console/user/";

#[cfg(feature = "user")]
use crate::user_storage::{Catalog, registry::Registry, uploads::Uploads};
#[cfg(feature = "user")]
use auth::{
    Authority,
    http::{
        HttpReply, boxed_reply, front_door,
        front_door::FrontDoorTransport,
        gateway_denial,
        wire::{body_json, catalog_json, field, form, json, request_cookie, text},
    },
    user::storage::Storage,
};
#[cfg(feature = "user")]
use bytes::Bytes;
#[cfg(feature = "user")]
use http::{Request, Response};
#[cfg(feature = "user")]
use http_body_util::{BodyExt, Full};
#[cfg(feature = "user")]
use hyper::body::Incoming;
#[cfg(feature = "user")]
use model::{Error, Result};
#[cfg(feature = "user")]
use serde::Deserialize;
#[cfg(feature = "user")]
use std::{sync::Arc, time::Duration};

#[cfg(feature = "user")]
/// User Portal HTTP handler state owning the user shell assets and storage/catalog/upload/registry ports.
pub struct ConsoleHttpHandler {
    pub authority: Arc<Authority>,
    pub containers: Option<Arc<dyn contracts::containers::Directory>>,
    pub user_catalog: Option<Arc<dyn Catalog>>,
    pub user_objects: Option<Arc<dyn Storage>>,
    pub user_files: Option<Arc<dyn Storage>>,
    pub user_usage: Option<Arc<dyn contracts::usage::StorageUsageProvider>>,
    pub uploads: Option<Arc<dyn Uploads>>,
    pub user_registry: Option<Arc<dyn Registry>>,
    pub registry_region: String,
}

#[cfg(feature = "user")]
impl ConsoleHttpHandler {
    /// Return `true` when `path` belongs to Console static assets or relocated `/console/api/*` handlers.
    pub fn handles_path(path: &str) -> bool {
        path == "/"
            || path == "/console"
            || path == "/console/"
            || path.starts_with("/console/assets/")
            || (path.starts_with("/console/")
                && path != "/console/api"
                && !path.starts_with("/console/api/"))
            || path == "/console/api/user/containers"
            || path == "/console/api/user/usage"
            || path == "/console/api/user/catalog"
            || path == "/console/api/user/uploads/command"
            || path == "/console/api/user/uploads/part"
            || path.starts_with("/console/api/user/registry/")
            || path.starts_with("/console/api/user/files/")
            || path.starts_with("/console/api/user/objects/")
    }

    fn request_timeout(path: &str) -> Duration {
        if path.ends_with("/upload")
            || path.ends_with("/command")
            || path.starts_with("/console/api/user/uploads/")
        {
            Duration::from_secs(600)
        } else {
            Duration::from_secs(10)
        }
    }

    /// Dispatch a streaming Console HTTP request with bounded concurrency, deadline, Origin, and IAM checks.
    /// `transport` is the client transport resolved by `gateway_kit::http::forwarded`.
    pub async fn handle_http_request(
        &self,
        request: Request<Incoming>,
        transport: FrontDoorTransport,
    ) -> HttpReply {
        let timeout = Self::request_timeout(request.uri().path());
        tokio::time::timeout(timeout, self.handle(request, transport))
            .await
            .unwrap_or_else(|_| boxed_reply(text(503, "request deadline exceeded")))
    }

    async fn handle(&self, request: Request<Incoming>, transport: FrontDoorTransport) -> HttpReply {
        if matches!(request.method(), &http::Method::GET | &http::Method::HEAD)
            && matches!(
                request.uri().path(),
                "/console/api/user/files/download" | "/console/api/user/objects/download"
            )
        {
            return self.handle_file_download(request, transport).await;
        }
        boxed_reply(self.handle_buffered(request, transport).await)
    }

    async fn handle_buffered<B>(
        &self,
        request: Request<B>,
        transport: FrontDoorTransport,
    ) -> Response<Full<Bytes>>
    where
        B: BodyExt<Data = Bytes> + Send + Sync + Unpin + 'static,
        B::Error: std::error::Error + Send + Sync + 'static,
    {
        let Ok(_permit) = self.authority.try_acquire_http_slot() else {
            return text(503, "busy");
        };
        if transport.require_https_or_loopback(true).is_err() {
            return text(403, "untrusted transport");
        }
        match self.route(request).await {
            Ok(response) => response,
            Err(error) => {
                let (status, message) = gateway_denial(&error);
                text(status, message)
            }
        }
    }

    async fn route<B>(&self, request: Request<B>) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes> + Send + Sync + Unpin + 'static,
        B::Error: std::error::Error + Send + Sync + 'static,
    {
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let query = request.uri().query().unwrap_or("").to_owned();
        validate_console_route_request(&method, &path, &query, &request, &self.authority)?;

        let cookie = request_cookie(&request, contracts::headers::CONSOLE_SESSION_COOKIE)
            .unwrap_or_default();
        let csrf = front_door::single_header(request.headers(), "x-csrf-token")
            .unwrap_or("")
            .to_owned();

        match (method.clone(), path.as_str()) {
            (http::Method::POST, "/console/api/user/containers") => {
                self.containers_response(request, &cookie, &csrf).await
            }
            (_, p) if p.starts_with("/console/api/user/registry/") => {
                if method != http::Method::POST {
                    return Err(Error::NotFound);
                }
                self.registry_response(request, &cookie, &csrf).await
            }
            (
                http::Method::POST,
                "/console/api/user/uploads/command" | "/console/api/user/uploads/part",
            ) => self.upload_response(request, &cookie, &csrf).await,
            (_, p)
                if p.starts_with("/console/api/user/files/")
                    || p.starts_with("/console/api/user/objects/") =>
            {
                self.file_response(request, &cookie, &csrf, &path).await
            }
            (http::Method::GET, "/console/api/user/usage") => self.user_usage(&cookie).await,
            (http::Method::GET | http::Method::POST, "/console/api/user/catalog") => {
                self.user_catalog(request, &cookie, &csrf, &query).await
            }
            _ => assets::console_static_response(
                USER_PORTAL_ROOT,
                dashboard::assets::get_user_asset,
                &method,
                &path,
            )?
            .ok_or(Error::NotFound),
        }
    }
}

#[cfg(feature = "user")]
fn validate_console_route_request<B>(
    method: &http::Method,
    path: &str,
    query: &str,
    request: &Request<B>,
    authority: &Authority,
) -> Result<()> {
    let max_query = if path == "/console/api/user/catalog"
        || path.starts_with("/console/api/user/files/")
        || path.starts_with("/console/api/user/objects/")
    {
        14 * 1024
    } else {
        8192
    };
    if query.len() > max_query {
        return Err(Error::InvalidArgument("query too long".into()));
    }
    if *method == http::Method::POST && path.starts_with("/console/api/") {
        let origin_guard = front_door::CsrfOriginGuard::new(
            &authority.public_origin().origin().ascii_serialization(),
        )?;
        origin_guard.verify_origin(request.headers())?;
    }
    Ok(())
}
