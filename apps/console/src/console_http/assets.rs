//! Console UI trait, per-binary static dashboard asset serving, and the admin
//! `/console/api/operations` handler.

use auth::http::wire::{checked_security_headers, text};
#[cfg(feature = "admin")]
use auth::{
    Authority,
    http::wire::{body, json_no_store_response},
};
use bytes::Bytes;
use contracts::console::ConsoleAsset;
#[cfg(feature = "admin")]
use contracts::console::ConsoleUi;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode,
    header::{
        ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ETAG,
        IF_NONE_MATCH, LOCATION, VARY,
    },
};
#[cfg(feature = "admin")]
use http_body_util::BodyExt;
use http_body_util::Full;
use model::{Error, Result};

/// Bundle lookup receiving bundle-relative paths (`/console/`, `/console/assets/*`, `/console/404`).
pub(crate) type AssetLookup = fn(&str) -> Option<ConsoleAsset>;

/// Members of a comma-separated request header, across repeated header lines.
fn members(headers: &HeaderMap, name: HeaderName) -> impl Iterator<Item = &str> {
    let lines = headers.get_all(name).into_iter();
    lines
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(','))
        .map(str::trim)
}

/// Quality the client gives `coding`, by name or else by `*`. A malformed weight voids its member.
fn quality(headers: &HeaderMap, coding: &str) -> Option<f32> {
    let find = |wanted: &str| {
        members(headers, ACCEPT_ENCODING).find_map(|member| {
            let (name, weight) = member.split_once(';').unwrap_or((member, "q=1"));
            let (key, value) = weight.trim().split_once('=')?;
            let value = value.parse().ok().filter(|q| (0.0..=1.0).contains(q))?;
            (name.trim_end().eq_ignore_ascii_case(wanted) && key.eq_ignore_ascii_case("q"))
                .then_some(value)
        })
    };
    find(coding).or_else(|| find("*"))
}

/// Serve one binary's console shell + assets mounted under `root` (`/console/` for the admin
/// console, `/console/user/` for the user portal). Other non-API `/console/*` pages render the
/// bundle's `404` page; `/console/api/*` and non-console paths return `None`.
///
/// `Accept-Encoding` selects the embedded gzip or identity bytes (`406` when it excludes both) and
/// `If-None-Match` is compared with the entity tag of the selected bytes.
pub(crate) fn console_static_response<B>(
    root: &'static str,
    lookup: AssetLookup,
    request: &Request<B>,
) -> Result<Option<Response<Full<Bytes>>>> {
    let (method, path) = (request.method(), request.uri().path());
    let root_bare = root.trim_end_matches('/');
    let redirect = path == "/"
        || path == "/console"
        || path == root_bare
        || (path == "/console/" && root != "/console/");
    if method == Method::GET && redirect {
        let mut response = text(303, "");
        response
            .headers_mut()
            .insert(LOCATION, HeaderValue::from_static(root));
        return Ok(Some(response));
    }
    let bundle_path = if path == root {
        Some("/console/".to_owned())
    } else {
        path.strip_prefix(root)
            .and_then(|rest| rest.strip_prefix("assets/"))
            .map(|asset| format!("/console/assets/{asset}"))
    };
    let page_not_found = bundle_path.is_none()
        && path.starts_with("/console/")
        && path != "/console/api"
        && !path.starts_with("/console/api/");
    if bundle_path.is_none() && !page_not_found {
        return Ok(None);
    }
    if method != Method::GET && method != Method::HEAD {
        return Err(Error::NotFound);
    }
    let asset = lookup(bundle_path.as_deref().unwrap_or("/console/404")).ok_or(Error::NotFound)?;

    let gzip = quality(request.headers(), "gzip").unwrap_or(0.0);
    let identity = quality(request.headers(), "identity");
    let use_gzip = gzip > 0.0 && gzip >= identity.unwrap_or(0.0);
    let (bytes, etag) = if use_gzip {
        (asset.gzip, asset.gzip_etag)
    } else {
        (asset.bytes, asset.etag)
    };
    let status = if !use_gzip && identity == Some(0.0) {
        StatusCode::NOT_ACCEPTABLE
    } else if page_not_found {
        StatusCode::NOT_FOUND
    } else if members(request.headers(), IF_NONE_MATCH)
        .any(|tag| tag == "*" || tag.strip_prefix("W/").unwrap_or(tag) == etag)
    {
        StatusCode::NOT_MODIFIED
    } else {
        StatusCode::OK
    };

    let mut response = Response::new(Full::default());
    *response.status_mut() = status;
    if matches!(status, StatusCode::OK | StatusCode::NOT_FOUND) {
        // hyper's HTTP/2 server would send a HEAD body, so only its length is given.
        if method == Method::GET {
            *response.body_mut() = Full::new(Bytes::from_static(bytes));
        }
        let headers = response.headers_mut();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(asset.content_type));
        headers.insert(CONTENT_LENGTH, HeaderValue::from(bytes.len()));
        if use_gzip {
            headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        }
    }
    let headers = response.headers_mut();
    if matches!(status, StatusCode::OK | StatusCode::NOT_MODIFIED) {
        headers.insert(ETAG, HeaderValue::from_static(etag));
    }
    headers.append(VARY, HeaderValue::from_name(ACCEPT_ENCODING));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    checked_security_headers(&mut response);
    Ok(Some(response))
}

/// Admin Console cluster operation command endpoint owned by [`console_operations_response`].
///
/// Session authentication, security-sync freshness, and the base `cluster:Snapshot` permission are
/// enforced by `ADMIN_ROUTES` via `gate_delegated_request`; the handler additionally enforces each
/// operation's node or device IAM action.
#[cfg(feature = "admin")]
pub(crate) const CONSOLE_OPERATIONS_PATH: &str = "/console/api/operations";

/// `POST /console/api/operations`: Admin Console cluster operation commands.
#[cfg(feature = "admin")]
pub(crate) async fn console_operations_response<B>(
    authority: &Authority,
    console: &dyn ConsoleUi,
    request: Request<B>,
    cookie: &str,
    csrf: &str,
) -> Result<Response<Full<Bytes>>>
where
    B: BodyExt<Data = Bytes> + Send + Sync + Unpin + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let (_, access) = authority
        .require_session_action(cookie, Some(csrf), "cluster:Snapshot", "*")
        .await?;
    let bytes = body(request).await?;
    if bytes.len() > 4096 {
        return Err(Error::InvalidArgument(
            "management request exceeds4KiB".into(),
        ));
    }
    let parsed: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| Error::InvalidArgument("invalid operation request".into()))?;
    let op_name = parsed["command"]["operation"].as_str().unwrap_or("");
    let (action, resource) = match op_name {
        "drain" => ("nodes:Drain", "arn:gamja:nodes:::node/*"),
        "approve" | "join" => ("nodes:Enroll", "arn:gamja:nodes:::node/*"),
        "grow" | "add" => ("devices:Add", "arn:gamja:devices:::device/*"),
        "replace" => ("devices:Replace", "arn:gamja:devices:::device/*"),
        "remove" => ("devices:Remove", "arn:gamja:devices:::device/*"),
        "format" => ("devices:Format", "arn:gamja:devices:::device/*"),
        _ => {
            return Err(Error::InvalidArgument(
                "unknown operation permission".into(),
            ));
        }
    };
    if !access.allows(action, resource) {
        return Err(Error::Unauthorized);
    }
    let value = console.command(bytes.to_vec()).await?;
    let mut response = json_no_store_response(value, 4096, "management reply exceeds4KiB")?;
    *response.status_mut() = StatusCode::ACCEPTED;
    Ok(response)
}
