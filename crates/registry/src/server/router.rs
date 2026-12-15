mod upload;
use super::*;
use crate::Action;
use crate::ClientPeer;
use std::collections::BTreeMap;
enum Route {
    Ping,
    Catalog,
    Blob(String, String),
    Upload(String, String),
    Manifest(String, String),
    Tags(String),
    Referrers(String, String),
}
fn parse(path: &str) -> Result<Route> {
    if matches!(path, "/v2" | "/v2/") {
        return Ok(Route::Ping);
    }
    let path = path
        .strip_prefix("/v2/")
        .ok_or_else(|| Error::new(404, "NAME_UNKNOWN", "unknown registry endpoint"))?;
    if path == "_catalog" {
        return Ok(Route::Catalog);
    }
    if let Some((repo, id)) = path.rsplit_once("/blobs/uploads/") {
        wire::repository(repo)?;
        if !id.is_empty() && !wire::valid_id(id) {
            return Err(Error::unknown());
        }
        return Ok(Route::Upload(repo.into(), id.into()));
    }
    if let Some(repo) = path.strip_suffix("/tags/list") {
        wire::repository(repo)?;
        return Ok(Route::Tags(repo.into()));
    }
    for (marker, kind) in [("/blobs/", 0), ("/manifests/", 1), ("/referrers/", 2)] {
        if let Some((repo, value)) = path.rsplit_once(marker) {
            wire::repository(repo)?;
            return Ok(match kind {
                0 => Route::Blob(repo.into(), wire::digest(value)?),
                1 => Route::Manifest(repo.into(), value.into()),
                _ => Route::Referrers(repo.into(), wire::digest(value)?),
            });
        }
    }
    Err(Error::new(404, "NAME_UNKNOWN", "unknown registry endpoint"))
}
fn query(value: Option<&str>) -> Result<BTreeMap<String, String>> {
    let Some(value) = value else {
        return Ok(BTreeMap::new());
    };
    if value.len() > 8192 {
        return Err(Error::new(400, "UNKNOWN", "registry query too large"));
    }
    model::encoding::parse_urlencoded_map_strict(value.as_bytes(), 16, None)
        .map_err(|_| Error::new(400, "UNKNOWN", "duplicate registry query parameter"))
}
pub(super) async fn route(
    gateway: &Gateway,
    request: Request<Incoming>,
    peer: &ClientPeer,
    ecr: Option<&str>,
    permit: &contracts::stream_admission::Admission,
) -> Result<Reply> {
    if let Some(action) = ecr {
        return Ok(crate::ecr::handle(gateway, action, request, peer, permit).await);
    }
    let route = parse(request.uri().path())?;
    let fields = query(request.uri().query())?;
    let (parts, body) = request.into_parts();
    let method = parts.method;
    let headers = parts.headers;
    let (repo, action) = match &route {
        Route::Ping => (None, Action::Discover),
        Route::Catalog => (None, Action::Catalog),
        Route::Blob(repo, _) | Route::Manifest(repo, _) => (
            Some(repo.as_str()),
            if method == http::Method::DELETE {
                Action::Delete
            } else if method == http::Method::PUT {
                Action::Push
            } else {
                Action::Pull
            },
        ),
        Route::Upload(repo, _) => (Some(repo.as_str()), Action::Push),
        Route::Tags(repo) | Route::Referrers(repo, _) => (Some(repo.as_str()), Action::Pull),
    };
    let authorizer = gateway.state.authorizer()?;
    let principal = match authorizer.authorize(peer, &headers, repo, action).await {
        Ok(Some(principal)) if !principal.is_empty() && principal.len() <= 256 => principal,
        Ok(_) => {
            let mut response =
                Error::new(401, "UNAUTHORIZED", "registry authentication required").response();
            let challenge = authorizer.challenge(repo, action);
            if challenge.len() > 4096 || http::HeaderValue::from_str(&challenge).is_err() {
                return Err(Error::new(
                    500,
                    "UNKNOWN",
                    "invalid registry authentication challenge",
                ));
            }
            wire::header(&mut response, "www-authenticate", &challenge);
            return Ok(response);
        }
        Err(err @ model::Error::OutcomeUnknown(_)) => return Err(err.into()),
        Err(_) => {
            return Err(Error::new(
                403,
                "DENIED",
                "registry transport or access denied",
            ));
        }
    };
    let control = matches!(
        route,
        Route::Ping | Route::Catalog | Route::Tags(_) | Route::Referrers(..)
    ) || matches!(action, Action::Delete);
    permit.handoff(control).map_err(|_| Error::busy())?;
    match route {
        Route::Ping if matches!(method, http::Method::GET | http::Method::HEAD) => {
            Ok(wire::reply(200, b"{}".to_vec(), "application/json"))
        }
        Route::Catalog if method == http::Method::GET => {
            crate::discovery::catalog(gateway, fields).await
        }
        Route::Blob(repo, digest)
            if matches!(
                method,
                http::Method::GET | http::Method::HEAD | http::Method::DELETE
            ) =>
        {
            gateway.blob(repo, digest, method, headers).await
        }
        Route::Manifest(repo, reference) => {
            crate::manifest::handle(gateway, repo, reference, method, headers, body).await
        }
        Route::Tags(repo) if method == http::Method::GET => {
            crate::discovery::tags(gateway, repo, fields).await
        }
        Route::Referrers(repo, digest) if method == http::Method::GET => {
            crate::discovery::referrers(gateway, repo, digest, fields).await
        }
        Route::Upload(repo, id) => {
            upload::handle(
                gateway,
                repo,
                id,
                principal,
                upload::Input {
                    method,
                    headers,
                    fields,
                    body,
                },
                peer,
            )
            .await
        }
        _ => Err(Error::new(
            405,
            "UNSUPPORTED",
            "registry operation unsupported",
        )),
    }
}
