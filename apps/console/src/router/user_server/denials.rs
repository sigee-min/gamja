//! User Console correlation and cookie-only replay. The admin surface never calls this module.
#[cfg(test)]
mod tests;

use super::RouterConfig;
use crate::shared::auth_gate::authorize_http_caller;
use auth::{
    Authority,
    http::{HttpReply, boxed_reply, wire},
};
use contracts::headers;
use gateway_kit::http::{request_id, request_id_unavailable_response, with_request_id_span};
use http::{HeaderValue, Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use model::{Error, Result};

pub(super) async fn correlate<B, F: Future<Output = HttpReply>>(
    req: Request<B>,
    dispatch: impl FnOnce(Request<B>) -> F,
) -> HttpReply {
    let (parts, body) = req.into_parts();
    let Ok(id) = request_id(&parts) else {
        return boxed_reply(request_id_unavailable_response());
    };
    with_request_id_span(id, async move {
        let mut reply = dispatch(Request::from_parts(parts, body)).await;
        let local_id = id.to_string();
        let Ok(value) = HeaderValue::from_str(&local_id) else {
            return boxed_reply(request_id_unavailable_response());
        };
        reply.headers_mut().insert(headers::REQUEST_ID, value);
        if reply.status() != StatusCode::FORBIDDEN {
            return reply;
        }
        let (mut parts, body) = reply.into_parts();
        let bytes = Limited::new(body, 64 * 1024)
            .collect()
            .await
            .map(|body| body.to_bytes())
            .unwrap_or_default();
        let json = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
        let gateway_id = json
            .as_ref()
            .and_then(|v| v["request_id"].as_str())
            .or_else(|| parts.headers.get(headers::AMZN_REQUEST_ID)?.to_str().ok())
            .or_else(|| parts.headers.get(headers::amz::REQUEST_ID)?.to_str().ok());
        let error = json
            .as_ref()
            .and_then(|v| v["error"].as_str())
            .or_else(|| std::str::from_utf8(&bytes).ok().filter(|_| json.is_none()))
            .filter(|s| !s.is_empty())
            .unwrap_or("access denied");
        // Preserve Lambda's typed denial without forwarding arbitrary gateway fields.
        let code = json
            .as_ref()
            .and_then(|v| v["code"].as_str())
            .filter(|code| *code == "AccessDeniedException")
            .unwrap_or("AccessDenied");
        let payload = serde_json::json!({"error": error, "code": code,
            "request_id": gateway_id.unwrap_or(&local_id)})
        .to_string();
        parts.headers.remove(header::CONTENT_LENGTH);
        parts.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        boxed_reply(http::Response::from_parts(parts, Full::new(payload.into())))
    })
    .await
}

pub(super) fn replay_id<B>(req: &Request<B>) -> Option<&str> {
    if req.method() != Method::POST {
        return None;
    }
    req.uri()
        .path()
        .strip_prefix("/auth/v1/denials/")?
        .strip_suffix("/replay")
}

pub(super) async fn replay<B>(
    authority: &Authority,
    cfg: &RouterConfig,
    req: Request<B>,
    id: &str,
) -> Result<HttpReply>
where
    B: BodyExt<Data = bytes::Bytes> + Send + Sync + Unpin + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let _permit = authority.try_acquire_http_slot()?;
    if req.headers().contains_key(header::AUTHORIZATION) {
        return Err(Error::Unauthorized);
    }
    let caller = authorize_http_caller(
        authority,
        &cfg.security_sync,
        req.method(),
        req.headers(),
        &cfg.public_origin,
    )
    .await?;
    if req.uri().query().is_some()
        || !tokio::time::timeout(std::time::Duration::from_secs(10), wire::body(req))
            .await
            .map_err(|_| Error::ResourceExhausted("request deadline exceeded".into()))??
            .is_empty()
    {
        return Err(Error::InvalidArgument("replay accepts no inputs".into()));
    }
    let result = authority
        .replay_access_denial(&caller.cookie, &caller.csrf_token, id)
        .await?;
    Ok(boxed_reply(wire::json(&result)?))
}
