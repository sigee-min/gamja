//! Shared HTTP response builders, query/pagination parsers, and JSON body decoders.

pub(crate) use auth::http::wire::checked_security_headers as apply_security_headers;
use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use model::{Error, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use transport::http_json;
pub(crate) use transport::http_json::{
    parse_json_body as parse_json, parse_optional_json_body as parse_optional_json,
};

pub(crate) type BoxBody = http_json::BoxHttpBody;

const MAX_JSON_BODY: usize = 64 * 1024;

pub(crate) async fn read_json_body(req: Request<Incoming>) -> Result<Bytes> {
    http_json::read_bounded_body(req.into_body(), MAX_JSON_BODY).await
}

pub(crate) fn to_val<T: Serialize>(v: T) -> Result<serde_json::Value> {
    serde_json::to_value(v).map_err(Error::backend)
}

pub(crate) fn parse_query(query: &str) -> Result<BTreeMap<String, String>> {
    model::encoding::parse_urlencoded_map_strict(query.as_bytes(), 16, None)
}

pub(crate) fn query_param<'a>(params: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    params
        .get(key)
        .map(String::as_str)
        .filter(|s| !s.is_empty())
}

#[cfg(feature = "admin")]
pub(crate) fn parse_seq_limit_query(
    params: &BTreeMap<String, String>,
    default_limit: usize,
) -> (u64, usize) {
    let since_seq = params
        .get("since_seq")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let limit = params
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(default_limit);
    (since_seq, limit)
}

#[cfg(any(test, feature = "user"))]
pub(crate) fn parse_bounded_limit(
    requested: Option<usize>,
    default_limit: usize,
    max_limit: usize,
    err_msg: &'static str,
) -> Result<usize> {
    let limit = requested.unwrap_or(default_limit);
    if limit == 0 || limit > max_limit {
        return Err(Error::InvalidArgument(err_msg.into()));
    }
    Ok(limit)
}

pub(crate) fn json_response<T: Serialize>(val: &T) -> Result<Response<BoxBody>> {
    Ok(bytes_response(
        StatusCode::OK,
        HeaderValue::from_static(http_json::JSON_CONTENT_TYPE),
        Bytes::from(http_json::encode_json_bytes(val)?),
    ))
}

pub(crate) fn bytes_response(
    status: StatusCode,
    content_type: HeaderValue,
    body: Bytes,
) -> Response<BoxBody> {
    body_response(status, content_type, BoxBody::new(Full::new(body)))
}

pub(crate) fn body_response(
    status: StatusCode,
    content_type: HeaderValue,
    body: BoxBody,
) -> Response<BoxBody> {
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(http::header::CONTENT_TYPE, content_type);
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    apply_security_headers(&mut resp);
    resp
}

pub(crate) fn boxed_text(status: u16, msg: &str) -> Response<BoxBody> {
    bytes_response(
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        HeaderValue::from_static("text/plain; charset=utf-8"),
        Bytes::copy_from_slice(msg.as_bytes()),
    )
}

