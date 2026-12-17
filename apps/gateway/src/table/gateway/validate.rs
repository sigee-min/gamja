//! HTTP request parsing, budgeted body collection, and route/header validation for `gamja-gw-table`.

use crate::table::error::DynamoError;
use bytes::Buf;
use gateway_kit::http::{
    BodyByteBudget, BodyCollectError, BudgetedBody,
    collect_budgeted_body as kit_collect_budgeted_body, parse_content_length,
};
use http::{HeaderMap, Method};
use hyper::body::Body;
use std::{sync::Arc, time::Duration};

/// Parsed HTTP endpoint route supported by `gamja-gw-table` (`POST /` AWS Target JSON only).
pub(super) enum RouteKind {
    DynamoPost,
}

/// Collect a request body bounded by per-request `max_body_bytes`, the shared aggregate
/// [`BodyByteBudget`], and `timeout`, returning an RAII [`BudgetedBody`].
pub(super) async fn collect_budgeted_body<B>(
    body: B,
    headers: &HeaderMap,
    max_body_bytes: usize,
    budget: &Arc<BodyByteBudget>,
    timeout: Duration,
) -> Result<BudgetedBody, BodyCollectError>
where
    B: Body + Unpin,
    B::Data: Buf,
{
    let declared_len = parse_content_length(headers);
    kit_collect_budgeted_body(body, declared_len, max_body_bytes, budget, timeout).await
}

/// Validate the HTTP method and match the endpoint path (`POST /` only).
pub(super) fn parse_route(method: &Method, path: &str) -> Result<RouteKind, DynamoError> {
    if *method != Method::POST {
        return Err(DynamoError::validation("only HTTP POST is supported"));
    }
    if path == "/" {
        return Ok(RouteKind::DynamoPost);
    }
    Err(DynamoError::not_found(format!(
        "unknown endpoint path '{path}'"
    )))
}

/// Extract the `X-Amz-Target` header as a shared immutable string.
pub(super) fn extract_amz_target(headers: &HeaderMap) -> Result<Arc<str>, DynamoError> {
    headers
        .get(contracts::headers::amz::TARGET)
        .and_then(|v| v.to_str().ok())
        .map(Arc::from)
        .ok_or_else(|| DynamoError::validation("missing X-Amz-Target header"))
}
