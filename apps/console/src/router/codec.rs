#[cfg(feature = "admin")]
use crate::ops_proxy::OpsProxyService;
use model::{Error, Result};
#[cfg(feature = "admin")]
use std::sync::Arc;

pub(super) use crate::shared::http::{
    BoxBody as RouterBoxBody, boxed_text, json_response, parse_json, parse_optional_json,
    parse_query, query_param, read_json_body, to_val,
};
#[cfg(feature = "admin")]
pub(super) use crate::shared::http::{bytes_response, parse_event_seq};
pub(super) use contracts::validation::validate_segment_id;

pub(super) async fn run_blocking<T, F>(f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    crate::shared::run_blocking("console worker failed", f).await
}

#[cfg(feature = "admin")]
pub(super) async fn run_ops<T, F>(ops: &Arc<OpsProxyService>, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&OpsProxyService) -> Result<T> + Send + 'static,
{
    let ops = Arc::clone(ops);
    run_blocking(move || f(&ops)).await
}

#[cfg(feature = "admin")]
pub(super) async fn run_controller<T, F>(ops: &OpsProxyService, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&transport::ControllerClient) -> Result<T> + Send + 'static,
{
    let ctrl = ops.controller()?.clone();
    run_blocking(move || f(&ctrl)).await
}

pub(super) fn map_error_response(err: &Error) -> http::Response<RouterBoxBody> {
    crate::shared::error_mapper::ConsoleErrorMapper::to_response(err)
}

fn single_header_str<'a>(headers: &'a http::HeaderMap, name: &str) -> Result<Option<&'a str>> {
    let mut value = None;
    for raw in headers.get_all(name) {
        if value.is_some() {
            return Err(Error::InvalidArgument(
                format!("duplicate {name} header").into(),
            ));
        }
        value = Some(
            raw.to_str()
                .map_err(|_| Error::InvalidArgument(format!("invalid {name} header").into()))?,
        );
    }
    Ok(value)
}

pub(super) fn parse_branch_header(headers: &http::HeaderMap) -> Result<Option<String>> {
    Ok(single_header_str(headers, contracts::headers::BRANCH)?.map(str::to_owned))
}

#[cfg(feature = "admin")]
pub(super) fn parse_last_event_id_seq(headers: &http::HeaderMap) -> Result<Option<u64>> {
    single_header_str(headers, "last-event-id")?
        .map(|raw| parse_event_seq(raw.trim(), "Last-Event-ID header"))
        .transpose()
}

pub(super) fn parse_as_of_header(headers: &http::HeaderMap) -> Result<Option<u64>> {
    let Some(trimmed) = single_header_str(headers, contracts::headers::AS_OF)?.map(str::trim)
    else {
        return Ok(None);
    };
    if trimmed.eq_ignore_ascii_case("latest") {
        Ok(None)
    } else if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        trimmed
            .parse::<u64>()
            .map(Some)
            .map_err(|_| Error::InvalidArgument("invalid x-gamja-as-of timestamp".into()))
    } else {
        Err(Error::InvalidArgument(
            "x-gamja-as-of must be a Unix millisecond integer or 'latest'".into(),
        ))
    }
}

pub(super) fn reject_as_of_for_unsupported_endpoint(
    method: &http::Method,
    as_of_ms: Option<u64>,
) -> Result<()> {
    if as_of_ms.is_some() {
        if !matches!(*method, http::Method::GET | http::Method::HEAD) {
            return Err(Error::InvalidArgument(
                "cannot mutate historical x-gamja-as-of view".into(),
            ));
        }
        return Err(Error::InvalidArgument(
            "x-gamja-as-of is not supported on this endpoint".into(),
        ));
    }
    Ok(())
}

pub(super) fn dlq_query(query: &str) -> model::Result<contracts::events::HookDlqQuery> {
    let params = parse_query(query)?;
    Ok(contracts::events::HookDlqQuery {
        cursor: query_param(&params, "cursor").map(str::to_owned),
        limit: query_param(&params, "limit")
            .map(str::parse)
            .transpose()
            .map_err(|_| model::Error::InvalidArgument("invalid DLQ limit".into()))?,
        ..Default::default()
    })
}
