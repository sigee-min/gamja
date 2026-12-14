#[cfg(feature = "admin")]
use crate::ops_proxy::OpsProxyService;
use crate::shared::proxy_transport::ProxyTransport;
use model::{Error, Result};
#[cfg(feature = "admin")]
use std::sync::Arc;

pub(super) use crate::shared::http::{
    BoxBody as RouterBoxBody, apply_security_headers, boxed_text, json_response, parse_json,
    parse_optional_json, parse_query, query_param, read_json_body, to_val,
};
#[cfg(feature = "admin")]
pub(super) use crate::shared::http::{bytes_response, parse_seq_limit_query};
pub(super) use contracts::validation::validate_segment_id;

pub(super) async fn run_blocking<T, F>(f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    ProxyTransport::run_blocking("console worker failed", f).await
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

pub(super) fn map_error_response(err: &Error) -> http::Response<RouterBoxBody> {
    crate::shared::error_mapper::ConsoleErrorMapper::to_response(err)
}

pub(super) fn parse_branch_header(headers: &http::HeaderMap) -> Result<Option<String>> {
    let mut value = None;
    for raw in headers.get_all(contracts::headers::BRANCH) {
        if value.is_some() {
            return Err(Error::InvalidArgument(
                "duplicate x-gamja-branch header".into(),
            ));
        }
        let text = raw
            .to_str()
            .map_err(|_| Error::InvalidArgument("invalid x-gamja-branch header".into()))?;
        value = Some(text.to_owned());
    }
    Ok(value)
}

pub(super) fn parse_as_of_header(headers: &http::HeaderMap) -> Result<Option<u64>> {
    let mut seen = false;
    let mut as_of_ms = None;
    for raw in headers.get_all(contracts::headers::AS_OF) {
        if seen {
            return Err(Error::InvalidArgument(
                "duplicate x-gamja-as-of header".into(),
            ));
        }
        seen = true;
        let text = raw
            .to_str()
            .map_err(|_| Error::InvalidArgument("invalid x-gamja-as-of header".into()))?;
        let trimmed = text.trim();
        if trimmed.eq_ignore_ascii_case("latest") {
            as_of_ms = None;
        } else if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
            let ts = trimmed
                .parse::<u64>()
                .map_err(|_| Error::InvalidArgument("invalid x-gamja-as-of timestamp".into()))?;
            as_of_ms = Some(ts);
        } else {
            return Err(Error::InvalidArgument(
                "x-gamja-as-of must be a Unix millisecond integer or 'latest'".into(),
            ));
        }
    }
    Ok(as_of_ms)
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

#[cfg(test)]
pub(crate) fn _validate_origin_url(origin: &str) -> bool {
    url::Url::parse(origin).is_ok()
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

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderMap, HeaderValue, Method};

    #[test]
    fn parse_as_of_and_branch_headers_validate_and_reject_invalid_values() {
        let empty = HeaderMap::new();
        assert_eq!(parse_branch_header(&empty).unwrap(), None);
        assert_eq!(parse_as_of_header(&empty).unwrap(), None);

        let mut ok = HeaderMap::new();
        ok.insert(
            contracts::headers::BRANCH,
            HeaderValue::from_static("exp/1"),
        );
        ok.insert(
            contracts::headers::AS_OF,
            HeaderValue::from_static(" 1700000000123 "),
        );
        assert_eq!(parse_branch_header(&ok).unwrap().as_deref(), Some("exp/1"));
        assert_eq!(parse_as_of_header(&ok).unwrap(), Some(1_700_000_000_123));

        let mut latest = HeaderMap::new();
        latest.insert(
            contracts::headers::AS_OF,
            HeaderValue::from_static("Latest"),
        );
        assert_eq!(parse_as_of_header(&latest).unwrap(), None);

        for bad in ["", "-1", "abc", "999999999999999999999999"] {
            let mut h = HeaderMap::new();
            h.insert(
                contracts::headers::AS_OF,
                HeaderValue::from_str(bad).unwrap(),
            );
            assert!(
                matches!(parse_as_of_header(&h), Err(Error::InvalidArgument(_))),
                "expected invalid x-gamja-as-of for {bad:?}"
            );
        }

        let mut dup = HeaderMap::new();
        dup.append(contracts::headers::AS_OF, HeaderValue::from_static("100"));
        dup.append(contracts::headers::AS_OF, HeaderValue::from_static("200"));
        assert!(matches!(
            parse_as_of_header(&dup),
            Err(Error::InvalidArgument(_))
        ));

        let mut dup_br = HeaderMap::new();
        dup_br.append(contracts::headers::BRANCH, HeaderValue::from_static("a"));
        dup_br.append(contracts::headers::BRANCH, HeaderValue::from_static("b"));
        assert!(matches!(
            parse_branch_header(&dup_br),
            Err(Error::InvalidArgument(_))
        ));

        assert!(reject_as_of_for_unsupported_endpoint(&Method::POST, None).is_ok());
        assert!(matches!(
            reject_as_of_for_unsupported_endpoint(&Method::POST, Some(100)),
            Err(Error::InvalidArgument(msg)) if msg.contains("cannot mutate")
        ));
        assert!(matches!(
            reject_as_of_for_unsupported_endpoint(&Method::GET, Some(100)),
            Err(Error::InvalidArgument(msg)) if msg.contains("not supported")
        ));
    }
}
