//! In-process `x-gamja-branch` & `x-gamja-as-of` middleware and [`BranchingObjectService`] decorator.

mod service;

pub(super) use service::BranchingObjectService;

use contracts::{
    branch::{BranchId, BranchSelector, MAIN_BRANCH},
    headers::{AS_OF, BRANCH},
};
use model::{Error, Result, encoding::percent_decode_form_utf8};
use s3::{HttpMiddleware, MiddlewareDecision, MiddlewareError, RequestMeta};
use std::sync::Arc;

fn parse_branch_value(raw: &str) -> Result<Option<String>> {
    let parsed = BranchId::parse(raw.trim())?;
    Ok((!parsed.is_main()).then(|| parsed.as_str().to_owned()))
}

fn parse_as_of_value(raw: &str) -> Result<Option<u64>> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("latest") {
        return Ok(None);
    }
    if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let ts = trimmed
            .parse::<u64>()
            .map_err(|_| Error::InvalidArgument("invalid x-gamja-as-of timestamp".into()))?;
        return Ok(Some(ts));
    }
    Err(Error::InvalidArgument(
        "x-gamja-as-of must be a Unix millisecond integer or 'latest'".into(),
    ))
}

fn parse_branch_headers_from_meta(req: &RequestMeta<'_>) -> Result<BranchSelector> {
    let mut branch_name = None;
    let mut seen_branch = false;
    for val in req.header_values(BRANCH) {
        if seen_branch {
            return Err(Error::InvalidArgument(
                "duplicate x-gamja-branch header".into(),
            ));
        }
        seen_branch = true;
        let text =
            val.map_err(|_| Error::InvalidArgument("invalid x-gamja-branch header".into()))?;
        branch_name = parse_branch_value(text)?;
    }

    let mut as_of_ms = None;
    let mut seen_as_of = false;
    for val in req.header_values(AS_OF) {
        if seen_as_of {
            return Err(Error::InvalidArgument(
                "duplicate x-gamja-as-of header".into(),
            ));
        }
        seen_as_of = true;
        let text =
            val.map_err(|_| Error::InvalidArgument("invalid x-gamja-as-of header".into()))?;
        as_of_ms = parse_as_of_value(text)?;
    }

    Ok(BranchSelector {
        branch_name,
        as_of_ms,
    })
}

fn contains_control_separator(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.contains(&b'\x1e') || bytes.contains(&b'\0') {
        return true;
    }
    bytes.contains(&b'%')
        && percent_decode_form_utf8(raw)
            .is_ok_and(|decoded| decoded.contains('\x1e') || decoded.contains('\0'))
}

fn invalid_argument(message: impl Into<String>) -> MiddlewareError {
    MiddlewareError {
        status: 400,
        code: "InvalidArgument",
        message: message.into(),
    }
}

/// In-process `hyper` request middleware validating `x-gamja-branch` / `x-gamja-as-of`
/// and scoping non-`main/latest` requests for [`BranchingObjectService`].
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct BranchMiddleware;

impl HttpMiddleware for BranchMiddleware {
    fn on_request(
        &self,
        req: &RequestMeta<'_>,
    ) -> std::result::Result<MiddlewareDecision, MiddlewareError> {
        if contains_control_separator(req.raw_path()) {
            return Err(invalid_argument(
                "object key must not contain control separator",
            ));
        }
        for val in req.header_values(contracts::headers::amz::COPY_SOURCE) {
            let text = val.map_err(|_| invalid_argument("invalid x-amz-copy-source header"))?;
            if contains_control_separator(text) {
                return Err(invalid_argument(
                    "copy source must not contain control separator",
                ));
            }
        }

        let selector =
            parse_branch_headers_from_meta(req).map_err(|err| invalid_argument(err.to_string()))?;

        if selector.is_main_latest() {
            return Ok(MiddlewareDecision::passthrough());
        }

        // POST (e.g. multipart init/complete) cannot mutate a historical as-of view.
        // PUT/DELETE as-of checks run inside BranchingObjectService after SigV4 + RBAC
        // so unauthorized callers receive 403 and authorized writers receive 400.
        if selector.as_of_ms.is_some() && req.method().eq_ignore_ascii_case("POST") {
            return Err(invalid_argument(
                "cannot mutate historical x-gamja-as-of branch view",
            ));
        }

        let mut response_headers = Vec::with_capacity(1 + usize::from(selector.as_of_ms.is_some()));
        response_headers.push((
            BRANCH,
            selector
                .branch_name
                .as_deref()
                .unwrap_or(MAIN_BRANCH)
                .to_owned(),
        ));
        if let Some(ts) = selector.as_of_ms {
            response_headers.push((AS_OF, ts.to_string()));
        }

        Ok(MiddlewareDecision {
            scope: Some(Arc::new(selector)),
            response_headers,
        })
    }
}
