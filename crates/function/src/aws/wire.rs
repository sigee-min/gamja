//! Transport-neutral HTTP request/response values for the Lambda REST-JSON protocol.

use super::error::{FunctionError, FunctionResult};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header::CONTENT_TYPE};
use model::encoding::percent_decode_form_utf8;
use serde::{Serialize, de::DeserializeOwned};

pub const X_AMZN_ERROR_TYPE: HeaderName = HeaderName::from_static("x-amzn-errortype");
pub const X_AMZN_REQUEST_ID: HeaderName = HeaderName::from_static("x-amzn-requestid");
pub const X_AMZ_INVOCATION_TYPE: HeaderName = HeaderName::from_static("x-amz-invocation-type");
pub const X_AMZ_LOG_TYPE: HeaderName = HeaderName::from_static("x-amz-log-type");
pub const X_AMZ_LOG_RESULT: HeaderName = HeaderName::from_static("x-amz-log-result");
pub const X_AMZ_CLIENT_CONTEXT: HeaderName = HeaderName::from_static("x-amz-client-context");
pub const X_AMZ_EXECUTED_VERSION: HeaderName = HeaderName::from_static("x-amz-executed-version");
pub const X_AMZ_FUNCTION_ERROR: HeaderName = HeaderName::from_static("x-amz-function-error");

const JSON: HeaderValue = HeaderValue::from_static("application/json");

/// Fully buffered request. The gateway caps the body while reading it.
#[derive(Clone)]
pub struct LambdaHttpRequest {
    /// Gateway-assigned ID, echoed in `x-amzn-requestid` and passed to the invocation.
    pub request_id: String,
    pub method: Method,
    /// Raw percent-encoded path.
    pub path: String,
    /// Raw query without the leading `?`; may be empty.
    pub query: String,
    pub headers: HeaderMap,
    pub body: Bytes,
}

#[derive(Clone, Debug)]
pub struct LambdaHttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl LambdaHttpResponse {
    pub fn empty(status: StatusCode) -> Self {
        Self {
            status,
            headers: HeaderMap::new(),
            body: Bytes::new(),
        }
    }

    pub fn json_bytes(status: StatusCode, body: Bytes) -> Self {
        Self {
            status,
            headers: HeaderMap::from_iter([(CONTENT_TYPE, JSON)]),
            body,
        }
    }

    pub fn json(status: StatusCode, value: &impl Serialize) -> FunctionResult<Self> {
        let body = serde_json::to_vec(value)
            .map_err(|e| FunctionError::Service(format!("encode Lambda response: {e}")))?;
        Ok(Self::json_bytes(status, body.into()))
    }

    /// Render an error, logging internal detail that the client response omits.
    pub fn error(error: &FunctionError, request_id: &str) -> Self {
        if let FunctionError::Service(detail) = error {
            model::log::error(
                "function",
                "request failed",
                &[
                    model::log::Field::str("request_id", request_id),
                    model::log::Field::str("error", detail),
                ],
            );
        }
        let body = serde_json::json!({
            "message": error.public_message(),
            "RequestId": request_id,
        })
        .to_string();
        let mut response = Self::json_bytes(error.status(), body.into());
        response
            .headers
            .insert(X_AMZN_ERROR_TYPE, HeaderValue::from_static(error.code()));
        response.with_request_id(request_id)
    }

    pub(super) fn with_request_id(mut self, request_id: &str) -> Self {
        if let Ok(value) = HeaderValue::from_str(request_id) {
            self.headers.insert(X_AMZN_REQUEST_ID, value);
        }
        self
    }
}

/// Decoded query parameters.
pub(super) struct Query(Vec<(String, String)>);

impl Query {
    pub(super) fn parse(raw: &str) -> FunctionResult<Self> {
        raw.split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| {
                let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                Ok((
                    percent_decode_form_utf8(key)?,
                    percent_decode_form_utf8(value)?,
                ))
            })
            .collect::<FunctionResult<_>>()
            .map(Self)
    }

    pub(super) fn all<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> {
        self.0
            .iter()
            .filter(move |(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Single-valued parameter. Repeats are rejected so that the value authorized is the only one.
    pub(super) fn get(&self, key: &str) -> FunctionResult<Option<&str>> {
        let mut values = self.0.iter().filter(|(k, _)| k == key);
        let first = values.next().map(|(_, v)| v.as_str());
        if values.next().is_some() {
            return Err(FunctionError::invalid(format!(
                "Query parameter '{key}' must be specified at most once"
            )));
        }
        Ok(first)
    }
}

/// Serde borrows the raw JSON token, including escapes, without building its
/// string scratch buffer. Resolve the span only against the same live body.
/// The address is used exclusively for checked offset arithmetic.
#[derive(Clone)]
pub(super) struct ZipSpan {
    start: usize,
    len: usize,
}

impl<'de> serde::Deserialize<'de> for ZipSpan {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = <&serde_json::value::RawValue>::deserialize(deserializer)?.get();
        let text = raw
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .ok_or_else(|| serde::de::Error::custom("ZipFile must be a string"))?;
        Ok(Self {
            start: text.as_ptr().addr(),
            len: text.len(),
        })
    }
}

impl ZipSpan {
    pub(super) fn extract(self, body: Bytes) -> FunctionResult<String> {
        let invalid = || FunctionError::invalid("'ZipFile' must be base64-encoded");
        let start = self
            .start
            .checked_sub(body.as_ptr().addr())
            .ok_or_else(invalid)?;
        let end = start
            .checked_add(self.len)
            .filter(|&n| n <= body.len())
            .ok_or_else(invalid)?;
        // Bytes transfers the unique gateway allocation to Vec and compacts
        // the slice at its start. Unescape in that same allocation. The only
        // JSON escapes that can spell base64 are solidus and ASCII \u00XX.
        let mut body = body;
        body.truncate(end);
        bytes::Buf::advance(&mut body, start);
        let mut buf = Vec::from(body);
        if let Some(mut read) = buf.iter().position(|&b| b == b'\\') {
            let mut write = read;
            while read < buf.len() {
                let byte = match &buf[read..] {
                    [b'\\', b'/', ..] => {
                        read += 2;
                        b'/'
                    }
                    [b'\\', b'u', b'0', b'0', hi, lo, ..] => {
                        let value = model::hex::nibble(*hi)
                            .zip(model::hex::nibble(*lo))
                            .map(|(h, l)| (h << 4) | l)
                            .filter(u8::is_ascii)
                            .ok_or_else(invalid)?;
                        read += 6;
                        value
                    }
                    [b'\\', ..] | [] => return Err(invalid()),
                    [byte, ..] => {
                        read += 1;
                        *byte
                    }
                };
                buf[write] = byte;
                write += 1;
            }
            buf.truncate(write);
        }
        String::from_utf8(buf).map_err(|_| invalid())
    }
}

/// Parse a JSON request body, treating an empty body as `{}`.
pub(super) fn parse_body<T: DeserializeOwned>(body: &[u8]) -> FunctionResult<T> {
    let body = if body.is_empty() { b"{}" } else { body };
    serde_json::from_slice(body)
        .map_err(|e| FunctionError::invalid(format!("Could not parse request body into json: {e}")))
}

/// Read an optional header as text, rejecting non-ASCII values.
pub(super) fn header_str<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
) -> FunctionResult<Option<&'a str>> {
    headers
        .get(name)
        .map(|value| {
            value
                .to_str()
                .map_err(|_| FunctionError::invalid(format!("Invalid '{name}' header")))
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_denied_error_body_and_header_include_request_id() {
        let req_id = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let resp = LambdaHttpResponse::error(&FunctionError::AccessDenied("denied".into()), req_id);
        assert_eq!(resp.status, StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers
                .get(X_AMZN_REQUEST_ID)
                .and_then(|v| v.to_str().ok()),
            Some(req_id)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(parsed["RequestId"], req_id);
    }
}
