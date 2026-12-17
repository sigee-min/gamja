//! Dual SQS wire error serialization (`application/x-amz-json-1.0` + Legacy Query XML).

use bytes::Bytes;
use contracts::sqs::{SqsError, SqsErrorCode};
use gateway_kit::http::BodyCollectError;
use http::{Response, StatusCode, header};
use http_body_util::Full;
use model::encoding::xml_escape;
use serde_json::json;
use streaming::http::BodyReadError;

/// Content-Type for AWS SQS `awsJson1_0` protocol.
pub const SQS_JSON_CONTENT_TYPE: &str = "application/x-amz-json-1.0";
/// Content-Type for AWS SQS Legacy Query (`2012-11-05`) XML protocol.
pub const SQS_XML_CONTENT_TYPE: &str = "text/xml; charset=utf-8";

/// Negotiated wire protocol per HTTP request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqsWireFormat {
    Json10,
    QueryXml,
}

impl SqsWireFormat {
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Json10 => SQS_JSON_CONTENT_TYPE,
            Self::QueryXml => SQS_XML_CONTENT_TYPE,
        }
    }
}

struct WireError<'a> {
    status: StatusCode,
    aws_code: &'a str,
    short_type: &'a str,
    fault: &'a str,
    message: &'a str,
}

fn to_wire_http_error(
    err: &WireError<'_>,
    fmt: SqsWireFormat,
    req_id: &str,
) -> Response<Full<Bytes>> {
    let body_bytes = match fmt {
        SqsWireFormat::Json10 => serde_json::to_vec(&json!({
            "__type": err.short_type,
            "message": err.message,
            "RequestId": req_id,
        }))
        .unwrap_or_else(|_| b"{}".to_vec()),
        SqsWireFormat::QueryXml => format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<ErrorResponse xmlns=\"http://queue.amazonaws.com/doc/2012-11-05/\">\
<Error>\
<Type>{}</Type>\
<Code>{}</Code>\
<Message>{}</Message>\
<Detail/>\
</Error>\
<RequestId>{}</RequestId>\
</ErrorResponse>",
            err.fault,
            xml_escape(err.aws_code),
            xml_escape(err.message),
            xml_escape(req_id),
        )
        .into_bytes(),
    };

    let mut resp = Response::new(Full::new(Bytes::from(body_bytes)));
    *resp.status_mut() = err.status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(fmt.content_type()),
    );
    if fmt == SqsWireFormat::Json10
        && let Ok(v) = header::HeaderValue::from_str(&format!("{};{}", err.aws_code, err.fault))
    {
        resp.headers_mut().insert("x-amzn-query-error", v);
    }
    if let Ok(v) = header::HeaderValue::from_str(req_id) {
        resp.headers_mut().insert("x-amzn-requestid", v);
    }
    resp
}

/// Convert [`SqsError`] into either an `awsJson1_0` error response (with `x-amzn-query-error`)
/// or a `2012-11-05` XML `<ErrorResponse>`.
pub fn to_http_error(err: &SqsError, fmt: SqsWireFormat, req_id: &str) -> Response<Full<Bytes>> {
    let status = StatusCode::from_u16(err.code.http_status()).unwrap_or(StatusCode::BAD_REQUEST);
    to_wire_http_error(
        &WireError {
            status,
            aws_code: err.code.aws_code(),
            short_type: short_type_name(err.code),
            fault: err.code.fault_type(),
            message: &err.message,
        },
        fmt,
        req_id,
    )
}

/// Build a wire-negotiated `429 Too Many Requests` (`RequestThrottled`) response with
/// `Retry-After` for both `awsJson1_0` (`x-amzn-query-error: RequestThrottled;Sender`)
/// and Query XML (`<Code>RequestThrottled</Code>`).
pub fn throttled_error_response(
    message: &str,
    retry_after_secs: u64,
    fmt: SqsWireFormat,
    req_id: &str,
) -> Response<Full<Bytes>> {
    let mut resp = to_wire_http_error(
        &WireError {
            status: StatusCode::TOO_MANY_REQUESTS,
            aws_code: "RequestThrottled",
            short_type: "RequestThrottled",
            fault: "Sender",
            message,
        },
        fmt,
        req_id,
    );
    if let Ok(val) = header::HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
    resp
}

/// Convert a pre-auth [`BodyCollectError`] into a wire-formatted SQS HTTP error response
/// using canonical HTTP status codes (`408`, `413`, `400`, `429`).
pub fn body_collect_error_response(
    err: BodyCollectError,
    fmt: SqsWireFormat,
    req_id: &str,
) -> Response<Full<Bytes>> {
    let status = StatusCode::from_u16(err.request_status()).unwrap_or(StatusCode::BAD_REQUEST);
    let (aws_code, short_type, message) = match err {
        BodyCollectError::Read(BodyReadError::TimedOut) => (
            "RequestTimeout",
            "RequestTimeout",
            "Request body read timed out",
        ),
        BodyCollectError::Read(BodyReadError::TooLarge) => (
            "OverLimit",
            "OverLimit",
            "Request body exceeds maximum gateway limit",
        ),
        BodyCollectError::Read(BodyReadError::StreamFailed) => (
            "InvalidParameterValue",
            "InvalidParameterValue",
            "Failed to read request body",
        ),
        BodyCollectError::BudgetExhausted => (
            "OverLimit",
            "OverLimit",
            "Gateway in-flight request body memory budget exhausted",
        ),
    };
    to_wire_http_error(
        &WireError {
            status,
            aws_code,
            short_type,
            fault: "Sender",
            message,
        },
        fmt,
        req_id,
    )
}

const fn short_type_name(code: SqsErrorCode) -> &'static str {
    match code {
        SqsErrorCode::NonExistentQueue => "QueueDoesNotExist",
        SqsErrorCode::QueueNameExists => "QueueNameExists",
        SqsErrorCode::QueueDeletedRecently => "QueueDeletedRecently",
        SqsErrorCode::PurgeQueueInProgress => "PurgeQueueInProgress",
        SqsErrorCode::ReceiptHandleIsInvalid => "ReceiptHandleIsInvalid",
        SqsErrorCode::MessageNotInflight => "MessageNotInflight",
        SqsErrorCode::InvalidMessageContents => "InvalidMessageContents",
        SqsErrorCode::InvalidAttributeName => "InvalidAttributeName",
        SqsErrorCode::InvalidAttributeValue => "InvalidAttributeValue",
        SqsErrorCode::InvalidParameterValue => "InvalidParameterValue",
        SqsErrorCode::MissingParameter => "MissingParameter",
        SqsErrorCode::InvalidBatchEntryId => "InvalidBatchEntryId",
        SqsErrorCode::EmptyBatchRequest => "EmptyBatchRequest",
        SqsErrorCode::TooManyEntriesInBatchRequest => "TooManyEntriesInBatchRequest",
        SqsErrorCode::BatchEntryIdsNotDistinct => "BatchEntryIdsNotDistinct",
        SqsErrorCode::BatchRequestTooLong => "BatchRequestTooLong",
        SqsErrorCode::OverLimit => "OverLimit",
        SqsErrorCode::UnsupportedOperation => "UnsupportedOperation",
        SqsErrorCode::InvalidAction => "InvalidAction",
        SqsErrorCode::InvalidIdFormat => "InvalidIdFormat",
        SqsErrorCode::ResourceNotFoundException => "ResourceNotFoundException",
        SqsErrorCode::AccessDenied => "AccessDeniedException",
        SqsErrorCode::InternalError => "InternalError",
    }
}
