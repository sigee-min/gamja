//! Typed, safely loggable public AWS API failures.

use super::credentials::CredentialError;
use crate::http_client::{HttpClientError, HttpResponse};
use contracts::public_api::ServiceId;
use http::{HeaderMap, StatusCode};
use std::fmt;

// One grouped declaration owns variants, accepted wire spellings (including the SQS spellings
// matching `contracts::sqs::SqsErrorCode::aws_code()`, keeping `public-client` free of the
// `sqs`/`table` feature dependency), and const category predicates.
macro_rules! aws_error_codes {
    ($(
        $(#[$doc:meta])*
        $group:ident $(=> $pred:ident)? {
            $($variant:ident $(| $alias:literal)?,)*
        }
    )*) => {
        /// The error codes needed by reconciliation drivers. Unknown wire codes stay
        /// opaque: never propagate an untrusted response body or message into logs.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum AwsErrorCode {
            $($($variant,)*)*
            Unknown,
        }

        impl AwsErrorCode {
            pub fn from_wire(raw: &str) -> Self {
                #[allow(non_upper_case_globals)]
                mod wire {
                    $($(pub const $variant: &str = stringify!($variant);)*)*
                }
                let code = raw
                    .trim()
                    .rsplit('#')
                    .next()
                    .unwrap_or(raw)
                    .split([':', ';'])
                    .next()
                    .unwrap_or(raw)
                    .trim();
                match code {
                    $($(wire::$variant $(| $alias)? => Self::$variant,)*)*
                    _ => Self::Unknown,
                }
            }

            $(aws_error_codes!(@pred $(#[$doc])* $($pred)? { $($variant,)* });)*
        }
    };
    (@pred $(#[$doc:meta])* $pred:ident { $($variant:ident,)* }) => {
        $(#[$doc])*
        pub const fn $pred(self) -> bool {
            matches!(self, $(Self::$variant)|*)
        }
    };
    (@pred $(#[$doc:meta])* { $($variant:ident,)* }) => {};
}

aws_error_codes! {
    not_found => is_not_found {
        ResourceNotFoundException,
        NotFoundException,
        NotFound,
        NoSuchBucket,
        NoSuchKey,
        NoSuchBucketPolicy,
        QueueDoesNotExist | "AWS.SimpleQueueService.NonExistentQueue",
        RepositoryNotFoundException,
        ImageNotFoundException,
        LayersNotFoundException,
    }
    /// Whether this top-level code unambiguously identifies a conflict.
    /// Transaction cancellation can also indicate validation or throughput failures,
    /// so its top-level code remains unclassified.
    conflict => is_conflict {
        ConflictException,
        Conflict,
        ResourceInUseException,
        ResourceAlreadyExistsException,
        ResourceExistsException,
        AlreadyExistsException,
        ResourceConflictException,
        ConditionalCheckFailedException,
        TransactionConflictException,
        IdempotentParameterMismatchException,
        PreconditionFailed,
        PreconditionFailedException,
        OperationAborted,
        BucketAlreadyExists,
        BucketAlreadyOwnedByYou,
        BucketNotEmpty,
        QueueNameExists | "QueueAlreadyExists",
        QueueDeletedRecently | "AWS.SimpleQueueService.QueueDeletedRecently",
        PurgeQueueInProgress | "AWS.SimpleQueueService.PurgeQueueInProgress",
        RepositoryAlreadyExistsException,
        RepositoryNotEmptyException,
        ImageTagAlreadyExistsException,
    }
    ambiguous {
        TransactionCanceledException,
    }
    throttling => is_throttling {
        Throttling,
        ThrottlingException,
        TooManyRequestsException,
        RequestLimitExceeded,
        ProvisionedThroughputExceededException,
        SlowDown,
    }
    other {
        AccessDenied,
        AccessDeniedException,
        ExpiredToken,
        InvalidIdentityToken,
        UnrecognizedClientException,
        InvalidSignatureException,
        ValidationException,
        InvalidParameterException,
        InvalidParameterValueException,
        InvalidParameterValue,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WireProtocol {
    Json,
    Xml,
    Auto,
    Other,
}

fn ends_with_ascii_ignore_case(haystack: &str, suffix: &str) -> bool {
    haystack
        .len()
        .checked_sub(suffix.len())
        .and_then(|start| haystack.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

fn response_wire_protocol(headers: &HeaderMap) -> WireProtocol {
    let Some(raw) = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
    else {
        return WireProtocol::Auto;
    };
    let media_type = raw.split(';').next().unwrap_or(raw).trim();
    if media_type.is_empty() {
        return WireProtocol::Auto;
    }
    if media_type.eq_ignore_ascii_case("application/json")
        || media_type.eq_ignore_ascii_case("application/x-amz-json-1.0")
        || media_type.eq_ignore_ascii_case("application/x-amz-json-1.1")
        || ends_with_ascii_ignore_case(media_type, "+json")
    {
        WireProtocol::Json
    } else if media_type.eq_ignore_ascii_case("text/xml")
        || media_type.eq_ignore_ascii_case("application/xml")
        || ends_with_ascii_ignore_case(media_type, "+xml")
    {
        WireProtocol::Xml
    } else {
        WireProtocol::Other
    }
}

fn known_code(code: AwsErrorCode) -> Option<AwsErrorCode> {
    (code != AwsErrorCode::Unknown).then_some(code)
}

fn parse_header_code(headers: &HeaderMap, name: &str) -> Option<AwsErrorCode> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(AwsErrorCode::from_wire)
        .and_then(known_code)
}

fn parse_json_code(body: &[u8]) -> Option<AwsErrorCode> {
    let doc: serde_json::Value = serde_json::from_slice(body).ok()?;
    ["__type", "code", "Code"]
        .into_iter()
        .find_map(|key| doc.get(key).and_then(serde_json::Value::as_str))
        .map(AwsErrorCode::from_wire)
        .and_then(known_code)
}

fn parse_xml_code(body: &[u8]) -> Option<AwsErrorCode> {
    let doc = xmltree::Element::parse(body).ok()?;
    let error = if doc.name == "Error" {
        &doc
    } else {
        doc.get_child("Error")?
    };
    error
        .get_child("Code")
        .and_then(xmltree::Element::get_text)
        .map(|value| AwsErrorCode::from_wire(&value))
        .and_then(known_code)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportFailure {
    Connect,
    Timeout,
    Exchange,
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicApiError {
    InvalidRequest(&'static str),
    Credentials(Box<CredentialError>),
    Signing,
    Transport(TransportFailure),
    Response {
        status: StatusCode,
        code: AwsErrorCode,
    },
}

impl PublicApiError {
    pub(crate) fn from_transport(error: &HttpClientError) -> Self {
        let kind = match error {
            HttpClientError::Connect(_) => TransportFailure::Connect,
            HttpClientError::Timeout => TransportFailure::Timeout,
            HttpClientError::Transport(_) => TransportFailure::Exchange,
            _ => TransportFailure::Rejected,
        };
        Self::Transport(kind)
    }

    pub(crate) fn from_response(service: ServiceId, response: &HttpResponse) -> Self {
        let code = parse_header_code(&response.headers, "x-amzn-errortype")
            .or_else(|| {
                if service != ServiceId::Kvstore {
                    return None;
                }
                let doc: serde_json::Value = serde_json::from_slice(&response.body).ok()?;
                known_code(AwsErrorCode::from_wire(
                    doc.pointer("/error/code")?.as_str()?,
                ))
            })
            .or_else(|| parse_header_code(&response.headers, "x-amzn-query-error"))
            .or_else(|| match response_wire_protocol(&response.headers) {
                WireProtocol::Json => parse_json_code(&response.body),
                WireProtocol::Xml => parse_xml_code(&response.body),
                WireProtocol::Auto => match service {
                    ServiceId::S3 | ServiceId::Sts => {
                        parse_xml_code(&response.body).or_else(|| parse_json_code(&response.body))
                    }
                    _ => parse_json_code(&response.body).or_else(|| parse_xml_code(&response.body)),
                },
                WireProtocol::Other => None,
            })
            .or_else(|| {
                (service == ServiceId::S3
                    && response.status == StatusCode::NOT_FOUND
                    && response.body.is_empty())
                .then_some(AwsErrorCode::NotFound)
            })
            .unwrap_or(AwsErrorCode::Unknown);
        Self::Response {
            status: response.status,
            code,
        }
    }

    pub fn retryable(&self) -> bool {
        match self {
            Self::Transport(
                TransportFailure::Connect | TransportFailure::Timeout | TransportFailure::Exchange,
            ) => true,
            Self::Response { status, code } => {
                status.is_server_error()
                    || *status == StatusCode::TOO_MANY_REQUESTS
                    || code.is_throttling()
            }
            _ => false,
        }
    }
}

impl fmt::Display for PublicApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(message) => write!(f, "invalid public API request: {message}"),
            Self::Credentials(error) => write!(f, "{error}"),
            Self::Signing => f.write_str("could not sign public API request"),
            Self::Transport(kind) => write!(f, "public API transport failure: {kind:?}"),
            Self::Response { status, code } => write!(f, "public API returned {status}: {code:?}"),
        }
    }
}

impl std::error::Error for PublicApiError {}
