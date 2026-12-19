//! Typed, safely loggable public AWS API failures.

use super::credentials::CredentialError;
use crate::http_client::{HttpClientError, HttpResponse};
use contracts::public_api::ServiceId;
use http::{HeaderMap, StatusCode};
use std::fmt;

// Wire error strings matching `contracts::sqs::SqsErrorCode::aws_code()` (keeps `public-client`
// free of the `sqs`/`table` feature dependency).
const SQS_NON_EXISTENT_QUEUE: &str = "AWS.SimpleQueueService.NonExistentQueue";
const SQS_QUEUE_NAME_EXISTS: &str = "QueueAlreadyExists";
const SQS_QUEUE_DELETED_RECENTLY: &str = "AWS.SimpleQueueService.QueueDeletedRecently";
const SQS_PURGE_QUEUE_IN_PROGRESS: &str = "AWS.SimpleQueueService.PurgeQueueInProgress";

/// The error codes needed by reconciliation drivers. Unknown wire codes stay
/// opaque: never propagate an untrusted response body or message into logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AwsErrorCode {
    // Absence / not-found codes
    ResourceNotFoundException,
    NotFoundException,
    NotFound,
    NoSuchBucket,
    NoSuchKey,
    NoSuchBucketPolicy,
    QueueDoesNotExist,
    RepositoryNotFoundException,
    ImageNotFoundException,
    LayersNotFoundException,
    // Conflict / already-exists / precondition codes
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
    QueueNameExists,
    QueueDeletedRecently,
    PurgeQueueInProgress,
    RepositoryAlreadyExistsException,
    RepositoryNotEmptyException,
    ImageTagAlreadyExistsException,
    // Transaction cancellation (ambiguous without per-item reasons)
    TransactionCanceledException,
    // Throttling / capacity codes
    Throttling,
    ThrottlingException,
    TooManyRequestsException,
    RequestLimitExceeded,
    ProvisionedThroughputExceededException,
    SlowDown,
    // Auth / validation codes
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
    Unknown,
}

impl AwsErrorCode {
    pub fn from_wire(raw: &str) -> Self {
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
            "ResourceNotFoundException" => Self::ResourceNotFoundException,
            "NotFoundException" => Self::NotFoundException,
            "NotFound" => Self::NotFound,
            "NoSuchBucket" => Self::NoSuchBucket,
            "NoSuchKey" => Self::NoSuchKey,
            "NoSuchBucketPolicy" => Self::NoSuchBucketPolicy,
            "QueueDoesNotExist" | SQS_NON_EXISTENT_QUEUE => Self::QueueDoesNotExist,
            "RepositoryNotFoundException" => Self::RepositoryNotFoundException,
            "ImageNotFoundException" => Self::ImageNotFoundException,
            "LayersNotFoundException" => Self::LayersNotFoundException,
            "ConflictException" => Self::ConflictException,
            "Conflict" => Self::Conflict,
            "ResourceInUseException" => Self::ResourceInUseException,
            "ResourceAlreadyExistsException" => Self::ResourceAlreadyExistsException,
            "ResourceExistsException" => Self::ResourceExistsException,
            "AlreadyExistsException" => Self::AlreadyExistsException,
            "ResourceConflictException" => Self::ResourceConflictException,
            "ConditionalCheckFailedException" => Self::ConditionalCheckFailedException,
            "TransactionCanceledException" => Self::TransactionCanceledException,
            "TransactionConflictException" => Self::TransactionConflictException,
            "IdempotentParameterMismatchException" => Self::IdempotentParameterMismatchException,
            "PreconditionFailed" => Self::PreconditionFailed,
            "PreconditionFailedException" => Self::PreconditionFailedException,
            "OperationAborted" => Self::OperationAborted,
            "BucketAlreadyExists" => Self::BucketAlreadyExists,
            "BucketAlreadyOwnedByYou" => Self::BucketAlreadyOwnedByYou,
            "BucketNotEmpty" => Self::BucketNotEmpty,
            "QueueNameExists" | SQS_QUEUE_NAME_EXISTS => Self::QueueNameExists,
            "QueueDeletedRecently" | SQS_QUEUE_DELETED_RECENTLY => Self::QueueDeletedRecently,
            "PurgeQueueInProgress" | SQS_PURGE_QUEUE_IN_PROGRESS => Self::PurgeQueueInProgress,
            "RepositoryAlreadyExistsException" => Self::RepositoryAlreadyExistsException,
            "RepositoryNotEmptyException" => Self::RepositoryNotEmptyException,
            "ImageTagAlreadyExistsException" => Self::ImageTagAlreadyExistsException,
            "Throttling" => Self::Throttling,
            "ThrottlingException" => Self::ThrottlingException,
            "TooManyRequestsException" => Self::TooManyRequestsException,
            "RequestLimitExceeded" => Self::RequestLimitExceeded,
            "ProvisionedThroughputExceededException" => {
                Self::ProvisionedThroughputExceededException
            }
            "SlowDown" => Self::SlowDown,
            "AccessDenied" => Self::AccessDenied,
            "AccessDeniedException" => Self::AccessDeniedException,
            "ExpiredToken" => Self::ExpiredToken,
            "InvalidIdentityToken" => Self::InvalidIdentityToken,
            "UnrecognizedClientException" => Self::UnrecognizedClientException,
            "InvalidSignatureException" => Self::InvalidSignatureException,
            "ValidationException" => Self::ValidationException,
            "InvalidParameterException" => Self::InvalidParameterException,
            "InvalidParameterValueException" => Self::InvalidParameterValueException,
            "InvalidParameterValue" => Self::InvalidParameterValue,
            _ => Self::Unknown,
        }
    }

    pub const fn is_not_found(self) -> bool {
        matches!(
            self,
            Self::ResourceNotFoundException
                | Self::NotFoundException
                | Self::NotFound
                | Self::NoSuchBucket
                | Self::NoSuchKey
                | Self::NoSuchBucketPolicy
                | Self::QueueDoesNotExist
                | Self::RepositoryNotFoundException
                | Self::ImageNotFoundException
                | Self::LayersNotFoundException
        )
    }

    /// Whether this top-level code unambiguously identifies a conflict.
    /// Transaction cancellation can also indicate validation or throughput failures,
    /// so its top-level code remains unclassified.
    pub const fn is_conflict(self) -> bool {
        matches!(
            self,
            Self::ConflictException
                | Self::Conflict
                | Self::ResourceInUseException
                | Self::ResourceAlreadyExistsException
                | Self::ResourceExistsException
                | Self::AlreadyExistsException
                | Self::ResourceConflictException
                | Self::ConditionalCheckFailedException
                | Self::TransactionConflictException
                | Self::IdempotentParameterMismatchException
                | Self::PreconditionFailed
                | Self::PreconditionFailedException
                | Self::OperationAborted
                | Self::BucketAlreadyExists
                | Self::BucketAlreadyOwnedByYou
                | Self::BucketNotEmpty
                | Self::QueueNameExists
                | Self::QueueDeletedRecently
                | Self::PurgeQueueInProgress
                | Self::RepositoryAlreadyExistsException
                | Self::RepositoryNotEmptyException
                | Self::ImageTagAlreadyExistsException
        )
    }

    pub const fn is_throttling(self) -> bool {
        matches!(
            self,
            Self::Throttling
                | Self::ThrottlingException
                | Self::TooManyRequestsException
                | Self::RequestLimitExceeded
                | Self::ProvisionedThroughputExceededException
                | Self::SlowDown
        )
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
