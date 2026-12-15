//! Typed, safely loggable public AWS API failures.

use super::credentials::CredentialError;
use crate::http_client::{HttpClientError, HttpResponse};
use contracts::{public_api::ServiceId, sqs::SqsErrorCode};
use http::{HeaderMap, StatusCode};
use std::fmt;

const SQS_NON_EXISTENT_QUEUE: &str = SqsErrorCode::NonExistentQueue.aws_code();
const SQS_QUEUE_NAME_EXISTS: &str = SqsErrorCode::QueueNameExists.aws_code();
const SQS_QUEUE_DELETED_RECENTLY: &str = SqsErrorCode::QueueDeletedRecently.aws_code();
const SQS_PURGE_QUEUE_IN_PROGRESS: &str = SqsErrorCode::PurgeQueueInProgress.aws_code();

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

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::{HeaderName, HeaderValue, header};

    fn response(
        status: StatusCode,
        headers: &[(&str, &str)],
        body: impl Into<Bytes>,
    ) -> HttpResponse {
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            map.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        HttpResponse {
            status,
            headers: map,
            body: body.into(),
        }
    }

    #[test]
    fn decodes_dynamodb_json_10_absence_and_conflict_fixtures() {
        for (wire_type, expected, is_not_found, is_conflict) in [
            (
                "com.amazonaws.dynamodb.v20120810#ResourceNotFoundException",
                AwsErrorCode::ResourceNotFoundException,
                true,
                false,
            ),
            (
                "com.amazonaws.dynamodb.v20120810#ResourceInUseException",
                AwsErrorCode::ResourceInUseException,
                false,
                true,
            ),
            (
                "com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException",
                AwsErrorCode::ConditionalCheckFailedException,
                false,
                true,
            ),
            (
                "com.amazonaws.dynamodb.v20120810#TransactionCanceledException",
                AwsErrorCode::TransactionCanceledException,
                false,
                false,
            ),
            (
                "com.amazonaws.dynamodb.v20120810#TransactionConflictException",
                AwsErrorCode::TransactionConflictException,
                false,
                true,
            ),
            (
                "com.amazonaws.dynamodb.v20120810#IdempotentParameterMismatchException",
                AwsErrorCode::IdempotentParameterMismatchException,
                false,
                true,
            ),
        ] {
            let body = serde_json::json!({
                "__type": wire_type,
                "message": "table already exists or conflicts"
            })
            .to_string();
            let resp = response(
                StatusCode::BAD_REQUEST,
                &[(header::CONTENT_TYPE.as_str(), "application/x-amz-json-1.0")],
                body,
            );
            let err = PublicApiError::from_response(ServiceId::DynamoDb, &resp);
            assert_eq!(
                err,
                PublicApiError::Response {
                    status: StatusCode::BAD_REQUEST,
                    code: expected,
                }
            );
            assert_eq!(expected.is_not_found(), is_not_found);
            assert_eq!(expected.is_conflict(), is_conflict);
            assert!(!err.retryable());
        }
    }

    #[test]
    fn leaves_dynamodb_transaction_cancellation_unclassified() {
        for reason in [
            "ValidationError",
            "ProvisionedThroughputExceeded",
            "TransactionConflict",
            "ConditionalCheckFailed",
        ] {
            // The gateway uses the same top-level code for each of these
            // distinct per-item failures. Only the top-level code is retained.
            let body = serde_json::json!({
                "__type": "com.amazonaws.dynamodb.v20120810#TransactionCanceledException",
                "message": "Transaction cancelled",
                "CancellationReasons": [
                    {"Code": "None"},
                    {"Code": reason, "Message": "item rejected"}
                ]
            })
            .to_string();
            let resp = response(
                StatusCode::BAD_REQUEST,
                &[(header::CONTENT_TYPE.as_str(), "application/x-amz-json-1.0")],
                body,
            );
            let error = PublicApiError::from_response(ServiceId::DynamoDb, &resp);
            let PublicApiError::Response { status, code } = error else {
                panic!("expected response error for {reason}, got {error:?}");
            };
            assert_eq!(status, StatusCode::BAD_REQUEST, "{reason}");
            assert_eq!(code, AwsErrorCode::TransactionCanceledException, "{reason}");
            assert!(!code.is_conflict(), "{reason}");
            assert!(!code.is_not_found(), "{reason}");
            assert!(!code.is_throttling(), "{reason}");
        }
    }

    #[test]
    fn decodes_sqs_json_10_and_query_xml_fixtures() {
        let cases = [
            (
                SqsErrorCode::NonExistentQueue,
                "QueueDoesNotExist",
                AwsErrorCode::QueueDoesNotExist,
                true,
                false,
            ),
            (
                SqsErrorCode::QueueNameExists,
                "QueueNameExists",
                AwsErrorCode::QueueNameExists,
                false,
                true,
            ),
            (
                SqsErrorCode::QueueDeletedRecently,
                "QueueDeletedRecently",
                AwsErrorCode::QueueDeletedRecently,
                false,
                true,
            ),
            (
                SqsErrorCode::PurgeQueueInProgress,
                "PurgeQueueInProgress",
                AwsErrorCode::PurgeQueueInProgress,
                false,
                true,
            ),
        ];

        for (sqs_code, short_type, expected, is_not_found, is_conflict) in cases {
            let status = StatusCode::from_u16(sqs_code.http_status()).unwrap();
            let query_error_hdr = format!("{};{}", sqs_code.aws_code(), sqs_code.fault_type());

            // 1. SQS awsJson1_0 with both x-amzn-query-error and JSON __type.
            let json_body = serde_json::json!({
                "__type": short_type,
                "message": "queue failure detail"
            })
            .to_string();
            let json_resp = response(
                status,
                &[
                    (header::CONTENT_TYPE.as_str(), "application/x-amz-json-1.0"),
                    ("x-amzn-query-error", &query_error_hdr),
                ],
                json_body.clone(),
            );
            assert_eq!(
                PublicApiError::from_response(ServiceId::Sqs, &json_resp),
                PublicApiError::Response {
                    status,
                    code: expected,
                }
            );

            // 2. SQS awsJson1_0 body only (without x-amzn-query-error header).
            let json_body_only = response(
                status,
                &[(header::CONTENT_TYPE.as_str(), "application/x-amz-json-1.0")],
                json_body,
            );
            assert_eq!(
                PublicApiError::from_response(ServiceId::Sqs, &json_body_only),
                PublicApiError::Response {
                    status,
                    code: expected,
                }
            );

            // 3. SQS Legacy Query XML (<ErrorResponse><Error><Code>...).
            let xml_body = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<ErrorResponse xmlns=\"http://queue.amazonaws.com/doc/2012-11-05/\">\
<Error>\
<Type>{}</Type>\
<Code>{}</Code>\
<Message>queue failure detail</Message>\
<Detail/>\
</Error>\
<RequestId>req-1</RequestId>\
</ErrorResponse>",
                sqs_code.fault_type(),
                sqs_code.aws_code()
            );
            let xml_resp = response(
                status,
                &[(header::CONTENT_TYPE.as_str(), "text/xml; charset=utf-8")],
                xml_body,
            );
            assert_eq!(
                PublicApiError::from_response(ServiceId::Sqs, &xml_resp),
                PublicApiError::Response {
                    status,
                    code: expected,
                }
            );
            assert_eq!(expected.is_not_found(), is_not_found);
            assert_eq!(expected.is_conflict(), is_conflict);
        }
    }

    #[test]
    fn decodes_s3_ecr_lambda_rds_and_id_vault_fixtures() {
        // S3 REST XML absence & conflict.
        for (xml_code, expected) in [
            ("NoSuchBucket", AwsErrorCode::NoSuchBucket),
            ("NoSuchKey", AwsErrorCode::NoSuchKey),
            ("NoSuchBucketPolicy", AwsErrorCode::NoSuchBucketPolicy),
            ("BucketAlreadyExists", AwsErrorCode::BucketAlreadyExists),
            (
                "BucketAlreadyOwnedByYou",
                AwsErrorCode::BucketAlreadyOwnedByYou,
            ),
            ("BucketNotEmpty", AwsErrorCode::BucketNotEmpty),
            ("PreconditionFailed", AwsErrorCode::PreconditionFailed),
            ("OperationAborted", AwsErrorCode::OperationAborted),
        ] {
            let xml = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{xml_code}</Code><Message>detail</Message></Error>"
            );
            let resp = response(
                StatusCode::CONFLICT,
                &[(header::CONTENT_TYPE.as_str(), "application/xml")],
                xml,
            );
            assert_eq!(
                PublicApiError::from_response(ServiceId::S3, &resp),
                PublicApiError::Response {
                    status: StatusCode::CONFLICT,
                    code: expected,
                }
            );
        }

        // S3 HEAD 404 with empty body maps to NotFound.
        let s3_head_404 = response(StatusCode::NOT_FOUND, &[], Bytes::new());
        assert_eq!(
            PublicApiError::from_response(ServiceId::S3, &s3_head_404),
            PublicApiError::Response {
                status: StatusCode::NOT_FOUND,
                code: AwsErrorCode::NotFound,
            }
        );

        // Lambda & RDS Data REST JSON via x-amzn-errortype.
        let lambda_conflict = response(
            StatusCode::CONFLICT,
            &[
                (header::CONTENT_TYPE.as_str(), "application/json"),
                (
                    "x-amzn-errortype",
                    "ResourceConflictException:http://internal.amazon.com/coral/",
                ),
            ],
            r#"{"message":"function already exists"}"#,
        );
        assert_eq!(
            PublicApiError::from_response(ServiceId::Lambda, &lambda_conflict),
            PublicApiError::Response {
                status: StatusCode::CONFLICT,
                code: AwsErrorCode::ResourceConflictException,
            }
        );
        let rds_not_found = response(
            StatusCode::NOT_FOUND,
            &[
                (header::CONTENT_TYPE.as_str(), "application/json"),
                ("x-amzn-errortype", "NotFoundException"),
            ],
            r#"{"message":"cluster missing"}"#,
        );
        assert_eq!(
            PublicApiError::from_response(ServiceId::RdsData, &rds_not_found),
            PublicApiError::Response {
                status: StatusCode::NOT_FOUND,
                code: AwsErrorCode::NotFoundException,
            }
        );

        // ECR JSON 1.1 absence & conflict.
        let ecr_exists = response(
            StatusCode::BAD_REQUEST,
            &[(header::CONTENT_TYPE.as_str(), "application/x-amz-json-1.1")],
            r#"{"__type":"RepositoryAlreadyExistsException","message":"exists"}"#,
        );
        assert_eq!(
            PublicApiError::from_response(ServiceId::Ecr, &ecr_exists),
            PublicApiError::Response {
                status: StatusCode::BAD_REQUEST,
                code: AwsErrorCode::RepositoryAlreadyExistsException,
            }
        );
        let ecr_missing = response(
            StatusCode::BAD_REQUEST,
            &[(header::CONTENT_TYPE.as_str(), "application/x-amz-json-1.1")],
            r#"{"__type":"RepositoryNotFoundException","message":"missing"}"#,
        );
        assert_eq!(
            PublicApiError::from_response(ServiceId::Ecr, &ecr_missing),
            PublicApiError::Response {
                status: StatusCode::BAD_REQUEST,
                code: AwsErrorCode::RepositoryNotFoundException,
            }
        );

        // SecretsManager / KMS (id-vault) conflict & native PKI/SSH conflict.
        let sm_exists = response(
            StatusCode::CONFLICT,
            &[(header::CONTENT_TYPE.as_str(), "application/x-amz-json-1.1")],
            r#"{"__type":"ResourceExistsException","message":"secret exists"}"#,
        );
        assert_eq!(
            PublicApiError::from_response(ServiceId::SecretsManager, &sm_exists),
            PublicApiError::Response {
                status: StatusCode::CONFLICT,
                code: AwsErrorCode::ResourceExistsException,
            }
        );
        let pki_conflict = response(
            StatusCode::CONFLICT,
            &[(header::CONTENT_TYPE.as_str(), "application/json")],
            r#"{"__type":"Conflict","message":"role exists"}"#,
        );
        assert_eq!(
            PublicApiError::from_response(ServiceId::Pki, &pki_conflict),
            PublicApiError::Response {
                status: StatusCode::CONFLICT,
                code: AwsErrorCode::Conflict,
            }
        );

        // Non-JSON/non-XML proxy responses do not misparse HTML and never leak body text.
        let html_proxy = response(
            StatusCode::BAD_GATEWAY,
            &[(header::CONTENT_TYPE.as_str(), "text/html; charset=utf-8")],
            "<html><Error><Code>NoSuchBucket</Code></Error>secret-leak-marker</html>",
        );
        let html_err = PublicApiError::from_response(ServiceId::S3, &html_proxy);
        assert_eq!(
            html_err,
            PublicApiError::Response {
                status: StatusCode::BAD_GATEWAY,
                code: AwsErrorCode::Unknown,
            }
        );
        assert!(!format!("{html_err:?} {html_err}").contains("secret-leak-marker"));
    }
}
