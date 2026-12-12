//! Centralized DynamoDB JSON 1.0 (`application/x-amz-json-1.0`) error mapper.

use bytes::Bytes;
use contracts::table::TableConflictReason;
use gateway_kit::http::BodyCollectError;
use http::{Response, StatusCode, header};
use http_body_util::Full;
use model::Error;
use serde::Serialize;
use streaming::http::BodyReadError;

pub const DYNAMO_JSON_CONTENT_TYPE: &str = "application/x-amz-json-1.0";
const DYNAMO_TYPE_PREFIX: &str = "com.amazonaws.dynamodb.v20120810#";

/// Standard DynamoDB exception codes returned in `__type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DynamoErrorCode {
    ValidationException,
    ResourceNotFoundException,
    ResourceInUseException,
    ConditionalCheckFailedException,
    TransactionCanceledException,
    TransactionConflictException,
    IdempotentParameterMismatchException,
    ProvisionedThroughputExceededException,
    ThrottlingException,
    AccessDeniedException,
    UnrecognizedClientException,
    InvalidSignatureException,
    ExpiredIteratorException,
    TrimmedDataAccessException,
    LimitExceededException,
    InternalServerError,
}

impl DynamoErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ValidationException => "ValidationException",
            Self::ResourceNotFoundException => "ResourceNotFoundException",
            Self::ResourceInUseException => "ResourceInUseException",
            Self::ConditionalCheckFailedException => "ConditionalCheckFailedException",
            Self::TransactionCanceledException => "TransactionCanceledException",
            Self::TransactionConflictException => "TransactionConflictException",
            Self::IdempotentParameterMismatchException => "IdempotentParameterMismatchException",
            Self::ProvisionedThroughputExceededException => {
                "ProvisionedThroughputExceededException"
            }
            Self::ThrottlingException => "ThrottlingException",
            Self::AccessDeniedException => "AccessDeniedException",
            Self::UnrecognizedClientException => "UnrecognizedClientException",
            Self::InvalidSignatureException => "InvalidSignatureException",
            Self::ExpiredIteratorException => "ExpiredIteratorException",
            Self::TrimmedDataAccessException => "TrimmedDataAccessException",
            Self::LimitExceededException => "LimitExceededException",
            Self::InternalServerError => "InternalServerError",
        }
    }

    /// DynamoDB exception code for a classified table `Conflict` outside `TransactWriteItems`.
    ///
    /// `Unavailable` (transient replica/routing state, or an unrecognized text) is a retryable
    /// `InternalServerError`, never a definite client-side failure.
    pub const fn for_conflict(reason: TableConflictReason) -> Self {
        match reason {
            TableConflictReason::ResourceInUse => Self::ResourceInUseException,
            TableConflictReason::IdempotencyMismatch => Self::IdempotentParameterMismatchException,
            TableConflictReason::ConditionFailed => Self::ConditionalCheckFailedException,
            TableConflictReason::TransactionConflict => Self::TransactionConflictException,
            TableConflictReason::Unavailable => Self::InternalServerError,
        }
    }

    pub fn wire_type(self) -> String {
        format!("{DYNAMO_TYPE_PREFIX}{}", self.as_str())
    }

    pub const fn http_status(self) -> StatusCode {
        match self {
            Self::InternalServerError => StatusCode::INTERNAL_SERVER_ERROR,
            Self::ThrottlingException => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::BAD_REQUEST,
        }
    }
}

/// `CancellationReasons[].Code` of a `TransactionCanceledException` (DynamoDB
/// `TransactWriteItems` API reference).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancellationCode {
    /// The item did not cause the cancellation.
    None,
    /// The item's condition expression evaluated false.
    ConditionalCheckFailed,
    /// Another transaction or a transient state change conflicted with the item.
    TransactionConflict,
    /// The item exceeded the provisioned throughput.
    ProvisionedThroughputExceeded,
    /// The item failed validation.
    ValidationError,
}

impl CancellationCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::ConditionalCheckFailed => "ConditionalCheckFailed",
            Self::TransactionConflict => "TransactionConflict",
            Self::ProvisionedThroughputExceeded => "ProvisionedThroughputExceeded",
            Self::ValidationError => "ValidationError",
        }
    }

    /// Cancellation code of a table `Conflict` inside `TransactWriteItems`, or `None` when the
    /// spec reports that conflict as a request-level exception ([`DynamoErrorCode::for_conflict`]):
    /// `ResourceInUse` and `IdempotentParameterMismatch` are not per-item reasons.
    ///
    /// `ConditionalCheckFailed` is reserved for a condition that evaluated false; concurrent
    /// transactions and transient state conflicts are `TransactionConflict`. A `Conflict` is a
    /// definite rejection, so reporting the transaction as canceled is never optimistic.
    pub const fn for_conflict(reason: TableConflictReason) -> Option<Self> {
        match reason {
            TableConflictReason::ConditionFailed => Some(Self::ConditionalCheckFailed),
            TableConflictReason::TransactionConflict | TableConflictReason::Unavailable => {
                Some(Self::TransactionConflict)
            }
            TableConflictReason::ResourceInUse | TableConflictReason::IdempotencyMismatch => None,
        }
    }
}

/// Per-item reason inside a `TransactionCanceledException` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CancellationReason {
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Structured gateway error mapped to DynamoDB JSON 1.0 wire responses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamoError {
    pub code: DynamoErrorCode,
    pub message: String,
    pub cancellation_reasons: Vec<CancellationReason>,
}

impl DynamoError {
    pub fn new(code: DynamoErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            cancellation_reasons: Vec::new(),
        }
    }

    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(DynamoErrorCode::ValidationException, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(DynamoErrorCode::ResourceNotFoundException, message)
    }

    pub fn throughput_exceeded(message: impl Into<String>) -> Self {
        Self::new(
            DynamoErrorCode::ProvisionedThroughputExceededException,
            message,
        )
    }

    pub fn access_denied(message: impl Into<String>) -> Self {
        Self::new(DynamoErrorCode::AccessDeniedException, message)
    }

    pub fn transaction_canceled(
        message: impl Into<String>,
        reasons: Vec<CancellationReason>,
    ) -> Self {
        Self {
            code: DynamoErrorCode::TransactionCanceledException,
            message: message.into(),
            cancellation_reasons: reasons,
        }
    }

    /// Build a `TransactionCanceledException` with index-aligned `CancellationReasons`
    /// (`None` for non-failing slots and the reported code/message for each failing index).
    pub fn transaction_canceled_for_reasons(
        total_items: usize,
        failures: &[(usize, CancellationCode, String)],
    ) -> Self {
        let mut reasons = vec![
            CancellationReason {
                code: CancellationCode::None.as_str().to_owned(),
                message: None,
            };
            total_items
        ];
        for (idx, code, msg) in failures {
            if let Some(slot) = reasons.get_mut(*idx) {
                *slot = CancellationReason {
                    code: code.as_str().to_owned(),
                    message: Some(msg.clone()),
                };
            }
        }
        let (first_code, first_msg) = failures.first().map_or(
            (
                CancellationCode::TransactionConflict,
                "unknown cancellation",
            ),
            |(_, c, m)| (*c, m.as_str()),
        );
        Self::transaction_canceled(
            format!(
                "Transaction cancelled, please refer cancellation reasons for specific reasons [{}: {first_msg}]",
                first_code.as_str()
            ),
            reasons,
        )
    }
}

#[derive(Serialize)]
struct ErrorWireBody<'a> {
    __type: String,
    message: &'a str,
    #[serde(rename = "CancellationReasons", skip_serializing_if = "slice_is_empty")]
    cancellation_reasons: &'a [CancellationReason],
    #[serde(rename = "RequestId", skip_serializing_if = "str::is_empty")]
    request_id: &'a str,
}

fn slice_is_empty<T>(s: &&[T]) -> bool {
    s.is_empty()
}

/// Centralized mapper translating domain `model::Error` and gateway failures into HTTP responses.
pub struct DynamoErrorMapper;

impl DynamoErrorMapper {
    pub fn from_model_error(err: Error) -> DynamoError {
        match err {
            Error::InvalidArgument(msg) => DynamoError::validation(msg),
            Error::NotFound => DynamoError::not_found("Requested resource not found"),
            Error::Unauthorized => DynamoError::access_denied("Access denied"),
            Error::Conflict(msg) => DynamoError::new(
                DynamoErrorCode::for_conflict(TableConflictReason::classify(&msg)),
                msg,
            ),
            err @ Error::DatasetRetiring => {
                DynamoError::new(DynamoErrorCode::ResourceInUseException, err.to_string())
            }
            err @ Error::FeatureNotActive => {
                DynamoError::new(DynamoErrorCode::InternalServerError, err.to_string())
            }
            Error::ResourceExhausted(msg) => DynamoError::throughput_exceeded(msg),
            Error::Corruption(msg) | Error::OutcomeUnknown(msg) => {
                DynamoError::new(DynamoErrorCode::InternalServerError, msg)
            }
            Error::Io(e) => DynamoError::new(DynamoErrorCode::InternalServerError, e.to_string()),
            Error::Backend(e) => {
                DynamoError::new(DynamoErrorCode::InternalServerError, e.to_string())
            }
        }
    }

    pub fn to_json_bytes_with_request_id(err: &DynamoError, request_id: &str) -> Vec<u8> {
        let body = ErrorWireBody {
            __type: err.code.wire_type(),
            message: &err.message,
            cancellation_reasons: &err.cancellation_reasons,
            request_id,
        };
        serde_json::to_vec(&body).unwrap_or_else(|_| {
            br#"{"__type":"com.amazonaws.dynamodb.v20120810#InternalServerError","message":"error serialization failed"}"#.to_vec()
        })
    }

    pub fn to_http_response(err: &DynamoError, request_id: &str) -> Response<Full<Bytes>> {
        Self::to_http_response_with_status(err, err.code.http_status(), request_id)
    }

    /// Map a pre-admission [`BodyCollectError`] to a DynamoDB JSON 1.0 response using canonical
    /// HTTP status codes (`408`, `413`, `400`, `429`).
    pub fn body_collect_error_response(
        err: BodyCollectError,
        request_id: &str,
    ) -> Response<Full<Bytes>> {
        let status = StatusCode::from_u16(err.request_status()).unwrap_or(StatusCode::BAD_REQUEST);
        let dynamo_err = match err {
            BodyCollectError::Read(BodyReadError::TimedOut) => {
                DynamoError::throughput_exceeded("request body read timed out")
            }
            BodyCollectError::Read(BodyReadError::TooLarge) => {
                DynamoError::validation("request body exceeds max_body_bytes")
            }
            BodyCollectError::Read(BodyReadError::StreamFailed) => {
                DynamoError::validation("failed to read request body")
            }
            BodyCollectError::BudgetExhausted => DynamoError::throughput_exceeded(
                "gateway in-flight request body memory budget exhausted",
            ),
        };
        Self::to_http_response_with_status(&dynamo_err, status, request_id)
    }

    fn to_http_response_with_status(
        err: &DynamoError,
        status: StatusCode,
        request_id: &str,
    ) -> Response<Full<Bytes>> {
        let payload = Self::to_json_bytes_with_request_id(err, request_id);
        let mut resp = Response::new(Full::new(Bytes::from(payload)));
        *resp.status_mut() = status;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static(DYNAMO_JSON_CONTENT_TYPE),
        );
        if let Ok(val) = header::HeaderValue::from_str(request_id) {
            resp.headers_mut().insert("x-amzn-requestid", val);
        }
        resp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_input_maps_to_validation_exception_400() {
        let mapped = DynamoErrorMapper::from_model_error(Error::invalid_input(
            "invalid filter",
            "line 1 column 5",
        ));
        assert_eq!(mapped.code, DynamoErrorCode::ValidationException);
        assert_eq!(mapped.code.http_status(), StatusCode::BAD_REQUEST);
        assert_eq!(mapped.message, "invalid filter: line 1 column 5");
    }

    #[test]
    fn history_write_validation_and_resource_exhaustion_keep_distinct_wire_codes() {
        let item = "item too large for a history-bearing write on this table: row-00";
        let validation = DynamoErrorMapper::from_model_error(Error::InvalidArgument(item.into()));
        assert_eq!(validation.code, DynamoErrorCode::ValidationException);
        assert_eq!(validation.message, item);

        for detail in ["raw write batch exceeds appended-page budget", "disk full"] {
            let exhausted = DynamoErrorMapper::from_model_error(Error::resource_exhausted(detail));
            assert_eq!(
                exhausted.code,
                DynamoErrorCode::ProvisionedThroughputExceededException
            );
            assert_eq!(exhausted.message, detail);
        }
    }

    #[test]
    fn conflicts_map_through_the_single_table_conflict_classifier() {
        use contracts::table::{ConditionCheck, TableConflict, TableId};
        for (error, code) in [
            (
                Error::Conflict(contracts::table::table_name_exists_message("orders").into()),
                DynamoErrorCode::ResourceInUseException,
            ),
            (
                Error::Conflict(contracts::table::table_id_exists_message(TableId(3)).into()),
                DynamoErrorCode::ResourceInUseException,
            ),
            (
                contracts::table::branch_not_active("b1"),
                DynamoErrorCode::ResourceInUseException,
            ),
            (
                TableConflict::ClientRequestTokenReused.into(),
                DynamoErrorCode::IdempotentParameterMismatchException,
            ),
            (
                TableConflict::Condition(ConditionCheck::Put).into(),
                DynamoErrorCode::ConditionalCheckFailedException,
            ),
            (
                TableConflict::ItemLocked.into(),
                DynamoErrorCode::TransactionConflictException,
            ),
            (
                TableConflict::TransactionAborted.into(),
                DynamoErrorCode::TransactionConflictException,
            ),
            (
                TableConflict::ReplicaIsFollower.into(),
                DynamoErrorCode::InternalServerError,
            ),
            (
                TableConflict::SnapshotReleased.into(),
                DynamoErrorCode::InternalServerError,
            ),
            (
                contracts::table::partition_out_of_split_range(TableId(3), 2),
                DynamoErrorCode::InternalServerError,
            ),
            (
                Error::Conflict("some unrecognized conflict".into()),
                DynamoErrorCode::InternalServerError,
            ),
        ] {
            let message = error.message().unwrap_or_default().to_owned();
            let mapped = DynamoErrorMapper::from_model_error(error);
            assert_eq!(mapped.code, code, "{message}");
            assert_eq!(mapped.message, message);
        }
    }

    /// Every fixed-text table conflict has exactly one exception and, when the spec allows it,
    /// one cancellation code; condition failures are the only `ConditionalCheckFailed`.
    #[test]
    fn every_table_conflict_has_one_exception_and_cancellation_mapping() {
        use contracts::table::{TableConflict, TableConflictReason};
        for conflict in contracts::table::TableConflict::ALL {
            let reason = conflict.reason();
            let exception = DynamoErrorCode::for_conflict(reason);
            let cancel = CancellationCode::for_conflict(reason);
            let is_condition = matches!(conflict, TableConflict::Condition(_));
            assert_eq!(
                exception == DynamoErrorCode::ConditionalCheckFailedException,
                is_condition,
                "{conflict:?}"
            );
            assert_eq!(
                cancel == Some(CancellationCode::ConditionalCheckFailed),
                is_condition,
                "{conflict:?}"
            );
            match reason {
                TableConflictReason::ResourceInUse | TableConflictReason::IdempotencyMismatch => {
                    assert_eq!(cancel, None, "{conflict:?}")
                }
                _ => assert!(cancel.is_some(), "{conflict:?}"),
            }
        }
        assert_eq!(
            CancellationCode::for_conflict(TableConflictReason::IdempotencyMismatch),
            None
        );
        assert_eq!(
            DynamoErrorCode::for_conflict(TableConflictReason::IdempotencyMismatch),
            DynamoErrorCode::IdempotentParameterMismatchException
        );
    }

    /// Branch-scoped errors map exactly like the direct path.
    #[test]
    fn branch_rpc_errors_map_like_direct_errors() {
        use contracts::table::{BranchRpcError, ConditionCheck, TableConflict};
        let direct = [
            Error::from(TableConflict::Condition(ConditionCheck::Put)),
            Error::InvalidArgument("bad key".into()),
            Error::NotFound,
            Error::Unauthorized,
            Error::ResourceExhausted("busy".into()),
            Error::OutcomeUnknown("lost".into()),
            Error::Io(std::io::Error::other("io")),
        ];
        for err in direct {
            let wire = BranchRpcError::from_model(&err);
            let expected = DynamoErrorMapper::from_model_error(err.duplicate());
            assert_eq!(
                DynamoErrorMapper::from_model_error(wire.into_model()),
                expected,
                "{err:?}"
            );
        }
    }

    #[tokio::test]
    async fn access_denied_error_body_includes_request_id() {
        use http_body_util::BodyExt;

        let req_id = contracts::RequestId::try_new().unwrap().to_string();
        let resp =
            DynamoErrorMapper::to_http_response(&DynamoError::access_denied("denied"), &req_id);
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            resp.headers()
                .get("x-amzn-requestid")
                .and_then(|v| v.to_str().ok()),
            Some(req_id.as_str())
        );
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(
            parsed["__type"]
                .as_str()
                .unwrap()
                .ends_with("AccessDeniedException")
        );
        assert_eq!(parsed["RequestId"], req_id);
    }
}
