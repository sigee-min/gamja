//! AWS Lambda exception taxonomy and its HTTP mapping.

use http::StatusCode;
use model::{Error, ErrorKind};
use std::fmt;

pub type FunctionResult<T> = Result<T, FunctionError>;

const INTERNAL_MESSAGE: &str = "The service encountered an internal error. Please try again later.";

/// AWS Lambda API exception. The payload is the client-visible message, except for
/// [`FunctionError::Service`], whose detail is for operator logs only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FunctionError {
    InvalidParameterValue(String),
    RequestTooLarge(String),
    ResourceNotFound(String),
    InvocationNotFound(String),
    ResourceConflict(String),
    PreconditionFailed(String),
    AccessDenied(String),
    TooManyRequests(String),
    CodeStorageExceeded(String),
    /// Internal failure. After a write this also means the outcome is unknown.
    Service(String),
}

impl FunctionError {
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::InvalidParameterValue(message.into())
    }

    /// Exception name sent in `x-amzn-errortype`.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidParameterValue(_) => "InvalidParameterValueException",
            Self::RequestTooLarge(_) => "RequestTooLargeException",
            Self::ResourceNotFound(_) => "ResourceNotFoundException",
            Self::InvocationNotFound(_) => "InvocationNotFoundException",
            Self::ResourceConflict(_) => "ResourceConflictException",
            Self::PreconditionFailed(_) => "PreconditionFailedException",
            Self::AccessDenied(_) => "AccessDeniedException",
            Self::TooManyRequests(_) => "TooManyRequestsException",
            Self::CodeStorageExceeded(_) => "CodeStorageExceededException",
            Self::Service(_) => "ServiceException",
        }
    }

    pub const fn status(&self) -> StatusCode {
        match self {
            Self::InvalidParameterValue(_) | Self::CodeStorageExceeded(_) => {
                StatusCode::BAD_REQUEST
            }
            Self::RequestTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::ResourceNotFound(_) | Self::InvocationNotFound(_) => StatusCode::NOT_FOUND,
            Self::ResourceConflict(_) => StatusCode::CONFLICT,
            Self::PreconditionFailed(_) => StatusCode::PRECONDITION_FAILED,
            Self::AccessDenied(_) => StatusCode::FORBIDDEN,
            Self::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::Service(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Message safe to return to the caller.
    pub fn public_message(&self) -> &str {
        match self {
            Self::Service(_) => INTERNAL_MESSAGE,
            _ => self.detail(),
        }
    }

    /// Full detail for operator logs.
    pub fn detail(&self) -> &str {
        match self {
            Self::InvalidParameterValue(m)
            | Self::RequestTooLarge(m)
            | Self::ResourceNotFound(m)
            | Self::InvocationNotFound(m)
            | Self::ResourceConflict(m)
            | Self::PreconditionFailed(m)
            | Self::AccessDenied(m)
            | Self::TooManyRequests(m)
            | Self::CodeStorageExceeded(m)
            | Self::Service(m) => m,
        }
    }

    /// Whether a failed write is known not to have taken effect.
    pub(crate) const fn is_definite_rejection(&self) -> bool {
        !matches!(self, Self::Service(_))
    }
}

impl fmt::Display for FunctionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.detail())
    }
}

impl std::error::Error for FunctionError {}

impl From<Error> for FunctionError {
    fn from(error: Error) -> Self {
        let message = error
            .message()
            .map_or_else(|| error.to_string(), str::to_owned);
        match error.kind() {
            ErrorKind::Unauthorized => Self::AccessDenied(message),
            ErrorKind::InvalidArgument => Self::InvalidParameterValue(message),
            ErrorKind::NotFound => Self::ResourceNotFound(message),
            ErrorKind::Conflict => Self::ResourceConflict(message),
            ErrorKind::ResourceExhausted => Self::TooManyRequests(message),
            ErrorKind::Corruption
            | ErrorKind::OutcomeUnknown
            | ErrorKind::Io
            | ErrorKind::Backend => Self::Service(message),
        }
    }
}
