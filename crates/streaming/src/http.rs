//! Bounded HTTP body collection helpers (enabled via the `http` feature).

use bytes::Bytes;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use std::fmt;

/// Error returned when collecting an HTTP body under a byte ceiling fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyReadError {
    /// The body exceeded `max_bytes` (either via size hint or streamed frames).
    TooLarge,
    /// The underlying HTTP body stream returned a frame error before completing.
    StreamFailed,
    /// The body did not arrive completely before the reader's deadline.
    TimedOut,
}

impl BodyReadError {
    /// Fixed description of the failure.
    pub const fn message(self) -> &'static str {
        match self {
            Self::TooLarge => "HTTP body exceeds size limit",
            Self::StreamFailed => "HTTP body stream failed",
            Self::TimedOut => "HTTP body read timed out",
        }
    }

    /// Status a server answers when a request body fails to collect: `413
    /// Content Too Large` (RFC 9110 §15.5.14) for an oversized body and `400 Bad
    /// Request` for a truncated or failed stream, and `408 Request Timeout` (RFC
    /// 9110 §15.5.9) when the body did not arrive in time. Protocol gateways that
    /// can express these use this; the domain error ([`From<BodyReadError>`])
    /// carries the retry decision.
    pub const fn request_status(self) -> u16 {
        match self {
            Self::TooLarge => 413,
            Self::StreamFailed => 400,
            Self::TimedOut => 408,
        }
    }
}

impl fmt::Display for BodyReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for BodyReadError {}

impl From<BodyReadError> for model::Error {
    /// An oversized or broken body is client input that is not retryable as-is:
    /// `InvalidArgument`. `ResourceExhausted` would tell callers to back off and
    /// retry the same oversized body.
    ///
    /// A body that did not arrive in time is a definite non-execution (the
    /// request was never handed to its handler) that an identical retry can
    /// complete, so it is `ResourceExhausted`, never `OutcomeUnknown`.
    fn from(error: BodyReadError) -> Self {
        match error {
            BodyReadError::TooLarge | BodyReadError::StreamFailed => {
                Self::InvalidArgument(error.message().into())
            }
            BodyReadError::TimedOut => Self::ResourceExhausted(error.message().into()),
        }
    }
}

/// Collect an HTTP body into a contiguous [`Bytes`] buffer, rejecting bodies larger than
/// `max_bytes` without buffering unbounded payload frames.
pub async fn collect_limited_body<B>(
    body: B,
    max_bytes: usize,
) -> std::result::Result<Bytes, BodyReadError>
where
    B: BodyExt,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if body
        .size_hint()
        .upper()
        .is_some_and(|upper| upper > max_bytes as u64)
    {
        return Err(BodyReadError::TooLarge);
    }
    match Limited::new(body, max_bytes).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(err) if err.is::<LengthLimitError>() => Err(BodyReadError::TooLarge),
        Err(_) => Err(BodyReadError::StreamFailed),
    }
}

