//! Workspace-wide domain error.
//!
//! [`Error`] is the single error type shared across crate boundaries. Its variant
//! set and the text of its messages are part of the internal wire contract: the
//! binary RPC codec carries the variant as a tag plus the message, and several
//! cross-process classifiers recognize specific messages. Constructors in this
//! module only change how errors are built, never what they say.

use std::{borrow::Cow, error::Error as StdError, fmt, io as std_io};

/// Human-readable error detail.
///
/// Static literals are stored without allocating; formatted detail is owned.
pub type Message = Cow<'static, str>;

/// Boxed opaque cause carried by [`Error::Backend`].
pub type BoxError = Box<dyn StdError + Send + Sync>;

#[derive(Debug)]
pub enum Error {
    Unauthorized,
    InvalidArgument(Message),
    NotFound,
    Conflict(Message),
    DatasetRetiring,
    FeatureNotActive,
    Corruption(Message),
    ResourceExhausted(Message),
    OutcomeUnknown(Message),
    Io(std_io::Error),
    Backend(BoxError),
}

impl Error {
    const DATASET_RETIRING_MESSAGE: &str = "dataset is retiring";
    const FEATURE_NOT_ACTIVE_MESSAGE: &str = "feature not active";
    const SEGMENT_RESERVE_MESSAGE: &str =
        "emergency collection segment reserve reached; drain/collect or grow";

    /// Construct a client/operator input error that preserves the underlying
    /// parse or validation cause alongside a static context label.
    pub fn invalid_input(context: &'static str, cause: impl fmt::Display) -> Self {
        Self::InvalidArgument(Cow::Owned(format!("{context}: {cause}")))
    }

    /// Optimistic-concurrency, fencing, or state conflict.
    pub fn conflict(message: impl Into<Message>) -> Self {
        Self::Conflict(message.into())
    }

    /// Persistent or wire data failed validation.
    pub fn corruption(message: impl Into<Message>) -> Self {
        Self::Corruption(message.into())
    }

    /// Capacity, quota, or backpressure limit reached.
    pub fn resource_exhausted(message: impl Into<Message>) -> Self {
        Self::ResourceExhausted(message.into())
    }

    /// The operation may or may not have taken effect.
    pub fn outcome_unknown(message: impl Into<Message>) -> Self {
        Self::OutcomeUnknown(message.into())
    }

    /// Wrap an opaque dependency failure, preserving it as [`StdError::source`].
    ///
    /// Usable directly as a `map_err` callback: `.map_err(Error::backend)`.
    pub fn backend(error: impl StdError + Send + Sync + 'static) -> Self {
        Self::Backend(Box::new(error))
    }

    /// Opaque internal failure described only by a message.
    pub fn backend_message(message: impl Into<Message>) -> Self {
        Self::Backend(BoxError::from(message.into().into_owned()))
    }

    pub fn segment_reserve_exhausted() -> Self {
        Self::ResourceExhausted(Cow::Borrowed(Self::SEGMENT_RESERVE_MESSAGE))
    }

    pub fn is_reserve_exhausted(&self) -> bool {
        matches!(self, Self::ResourceExhausted(message) if message == Self::SEGMENT_RESERVE_MESSAGE)
    }

    /// Detail text of message-carrying variants, without the Display prefix.
    pub fn message(&self) -> Option<&str> {
        match self {
            Self::InvalidArgument(message)
            | Self::Conflict(message)
            | Self::Corruption(message)
            | Self::ResourceExhausted(message)
            | Self::OutcomeUnknown(message) => Some(message),
            Self::DatasetRetiring => Some(Self::DATASET_RETIRING_MESSAGE),
            Self::FeatureNotActive => Some(Self::FEATURE_NOT_ACTIVE_MESSAGE),
            Self::Unauthorized | Self::NotFound | Self::Io(_) | Self::Backend(_) => None,
        }
    }

    /// Classification of this error; the single authority for wire tags and
    /// status codes.
    pub const fn kind(&self) -> ErrorKind {
        match self {
            Self::Unauthorized => ErrorKind::Unauthorized,
            Self::InvalidArgument(_) => ErrorKind::InvalidArgument,
            Self::NotFound => ErrorKind::NotFound,
            Self::Conflict(_) | Self::DatasetRetiring => ErrorKind::Conflict,
            Self::Corruption(_) => ErrorKind::Corruption,
            Self::ResourceExhausted(_) | Self::FeatureNotActive => ErrorKind::ResourceExhausted,
            Self::OutcomeUnknown(_) => ErrorKind::OutcomeUnknown,
            Self::Io(_) => ErrorKind::Io,
            Self::Backend(_) => ErrorKind::Backend,
        }
    }

    /// Rebuild an error from its kind and detail text, as received from a
    /// remote peer. `Io` and `Backend` lose their concrete cause.
    pub fn from_kind(kind: ErrorKind, message: impl Into<Message>) -> Self {
        let message = message.into();
        match kind {
            ErrorKind::Unauthorized => Self::Unauthorized,
            ErrorKind::InvalidArgument => Self::InvalidArgument(message),
            ErrorKind::NotFound => Self::NotFound,
            ErrorKind::Conflict if message == Self::DATASET_RETIRING_MESSAGE => {
                Self::DatasetRetiring
            }
            ErrorKind::Conflict => Self::Conflict(message),
            ErrorKind::Corruption => Self::Corruption(message),
            ErrorKind::ResourceExhausted if message == Self::FEATURE_NOT_ACTIVE_MESSAGE => {
                Self::FeatureNotActive
            }
            ErrorKind::ResourceExhausted => Self::ResourceExhausted(message),
            ErrorKind::OutcomeUnknown => Self::OutcomeUnknown(message),
            ErrorKind::Io => Self::Io(std_io::Error::other(message.into_owned())),
            ErrorKind::Backend => Self::backend_message(message),
        }
    }

    /// Copy this error for fan-out to several waiters.
    ///
    /// Every kind and message is preserved. `Io` keeps its [`std_io::ErrorKind`]
    /// and text, and `Backend` keeps its text; both lose their concrete source,
    /// which is not cloneable.
    pub fn duplicate(&self) -> Self {
        match self {
            Self::Unauthorized => Self::Unauthorized,
            Self::InvalidArgument(message) => Self::InvalidArgument(message.clone()),
            Self::NotFound => Self::NotFound,
            Self::Conflict(message) => Self::Conflict(message.clone()),
            Self::DatasetRetiring => Self::DatasetRetiring,
            Self::FeatureNotActive => Self::FeatureNotActive,
            Self::Corruption(message) => Self::Corruption(message.clone()),
            Self::ResourceExhausted(message) => Self::ResourceExhausted(message.clone()),
            Self::OutcomeUnknown(message) => Self::OutcomeUnknown(message.clone()),
            Self::Io(error) => Self::Io(std_io::Error::new(error.kind(), error.to_string())),
            Self::Backend(error) => Self::backend_message(error.to_string()),
        }
    }

    /// Standard external HTTP status code; see [`ErrorKind::gateway_status`].
    pub const fn http_status(&self) -> u16 {
        self.kind().gateway_status()
    }

    /// Whether this error represents transient server/transport back-pressure
    /// (see [`ErrorKind::is_backpressure`]).
    pub const fn is_backpressure(&self) -> bool {
        self.kind().is_backpressure()
    }
}

/// Fieldless classification of [`Error`].
///
/// This table is the single authority for every encoding of an error kind:
/// the binary RPC wire tag, the JSON `code`, the external gateway status and
/// the internal RPC status. Wire tags and codes are a rolling-upgrade
/// contract and must never be renumbered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    InvalidArgument,
    NotFound,
    Conflict,
    Corruption,
    ResourceExhausted,
    OutcomeUnknown,
    Io,
    Backend,
    Unauthorized,
}

impl ErrorKind {
    pub const ALL: [Self; 9] = [
        Self::InvalidArgument,
        Self::NotFound,
        Self::Conflict,
        Self::Corruption,
        Self::ResourceExhausted,
        Self::OutcomeUnknown,
        Self::Io,
        Self::Backend,
        Self::Unauthorized,
    ];

    /// Binary RPC wire tag.
    pub const fn wire_tag(self) -> u8 {
        match self {
            Self::InvalidArgument => 1,
            Self::NotFound => 2,
            Self::Conflict => 3,
            Self::Corruption => 4,
            Self::ResourceExhausted => 5,
            Self::OutcomeUnknown => 6,
            Self::Io => 7,
            Self::Backend => 8,
            Self::Unauthorized => 9,
        }
    }

    pub const fn from_wire_tag(tag: u8) -> Option<Self> {
        Some(match tag {
            1 => Self::InvalidArgument,
            2 => Self::NotFound,
            3 => Self::Conflict,
            4 => Self::Corruption,
            5 => Self::ResourceExhausted,
            6 => Self::OutcomeUnknown,
            7 => Self::Io,
            8 => Self::Backend,
            9 => Self::Unauthorized,
            _ => return None,
        })
    }

    /// Stable machine-readable code for JSON error envelopes.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidArgument => "invalid_argument",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::Corruption => "corruption",
            Self::ResourceExhausted => "resource_exhausted",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::Io => "io",
            Self::Backend => "internal",
            Self::Unauthorized => "unauthorized",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.code() == code)
    }

    /// Status for external protocol gateways: `429` signals backpressure and
    /// `503` every internal or indeterminate fault. Gateways may override
    /// individual kinds where their wire specification requires it.
    pub const fn gateway_status(self) -> u16 {
        match self {
            Self::Unauthorized => 401,
            Self::InvalidArgument => 400,
            Self::NotFound => 404,
            Self::Conflict => 409,
            Self::ResourceExhausted => 429,
            Self::Corruption | Self::OutcomeUnknown | Self::Io | Self::Backend => 503,
        }
    }

    /// Status for internal RPC and controller endpoints: retryable or
    /// indeterminate kinds map to `503`, internal faults to `500`.
    pub const fn rpc_status(self) -> u16 {
        match self {
            Self::Unauthorized => 401,
            Self::InvalidArgument => 400,
            Self::NotFound => 404,
            Self::Conflict => 409,
            Self::ResourceExhausted | Self::OutcomeUnknown => 503,
            Self::Corruption | Self::Io | Self::Backend => 500,
        }
    }

    /// Whether this error kind represents transient server/transport back-pressure
    /// that callers may absorb by retrying with backoff inside their own deadline.
    pub const fn is_backpressure(self) -> bool {
        matches!(self, Self::ResourceExhausted)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => f.write_str("unauthorized"),
            Self::InvalidArgument(message) => write!(f, "invalid argument: {message}"),
            Self::NotFound => f.write_str("not found"),
            Self::Conflict(message) => write!(f, "conflict: {message}"),
            Self::DatasetRetiring => f.write_str(Self::DATASET_RETIRING_MESSAGE),
            Self::FeatureNotActive => f.write_str(Self::FEATURE_NOT_ACTIVE_MESSAGE),
            Self::Corruption(message) => write!(f, "corruption: {message}"),
            Self::ResourceExhausted(message) => write!(f, "resource exhausted: {message}"),
            Self::OutcomeUnknown(message) => write!(f, "operation outcome unknown: {message}"),
            Self::Io(error) => error.fmt(f),
            Self::Backend(error) => error.fmt(f),
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Backend(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

impl From<std_io::Error> for Error {
    fn from(error: std_io::Error) -> Self {
        Self::Io(error)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_messages_do_not_allocate() {
        let error = Error::conflict("exists");
        assert!(matches!(error, Error::Conflict(Cow::Borrowed("exists"))));
        assert!(matches!(
            Error::segment_reserve_exhausted(),
            Error::ResourceExhausted(Cow::Borrowed(_))
        ));
    }

    #[test]
    fn constructors_preserve_display_text() {
        let shard = 7;
        assert_eq!(
            Error::corruption(format!("shard {shard} crc")).to_string(),
            "corruption: shard 7 crc"
        );
        assert_eq!(
            Error::outcome_unknown("lost").to_string(),
            "operation outcome unknown: lost"
        );
        assert_eq!(
            Error::backend_message("remote internal service error").to_string(),
            std_io::Error::other("remote internal service error").to_string()
        );
    }

    #[test]
    fn backend_preserves_source_chain() {
        let error = Error::backend(std_io::Error::other("disk"));
        let source = error.source().expect("source");
        assert!(source.downcast_ref::<std_io::Error>().is_some());
    }

    #[test]
    fn kind_table_round_trips_every_encoding() {
        for kind in ErrorKind::ALL {
            assert_eq!(ErrorKind::from_wire_tag(kind.wire_tag()), Some(kind));
            assert_eq!(ErrorKind::from_code(kind.code()), Some(kind));
            assert_eq!(Error::from_kind(kind, "m").kind(), kind);
        }
        assert_eq!(ErrorKind::from_wire_tag(0), None);
        assert_eq!(ErrorKind::from_wire_tag(10), None);
        assert_eq!(ErrorKind::from_code("nope"), None);
    }

    #[test]
    fn invalid_input_is_an_invalid_argument_with_cause() {
        let error = Error::invalid_input("invalid config", "line 4: bad integer");
        assert!(matches!(error, Error::InvalidArgument(Cow::Owned(_))));
        assert_eq!(
            error.to_string(),
            "invalid argument: invalid config: line 4: bad integer"
        );
    }

    #[test]
    fn message_exposes_detail_without_prefix() {
        assert_eq!(Error::conflict("dup").message(), Some("dup"));
        assert_eq!(Error::InvalidArgument("bad".into()).message(), Some("bad"));
        assert_eq!(Error::NotFound.message(), None);
        assert!(Error::segment_reserve_exhausted().is_reserve_exhausted());
    }

    #[test]
    fn is_backpressure_matches_only_resource_exhausted() {
        for kind in ErrorKind::ALL {
            let expected = kind == ErrorKind::ResourceExhausted;
            assert_eq!(kind.is_backpressure(), expected, "{kind:?}");
            assert_eq!(
                Error::from_kind(kind, "msg").is_backpressure(),
                expected,
                "{kind:?}"
            );
        }
    }
}
