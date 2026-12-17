#![forbid(unsafe_code)]
//! Error and result types for the Gamja Hook & Alert Engine.

use std::fmt;

/// Errors returned by [`crate::HookEngine`] and payload formatters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HookError {
    InvalidArgument(String),
    NotFound(String),
    CircuitOpen(String),
    Http(String),
    Internal(String),
}

impl fmt::Display for HookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::CircuitOpen(msg) => write!(f, "circuit open: {msg}"),
            Self::Http(msg) => write!(f, "http error: {msg}"),
            Self::Internal(msg) => write!(f, "internal error: {msg}"),
        }
    }
}

impl std::error::Error for HookError {}

/// Single authority mapping hook-engine failures onto the domain error table.
///
/// `NotFound` is fieldless in [`model::Error`], so its detail is dropped.
/// `Internal` is an unexpected engine fault whose side effects are unknown,
/// hence `OutcomeUnknown`.
impl From<HookError> for model::Error {
    fn from(err: HookError) -> Self {
        match err {
            HookError::InvalidArgument(msg) => Self::InvalidArgument(msg.into()),
            HookError::NotFound(_) => Self::NotFound,
            HookError::CircuitOpen(msg) => Self::ResourceExhausted(msg.into()),
            HookError::Http(msg) => Self::backend_message(msg),
            HookError::Internal(msg) => Self::OutcomeUnknown(msg.into()),
        }
    }
}

pub type Result<T> = std::result::Result<T, HookError>;

