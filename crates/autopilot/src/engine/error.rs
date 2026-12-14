use crate::provider::ProviderError;
use std::fmt;

/// Errors returned by [`AutopilotEngine`](super::AutopilotEngine).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutopilotError {
    InvalidConfig(String),
    LlmDisabled,
    Provider(String),
    CardNotFound(String),
    CardAlreadyDecided(String),
    Backend(String),
    Unavailable(String),
}

impl fmt::Display for AutopilotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(m) => write!(f, "invalid autopilot config: {m}"),
            Self::LlmDisabled => f.write_str("autopilot LLM execution is disabled"),
            Self::Provider(m) => write!(f, "autopilot provider error: {m}"),
            Self::CardNotFound(id) => write!(f, "approval card '{id}' not found"),
            Self::CardAlreadyDecided(id) => write!(f, "approval card '{id}' already decided"),
            Self::Unavailable(m) => write!(f, "autopilot unavailable: {m}"),
            Self::Backend(m) => write!(f, "autopilot backend error: {m}"),
        }
    }
}

impl std::error::Error for AutopilotError {}

/// Single authority lifting LLM provider failures into engine errors.
///
/// Only configuration failures keep their own kind; every other provider fault
/// (including `Disabled`) is an opaque `Provider` error carrying its `Display`.
impl From<ProviderError> for AutopilotError {
    fn from(err: ProviderError) -> Self {
        match err {
            ProviderError::Config(m) => Self::InvalidConfig(m),
            other => Self::Provider(other.to_string()),
        }
    }
}

/// Single authority mapping engine errors onto the shared [`model::Error`] kinds.
///
/// `InvalidConfig` keeps its detail (the `Display` text) instead of collapsing
/// to a static string; provider and backend failures stay opaque backend faults.
impl From<AutopilotError> for model::Error {
    fn from(err: AutopilotError) -> Self {
        match err {
            AutopilotError::Unavailable(msg) => Self::ResourceExhausted(msg.into()),
            AutopilotError::InvalidConfig(_) => Self::InvalidArgument(err.to_string().into()),
            AutopilotError::LlmDisabled => {
                Self::InvalidArgument("autopilot LLM execution is disabled".into())
            }
            AutopilotError::CardNotFound(_) => Self::NotFound,
            AutopilotError::CardAlreadyDecided(_) => {
                Self::Conflict("approval card already decided".into())
            }
            AutopilotError::Provider(msg) | AutopilotError::Backend(msg) => {
                Self::backend_message(msg)
            }
        }
    }
}
