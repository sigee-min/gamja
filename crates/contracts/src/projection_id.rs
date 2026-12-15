//! Shared between placement decisions and the projection API.
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

/// Maximum byte length of a validated [`ProjectionId`].
pub const MAX_PROJECTION_ID_BYTES: usize = 128;

/// Validated projection identifier (`1..=128` ASCII `[a-zA-Z0-9._-]`, excluding `.` and `..`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProjectionId(String);

impl ProjectionId {
    /// Parse and validate a projection identifier string.
    pub fn parse(input: impl AsRef<str>) -> Result<Self> {
        let s = input.as_ref();
        Self::validate_str(s)?;
        Ok(Self(s.to_owned()))
    }

    /// Validate a candidate projection identifier without allocating.
    pub fn validate_str(s: &str) -> Result<()> {
        crate::validation::validate_identifier(
            s,
            MAX_PROJECTION_ID_BYTES,
            "projection_id must be 1..=128 ASCII [a-zA-Z0-9._-] bytes",
        )
    }

    /// Borrow the raw projection identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Borrow the raw UTF-8 bytes of this projection identifier.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl AsRef<str> for ProjectionId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProjectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ProjectionId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl TryFrom<String> for ProjectionId {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::validate_str(&value)?;
        Ok(Self(value))
    }
}

impl From<ProjectionId> for String {
    fn from(value: ProjectionId) -> Self {
        value.0
    }
}
