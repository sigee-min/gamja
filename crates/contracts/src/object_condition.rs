//! Protocol-agnostic conditional object preconditions (`If-Match`, `If-None-Match`,
//! `If-Modified-Since`, `If-Unmodified-Since`) shared across object protocols.

use model::{ObjectCondition as StorageCondition, ObjectVersion};

/// Protocol-agnostic ETag matcher used by [`ObjectCondition`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ETagCondition {
    Any,
    Strong(String),
    Weak(String),
}

/// Outcome failure when validating or evaluating conditional preconditions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreconditionError {
    PreconditionFailed,
    NotModified,
    UnsupportedDatePrecondition,
}

/// Canonical conditional precondition specification for object reads, copies, and writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectCondition {
    pub if_match: Option<ETagCondition>,
    pub if_none_match: Option<ETagCondition>,
    pub if_modified_since: Option<u64>,
    pub if_unmodified_since: Option<u64>,
}

impl ObjectCondition {
    /// Construct from ETag-only preconditions (`PutObject`, `CopyObject` destination, multipart complete).
    pub fn from_etags(
        if_match: Option<ETagCondition>,
        if_none_match: Option<ETagCondition>,
    ) -> Self {
        Self {
            if_match,
            if_none_match,
            if_modified_since: None,
            if_unmodified_since: None,
        }
    }

    /// Construct and validate all four conditional headers, failing closed with
    /// [`PreconditionError::UnsupportedDatePrecondition`] when unsupported date headers are supplied.
    pub fn parse_strict(
        if_match: Option<ETagCondition>,
        if_none_match: Option<ETagCondition>,
        if_modified_since: Option<u64>,
        if_unmodified_since: Option<u64>,
    ) -> Result<Self, PreconditionError> {
        if if_modified_since.is_some() || if_unmodified_since.is_some() {
            return Err(PreconditionError::UnsupportedDatePrecondition);
        }
        Ok(Self {
            if_match,
            if_none_match,
            if_modified_since,
            if_unmodified_since,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.if_match.is_none()
            && self.if_none_match.is_none()
            && self.if_modified_since.is_none()
            && self.if_unmodified_since.is_none()
    }

    pub fn etag_matches(condition: &ETagCondition, strong_etag: &str) -> bool {
        match condition {
            ETagCondition::Any => true,
            ETagCondition::Strong(expected) => expected == strong_etag,
            ETagCondition::Weak(_) => false,
        }
    }

    /// Evaluate read preconditions (`Get` / `Head`):
    /// `If-Match` mismatch -> `PreconditionFailed`; `If-None-Match` match -> `NotModified`.
    pub fn evaluate_read(&self, strong_etag: &str) -> Result<(), PreconditionError> {
        if self
            .if_match
            .as_ref()
            .is_some_and(|c| !Self::etag_matches(c, strong_etag))
        {
            return Err(PreconditionError::PreconditionFailed);
        }
        if self
            .if_none_match
            .as_ref()
            .is_some_and(|c| Self::etag_matches(c, strong_etag))
        {
            return Err(PreconditionError::NotModified);
        }
        Ok(())
    }

    /// Evaluate copy-source / write preconditions:
    /// any `If-Match` mismatch or `If-None-Match` match -> `PreconditionFailed`.
    pub fn evaluate_source(&self, strong_etag: &str) -> Result<(), PreconditionError> {
        if self
            .if_match
            .as_ref()
            .is_some_and(|c| !Self::etag_matches(c, strong_etag))
            || self
                .if_none_match
                .as_ref()
                .is_some_and(|c| Self::etag_matches(c, strong_etag))
        {
            return Err(PreconditionError::PreconditionFailed);
        }
        Ok(())
    }

    /// Resolve a target write CAS condition from the currently stored `(ObjectVersion, etag)`.
    pub fn resolve_write(
        &self,
        current: Option<(ObjectVersion, &str)>,
    ) -> Result<StorageCondition, PreconditionError> {
        if self.is_empty() {
            return Ok(StorageCondition::Any);
        }
        match current {
            Some((version, etag)) => {
                self.evaluate_source(etag)?;
                Ok(StorageCondition::Version(version))
            }
            None => {
                if self.if_match.is_some() {
                    Err(PreconditionError::PreconditionFailed)
                } else {
                    Ok(StorageCondition::Missing)
                }
            }
        }
    }
}

