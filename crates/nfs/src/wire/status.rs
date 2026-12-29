//! The single domain error -> RFC 7530 status authority.
//!
//! [`FilesError`] is the POSIX vocabulary every NFS status is derived from, and
//! [`model::Error`] reaches NFS only through it, so a file-kind sentinel
//! (`EXISTS`, `NOT_EMPTY`, `STALE`, `NO_SPACE`, ...) produced anywhere in the
//! workspace yields the same status on every NFS path. Callers whose context
//! gives an error a protocol-specific meaning (a state-store CAS loss is
//! `NFS4ERR_STALE_CLIENTID`) pre-match that case explicitly and defer the rest
//! here.

use super::{
    ACCESS, DELAY, EXIST, INVAL, IO, ISDIR, NOENT, NOSPC, NOTDIR, NOTEMPTY, NfsError, PERM,
    RESOURCE, ROFS, STALE,
};
use contracts::files::FilesError;

impl From<FilesError> for NfsError {
    fn from(error: FilesError) -> Self {
        Self::from_operation("files", error)
    }
}

impl NfsError {
    pub(super) fn io_status(operation: &'static str, cause: &dyn std::fmt::Display) -> u32 {
        use model::log::Field;
        model::log::error(
            "nfs",
            "I/O failure",
            &[
                Field::str("operation", operation),
                Field::display("cause", cause),
            ],
        );
        IO
    }

    pub(crate) fn from_operation(operation: &'static str, error: impl Into<FilesError>) -> Self {
        Self(match error.into() {
            FilesError::NotFound => NOENT,
            FilesError::Exists => EXIST,
            FilesError::NotDirectory => NOTDIR,
            FilesError::IsDirectory => ISDIR,
            FilesError::NotEmpty => NOTEMPTY,
            FilesError::Invalid { .. } => INVAL,
            FilesError::Stale => STALE,
            FilesError::Permission => PERM,
            FilesError::Access => ACCESS,
            FilesError::ReadOnly => ROFS,
            FilesError::NoSpace => NOSPC,
            FilesError::Resource { .. } => RESOURCE,
            FilesError::Conflict { .. } => DELAY,
            FilesError::Io { message } => Self::io_status(operation, &message),
        })
    }
}

/// Status of an error that names no client-held object: classified by the
/// single [`From<model::Error> for FilesError`] codec.
impl From<model::Error> for NfsError {
    fn from(error: model::Error) -> Self {
        Self::from(FilesError::from(error))
    }
}

impl NfsError {
    /// Status of an error raised while resolving the object a client
    /// filehandle refers to (its share, dataset or pinned payload).
    ///
    /// RFC 7530 §4.2.3: a filehandle whose object no longer exists is
    /// `NFS4ERR_STALE`, never `NFS4ERR_NOENT` (which the handle-based
    /// operations such as `READ` and `GETATTR` may not return), so
    /// [`model::Error::NotFound`] is `STALE` here. Every other error is
    /// classified by [`From<model::Error> for NfsError`].
    pub(crate) fn for_handle(error: model::Error) -> Self {
        match error {
            model::Error::NotFound => Self(STALE),
            other => Self::from_operation("resolve handle", other),
        }
    }
}
