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
    pub fn for_handle(error: model::Error) -> Self {
        match error {
            model::Error::NotFound => Self(STALE),
            other => Self::from_operation("resolve handle", other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::Error;

    #[test]
    fn model_errors_take_the_files_error_status() {
        let cases = [
            (Error::NotFound, NOENT),
            (Error::Unauthorized, ACCESS),
            (FilesError::Exists.into(), EXIST),
            (FilesError::NotEmpty.into(), NOTEMPTY),
            (FilesError::NotDirectory.into(), NOTDIR),
            (FilesError::IsDirectory.into(), ISDIR),
            (FilesError::Stale.into(), STALE),
            (FilesError::NoSpace.into(), NOSPC),
            (Error::conflict("revision moved"), DELAY),
            (Error::resource_exhausted("quota"), RESOURCE),
            (Error::InvalidArgument("bad".into()), INVAL),
            (
                Error::Io(std::io::Error::new(std::io::ErrorKind::StorageFull, "full")),
                NOSPC,
            ),
            (Error::corruption("crc"), IO),
            (Error::outcome_unknown("lost"), IO),
        ];
        for (error, status) in cases {
            let label = error.to_string();
            assert_eq!(NfsError::from(error).0, status, "{label}");
        }
    }

    #[test]
    fn every_model_error_status_equals_its_files_error_status() {
        for error in [
            Error::NotFound,
            Error::Unauthorized,
            Error::conflict(FilesError::EXISTS_MESSAGE),
            Error::conflict("already exists in catalog"),
            Error::InvalidArgument(FilesError::IS_DIRECTORY_MESSAGE.into()),
            Error::resource_exhausted(FilesError::NO_SPACE_MESSAGE),
        ] {
            let files = FilesError::from(error.duplicate());
            assert_eq!(NfsError::from(error), NfsError::from(files));
        }
    }

    #[test]
    fn handle_context_reports_missing_objects_as_stale_only() {
        assert_eq!(NfsError::for_handle(Error::NotFound).0, STALE);
        assert_eq!(NfsError::from(Error::NotFound).0, NOENT);
        for (error, status) in [
            (Error::Unauthorized, ACCESS),
            (FilesError::Exists.into(), EXIST),
            (Error::conflict("raced"), DELAY),
            (Error::resource_exhausted("busy"), RESOURCE),
            (Error::backend_message("down"), IO),
        ] {
            assert_eq!(NfsError::for_handle(error).0, status);
        }
    }
}
