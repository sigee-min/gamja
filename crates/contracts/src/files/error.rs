use model::Error;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case", deny_unknown_fields)]
pub enum FilesError {
    NotFound,
    Exists,
    NotDirectory,
    IsDirectory,
    NotEmpty,
    Invalid { message: String },
    Stale,
    Permission,
    Access,
    ReadOnly,
    NoSpace,
    Resource { message: String },
    Conflict { message: String },
    Io { message: String },
}

impl FilesError {
    /// [`Error::Conflict`] detail carried by [`FilesError::Exists`].
    const EXISTS_MESSAGE: &'static str = "file or directory already exists";
    /// [`Error::Conflict`] detail carried by [`FilesError::NotEmpty`].
    const NOT_EMPTY_MESSAGE: &'static str = "directory is not empty";
    /// [`Error::InvalidArgument`] detail carried by [`FilesError::NotDirectory`].
    const NOT_DIRECTORY_MESSAGE: &'static str = "not a directory";
    /// [`Error::InvalidArgument`] detail carried by [`FilesError::IsDirectory`].
    const IS_DIRECTORY_MESSAGE: &'static str = "is a directory";
    /// [`Error::Conflict`] detail carried by [`FilesError::Stale`]: a stale handle
    /// is an optimistic-concurrency failure (the object the caller bound to was
    /// replaced or removed), so it is a conflict that round-trips exactly.
    pub const STALE_MESSAGE: &'static str = "stale file handle";
    /// [`Error::ResourceExhausted`] detail carried by [`FilesError::NoSpace`].
    const NO_SPACE_MESSAGE: &'static str = "no space left";

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid {
            message: message.into(),
        }
    }

    pub fn resource(message: impl Into<String>) -> Self {
        Self::Resource {
            message: message.into(),
        }
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict {
            message: message.into(),
        }
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self::Io {
            message: message.into(),
        }
    }
}

impl fmt::Display for FilesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("not found"),
            Self::Exists => f.write_str("already exists"),
            Self::NotDirectory => f.write_str("not a directory"),
            Self::IsDirectory => f.write_str("is a directory"),
            Self::NotEmpty => f.write_str("directory not empty"),
            Self::Invalid { message } => write!(f, "invalid file operation: {message}"),
            Self::Stale => f.write_str("stale file handle"),
            Self::Permission => f.write_str("permission denied"),
            Self::Access => f.write_str("access denied"),
            Self::ReadOnly => f.write_str("read-only filesystem"),
            Self::NoSpace => f.write_str("no space left"),
            Self::Resource { message } => write!(f, "resource exhausted: {message}"),
            Self::Conflict { message } => write!(f, "conflict: {message}"),
            Self::Io { message } => write!(f, "I/O error: {message}"),
        }
    }
}

impl std::error::Error for FilesError {}

/// The single [`FilesError`] -> [`Error`] authority.
///
/// Carried messages are preserved, and every unit kind with a distinct POSIX
/// meaning is encoded as a typed variant plus a sentinel message that
/// [`From<Error> for FilesError`] recognizes, so `Exists`, `NotEmpty`,
/// `NotDirectory`, `IsDirectory`, `Stale`, `NoSpace`, `Invalid`, `Conflict`,
/// `Resource` and `Io` round-trip exactly. Lossy by design: `Permission`,
/// `Access` and `ReadOnly` all become [`Error::Unauthorized`], which returns as
/// `Access`.
impl From<FilesError> for Error {
    fn from(error: FilesError) -> Self {
        match error {
            FilesError::NotFound => Self::NotFound,
            FilesError::Exists => Self::conflict(FilesError::EXISTS_MESSAGE),
            FilesError::NotEmpty => Self::conflict(FilesError::NOT_EMPTY_MESSAGE),
            FilesError::Stale => Self::conflict(FilesError::STALE_MESSAGE),
            FilesError::Conflict { message } => Self::conflict(message),
            FilesError::NotDirectory => {
                Self::InvalidArgument(FilesError::NOT_DIRECTORY_MESSAGE.into())
            }
            FilesError::IsDirectory => {
                Self::InvalidArgument(FilesError::IS_DIRECTORY_MESSAGE.into())
            }
            FilesError::Invalid { message } => Self::InvalidArgument(message.into()),
            FilesError::Permission | FilesError::Access | FilesError::ReadOnly => {
                Self::Unauthorized
            }
            FilesError::NoSpace => Self::resource_exhausted(FilesError::NO_SPACE_MESSAGE),
            FilesError::Resource { message } => Self::resource_exhausted(message),
            FilesError::Io { message } => Self::Io(std::io::Error::other(message)),
        }
    }
}

/// The single [`Error`] -> [`FilesError`] authority; inverse of
/// [`From<FilesError> for Error`] for every sentinel it emits. Matching is
/// exact: a sentinel text embedded in a longer message is an ordinary
/// conflict or invalid argument.
///
/// [`Error::Unauthorized`] is an authorization denial, which POSIX and
/// RFC 7530 report as `EACCES` / `NFS4ERR_ACCESS` (`NFS4ERR_PERM` is reserved
/// for owner or privileged-user checks), so it becomes [`FilesError::Access`].
impl From<Error> for FilesError {
    fn from(error: Error) -> Self {
        match error {
            Error::Unauthorized => Self::Access,
            Error::NotFound => Self::NotFound,
            Error::InvalidArgument(message) => match message.as_ref() {
                Self::NOT_DIRECTORY_MESSAGE => Self::NotDirectory,
                Self::IS_DIRECTORY_MESSAGE => Self::IsDirectory,
                _ => Self::Invalid {
                    message: message.into_owned(),
                },
            },
            Error::Conflict(message) => match message.as_ref() {
                Self::EXISTS_MESSAGE => Self::Exists,
                Self::NOT_EMPTY_MESSAGE => Self::NotEmpty,
                Self::STALE_MESSAGE => Self::Stale,
                _ => Self::Conflict {
                    message: message.into_owned(),
                },
            },
            Error::ResourceExhausted(message) => match message.as_ref() {
                Self::NO_SPACE_MESSAGE => Self::NoSpace,
                _ => Self::Resource {
                    message: message.into_owned(),
                },
            },
            Error::Io(io_err) => Self::from(io_err),
            other => Self::Io {
                message: other.to_string(),
            },
        }
    }
}

impl From<std::io::Error> for FilesError {
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::StorageFull => Self::NoSpace,
            std::io::ErrorKind::PermissionDenied => Self::Access,
            _ => Self::Io {
                message: error.to_string(),
            },
        }
    }
}

pub type FilesResult<T> = std::result::Result<T, FilesError>;

/// The single write-group outcome contract, generic over the cause so each protocol keeps its
/// own status type (`FilesError` on the wire, `NfsError` in the NFS server, the filesystem
/// model error inside the owner) without re-declaring the Rejected/Failed split.
///
/// The split is write-approval semantics and must survive every cause conversion: only
/// [`Self::map_error`] changes the cause, and it never changes the variant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WriteGroupError<E = FilesError> {
    /// The named inode failed validation before publication; zero writes were published.
    Rejected { inode: u64, error: E },
    /// Publication may have reached stable storage; callers must never retry as single writes.
    Failed { error: E },
}

impl<E> WriteGroupError<E> {
    pub fn rejected(inode: u64, error: E) -> Self {
        Self::Rejected { inode, error }
    }

    pub fn failed(error: E) -> Self {
        Self::Failed { error }
    }

    /// Converts the cause while preserving the Rejected/Failed classification and inode.
    pub fn map_error<F>(self, f: impl FnOnce(E) -> F) -> WriteGroupError<F> {
        match self {
            Self::Rejected { inode, error } => WriteGroupError::Rejected {
                inode,
                error: f(error),
            },
            Self::Failed { error } => WriteGroupError::Failed { error: f(error) },
        }
    }

    /// Status reported when the group outcome is collapsed to a single write result.
    pub fn into_error(self) -> E {
        match self {
            Self::Rejected { error, .. } | Self::Failed { error } => error,
        }
    }
}

impl<E: fmt::Display> fmt::Display for WriteGroupError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { inode, error } => {
                write!(f, "write group rejected on inode {inode}: {error}")
            }
            Self::Failed { error } => write!(f, "write group failed: {error}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for WriteGroupError<E> {}
