#![forbid(unsafe_code)]
//! User Space Buckets, File Shares, and OCI Registry operations for `gamja-console` (Wave 2.5).

mod bucket;
mod files_registry;
mod object;

pub use files_registry::{CreateRepositoryRequest, RenameFileRequest};
pub use object::{CopyObjectRequest, PresignObjectRequest};
