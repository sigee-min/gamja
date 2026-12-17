#![forbid(unsafe_code)]
//! Synchronous [`ProjectionPort`] trait, request DTOs, inode summaries, and POSIX path validation.

use crate::unified_view::{
    MountProjectionSpec, ProjectedChunkSpan, ProjectionId, ProjectionMode, ProjectionRbacScope,
    ProjectionSource,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::io::Write;

/// Maximum byte length of a projection export or logical path.
pub const MAX_PROJECTION_PATH_BYTES: usize = 1024;

/// Kind of inode in a projected virtual POSIX hierarchy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectedInodeKind {
    Directory,
    File,
}

/// Virtual POSIX inode pointing to zero-copy base or COW branch overlay chunk spans.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectedInode {
    pub inode: u64,
    pub parent_inode: u64,
    pub name: String,
    pub full_path: String,
    pub kind: ProjectedInodeKind,
    pub size_bytes: u64,
    pub mode: u32,
    pub mtime_secs: u64,
    #[serde(default)]
    pub spans: Vec<ProjectedChunkSpan>,
}

/// Bounded page of virtual POSIX directory entries ordered lexicographically by entry name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectedDirPage {
    /// Directory inode from the same snapshot as the child inodes.
    pub directory: ProjectedInode,
    pub entries: Vec<ProjectedInode>,
    pub eof: bool,
}

/// Durable metadata summary of a mounted unified projection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectionRef {
    pub projection_id: ProjectionId,
    pub export_path: String,
    pub source: ProjectionSource,
    pub mode: ProjectionMode,
    pub rbac: ProjectionRbacScope,
    pub file_count: u64,
    pub dir_count: u64,
    pub total_bytes: u64,
    pub copied_bytes: u64,
    pub created_at_ms: u64,
}

/// Request to mount a zero-copy unified projection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateProjectionReq {
    pub spec: MountProjectionSpec,
}

impl CreateProjectionReq {
    pub fn new(spec: MountProjectionSpec) -> Self {
        Self { spec }
    }

    pub fn validate(&self) -> Result<()> {
        self.spec.validate()
    }
}

impl From<MountProjectionSpec> for CreateProjectionReq {
    fn from(spec: MountProjectionSpec) -> Self {
        Self { spec }
    }
}

/// Request to unmount and delete a projection catalog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteProjectionReq {
    pub projection_id: ProjectionId,
}

impl DeleteProjectionReq {
    pub fn validate(&self) -> Result<()> {
        Ok(())
    }
}

/// Borrowed caller identity and roles for [`ProjectionPort`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProjectionActor<'a> {
    pub principal: &'a str,
    pub roles: &'a [String],
}

impl<'a> ProjectionActor<'a> {
    /// Construct a [`ProjectionActor`] from a principal name and role slice.
    pub const fn new(principal: &'a str, roles: &'a [String]) -> Self {
        Self { principal, roles }
    }
}

/// Synchronous port for mounting, inspecting, reading, and COW-mutating unified projections.
///
/// # Errors
///
/// Inode operations report POSIX outcomes as typed file errors converted with
/// `Error::from(FilesError::...)`: an existing entry is `FilesError::Exists`, a
/// non-empty directory `FilesError::NotEmpty`, a non-directory parent
/// `FilesError::NotDirectory` and a data operation on a directory
/// `FilesError::IsDirectory`. [`ProjectedFilesAdapter`](super::ProjectedFilesAdapter)
/// decodes them with the single `From<Error> for FilesError` authority, which
/// matches the sentinels exactly; any other conflict or invalid argument
/// reaches file clients as a generic conflict or invalid operation.
pub trait ProjectionPort: Send + Sync {
    fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef>;
    fn get_projection(&self, projection_id: &ProjectionId) -> Result<ProjectionRef>;
    fn list_projections(&self) -> Result<Vec<ProjectionRef>>;
    fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()>;
    fn getattr(
        &self,
        projection_id: &ProjectionId,
        inode: u64,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode>;
    fn lookup(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode>;
    fn readdir(
        &self,
        projection_id: &ProjectionId,
        dir_inode: u64,
        principal: &str,
        roles: &[String],
    ) -> Result<Vec<ProjectedInode>>;
    /// List up to `limit` child inodes of `dir_inode` strictly after `after` in lexicographic name order,
    /// including the directory inode from that same snapshot.
    fn readdir_page(
        &self,
        projection_id: &ProjectionId,
        dir_inode: u64,
        after: Option<&str>,
        limit: usize,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedDirPage>;
    fn read_range(
        &self,
        projection_id: &ProjectionId,
        inode: u64,
        offset: u64,
        length: u64,
        actor: ProjectionActor<'_>,
        output: &mut dyn Write,
    ) -> Result<u64>;
    fn write_overlay(
        &self,
        projection_id: &ProjectionId,
        inode: u64,
        offset: u64,
        data: &[u8],
        actor: ProjectionActor<'_>,
    ) -> Result<u64>;
    fn create_overlay_file(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        mode: u32,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode>;
    fn mkdir_overlay(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        mode: u32,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode>;
    fn unlink_overlay(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        principal: &str,
        roles: &[String],
    ) -> Result<()>;
    fn rename_overlay(
        &self,
        projection_id: &ProjectionId,
        source_parent_inode: u64,
        source_name: &str,
        target_parent_inode: u64,
        target_name: &str,
        actor: ProjectionActor<'_>,
    ) -> Result<()>;
}

/// Validate a projection export path (`/mount` or `/`, no `..`, no control bytes).
pub fn validate_export_path(path: &str) -> Result<()> {
    if !path.starts_with('/') {
        return Err(Error::InvalidArgument(
            "invalid projection export_path".into(),
        ));
    }
    if path == "/" {
        return Ok(());
    }
    let _ = split_valid_segments(&path[1..], "invalid projection export_path")?;
    Ok(())
}

/// Normalize a relative source object path into validated non-empty POSIX segments.
pub fn normalize_relative_path(raw: &str) -> Result<Vec<String>> {
    let trimmed = raw.strip_prefix('/').unwrap_or(raw);
    split_valid_segments(trimmed, "invalid projected object path")
}

fn split_valid_segments(trimmed: &str, msg: &'static str) -> Result<Vec<String>> {
    if trimmed.len() > MAX_PROJECTION_PATH_BYTES {
        return Err(Error::InvalidArgument(msg.into()));
    }
    let mut segments = Vec::new();
    for seg in trimmed.split('/') {
        validate_entry_name(seg).map_err(|_| Error::InvalidArgument(msg.into()))?;
        segments.push(seg.to_owned());
    }
    Ok(segments)
}

/// Validate a single POSIX child entry name (1–255 UTF-8 bytes, no `/`, `.`, `..`, or controls).
pub fn validate_entry_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.chars().any(char::is_control)
    {
        return Err(Error::InvalidArgument(
            "invalid projected POSIX entry name".into(),
        ));
    }
    Ok(())
}

