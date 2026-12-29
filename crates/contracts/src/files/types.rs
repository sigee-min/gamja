use crate::FileProperty;
use model::DatasetId;
use serde::{Deserialize, Serialize};

/// Canonical POSIX root directory inode number for exported filesystems and projections.
pub const ROOT_INODE: u64 = 1;

/// Number of lower bits reserved for shard-local inode numbers in 64-bit routed NFS inodes.
pub const INODE_BITS: u32 = 40;

/// Maximum shard-local inode number representable in a 40-bit routed NFS inode (`(1 << 40) - 1`).
pub const LOCAL_INODE_MAX: u64 = (1u64 << INODE_BITS) - 1;

/// Maximum entries requested or returned in one bounded directory listing page.
pub const MAX_DIR_PAGE_LIMIT: usize = 128;

/// Maximum properties stored on an inode or mutations in one `properties_patch` request.
pub const MAX_PROPERTY_CHANGES: usize = 64;

/// Maximum UTF-8 byte length of a file property name.
pub const MAX_PROPERTY_NAME_BYTES: usize = 255;

/// Maximum UTF-8 byte length of a file property namespace.
pub const MAX_PROPERTY_NAMESPACE_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    File,
    Directory,
    Symlink,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTime {
    pub seconds: i64,
    pub nanos: u32,
}

impl FileTime {
    /// Current wall-clock timestamp clamped to [`i64::MAX`] seconds since Unix epoch.
    pub fn now() -> Self {
        let (secs, nanos) = model::time::now_parts();
        Self {
            seconds: secs.min(i64::MAX as u64) as i64,
            nanos,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileAttributes {
    pub inode: u64,
    /// Strictly changes before an inode number is reused and survives restarts.
    pub generation: u64,
    pub kind: FileKind,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    /// Monotonic change counter for data, directory entries, and attributes.
    pub change: u64,
    pub atime: FileTime,
    pub mtime: FileTime,
    pub ctime: FileTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_verifier: Option<[u8; 8]>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSetAttributes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub atime: Option<FileTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime: Option<FileTime>,
    #[serde(default)]
    pub atime_now: bool,
    #[serde(default)]
    pub mtime_now: bool,
    /// Only valid when creating `FileKind::Symlink`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
}

impl FileSetAttributes {
    /// Returns `true` when no attribute mutation or symlink target is specified.
    pub fn is_empty(&self) -> bool {
        self.size.is_none()
            && self.mode.is_none()
            && self.uid.is_none()
            && self.gid.is_none()
            && self.atime.is_none()
            && self.mtime.is_none()
            && !self.atime_now
            && !self.mtime_now
            && self.symlink_target.is_none()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirEntry {
    pub cookie: u64,
    pub name: String,
    pub inode: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attrs: Option<FileAttributes>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirPage {
    pub entries: Vec<DirEntry>,
    pub eof: bool,
}

/// Name-ordered page from one admitted filesystem snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameDirPage {
    /// Directory attributes (including its version) from the same snapshot as the entries.
    pub directory: FileAttributes,
    /// Every entry must carry attributes from that snapshot; missing nodes fail the page.
    pub entries: Vec<DirEntry>,
    pub eof: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesExportInfo {
    pub export_id: [u8; 16],
    pub root: u64,
    pub dataset: u64,
}

impl FilesExportInfo {
    pub const fn dataset_id(&self) -> DatasetId {
        DatasetId(self.dataset)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EntryCondition {
    Any,
    Missing,
    Version {
        inode: u64,
        generation: u64,
        change: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropertyChange {
    pub set: bool,
    pub property: FileProperty,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeEntrySpec {
    pub parent: u64,
    pub name: String,
    pub condition: EntryCondition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TreeEditKind {
    CopyTree,
    CopyDirectoryProperties,
    MoveTree,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeEditRequest {
    pub kind: TreeEditKind,
    pub source: TreeEntrySpec,
    pub target: TreeEntrySpec,
    pub epoch: u64,
    pub recursive: bool,
}
