//! Exclusive per-run staging directory creation, handle-bound I/O, and verified cleanup.

mod proof;
mod recovery;

#[cfg(unix)]
pub(super) use proof::EntryMatch;
pub(super) use proof::{EntryProof, FileIdentity};
pub(super) use recovery::remove_staged_dir_with_hook;

use super::super::StackState;
#[cfg(unix)]
use super::{
    super::{ensure_private_dir, generate_owner_id},
    checkpoint, discard_staged_file, normal_segments,
};
use super::{PurgePlan, StagingOwnershipLossReason, StagingOwnershipLost};
use model::{Error, Result};
#[cfg(unix)]
use rustix::{
    fd::OwnedFd,
    fs::{AtFlags, CWD, Mode, OFlags, fchmod, fsync, linkat, mkdirat, openat, renameat, statat},
    io::Errno,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::Write,
    path::{Path, PathBuf},
};

#[cfg(unix)]
const STAGING_DIR_PREFIX: &str = ".gamja-stage-";
#[cfg(unix)]
const STAGING_MARKER_FILE_NAME: &str = ".gamja-staging-marker";
#[cfg(unix)]
const STAGED_ENTRY_FILE_NAME: &str = "staged";
#[cfg(unix)]
const STAGING_NONCE_HEX_LEN: usize = 32;

/// Journal record for an exclusively created per-run staging directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagingJournal {
    /// Relative path beneath the state directory of the exclusive staging directory.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dir: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nonce: String,
    /// Missing proof on an older staging record grants no cleanup authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proof: Option<StagingProof>,
    pub(super) phase: OwnedFilesPhase,
}

/// Each destructive operation is authorized by a durable phase before it runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum OwnedFilesPhase {
    Creating,
    Staged,
    Renaming(RenameIntent),
    Cleaning {
        publication: Publication,
        step: CleanupStep,
    },
    Purging(PurgePlan),
    RemovingState,
}

impl StagingJournal {
    pub(super) fn purge(phase: OwnedFilesPhase) -> Self {
        Self {
            dir: String::new(),
            nonce: String::new(),
            proof: None,
            phase,
        }
    }

    pub(super) fn is_purging(&self) -> bool {
        matches!(
            self.phase,
            OwnedFilesPhase::Purging(_) | OwnedFilesPhase::RemovingState
        )
    }

    #[cfg(unix)]
    fn ownership_lost(&self, reason: StagingOwnershipLossReason) -> StagingCleanup {
        StagingCleanup::OwnershipLost(StagingOwnershipLost {
            dir: self.dir.clone(),
            reason,
        })
    }

    pub(super) fn rename_target(&self) -> Option<&str> {
        match &self.phase {
            OwnedFilesPhase::Renaming(intent)
            | OwnedFilesPhase::Cleaning {
                publication: Publication::RolledBackRename(intent),
                ..
            } => Some(&intent.target),
            OwnedFilesPhase::Cleaning {
                publication: Publication::Published(target),
                ..
            } => Some(target),
            _ => None,
        }
    }

    #[cfg(unix)]
    pub(super) fn published_proof(
        &self,
        publication: &Publication,
        relative_file: &str,
    ) -> Option<&EntryProof> {
        let Publication::Published(target) = publication else {
            return None;
        };
        let path = Path::new(&self.dir).parent()?.join(target);
        (path == Path::new(relative_file)).then_some(&self.proof.as_ref()?.staged)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct RenameIntent {
    target: String,
    previous: Option<FileIdentity>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Publication {
    Unpublished,
    RolledBackRename(RenameIntent),
    Published(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum CleanupStep {
    StagedFile,
    Marker,
    Directory,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StagedWritePhase {
    BeforeRename,
    RenameSynced,
    BeforeCleanup,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct StagingProof {
    directory: EntryProof,
    marker: EntryProof,
    staged: EntryProof,
}

pub(super) enum StagingCleanup {
    None,
    #[cfg(unix)]
    Cleaned {
        parent_dir: PathBuf,
    },
    OwnershipLost(StagingOwnershipLost),
}

pub(crate) fn replace_staged_file(
    state_dir: &Path,
    stack: &mut StackState,
    target: &Path,
    bytes: &[u8],
    mode: u32,
    hook: &mut dyn FnMut(StagedWritePhase, &Path, &Path) -> Result<()>,
) -> Result<()> {
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::InvalidArgument("invalid bootstrap staging target".into()))?;
    let staged = stage_owned_handle(state_dir, stack, target, bytes, mode)?;
    hook(StagedWritePhase::BeforeRename, staged.path(), target)?;
    staged.rename_to(state_dir, stack, name, || {
        hook(StagedWritePhase::RenameSynced, staged.path(), target)
    })?;
    hook(StagedWritePhase::BeforeCleanup, staged.path(), target)?;
    discard_staged_file(state_dir, stack)
}

pub(super) fn stage_owned_handle(
    state_dir: &Path,
    stack: &mut StackState,
    target: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<StagedHandle> {
    stage_owned_handle_with_hooks(
        state_dir,
        stack,
        target,
        mode,
        |_| Ok(()),
        |file| Ok(file.write_all(bytes)?),
    )
}

#[cfg(unix)]
pub(super) struct StagedHandle {
    location: StagingLocation,
    path: PathBuf,
    proof: StagingProof,
}

#[cfg(unix)]
struct StagingLocation {
    parent_fd: OwnedFd,
    dirfd: OwnedFd,
    parent_dir: PathBuf,
    dir_name: String,
}

#[cfg(unix)]
impl StagedHandle {
    fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn link_to(&self, target_name: &str) -> std::io::Result<()> {
        self.verify_source().map_err(std::io::Error::other)?;
        linkat(
            &self.location.dirfd,
            STAGED_ENTRY_FILE_NAME,
            &self.location.parent_fd,
            target_name,
            AtFlags::empty(),
        )
        .map_err(std::io::Error::from)
    }

    pub(super) fn sync_parent(&self) -> Result<()> {
        sync_fd(&self.location.parent_fd)
    }

    fn rename_to(
        &self,
        state_dir: &Path,
        stack: &mut StackState,
        target: &str,
        after_sync: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let previous = identity_at(&self.location.parent_fd, target)?;
        set_staging_phase(
            state_dir,
            stack,
            OwnedFilesPhase::Renaming(RenameIntent {
                target: target.to_owned(),
                previous,
            }),
        )?;
        checkpoint("rename intent")?;
        self.verify_source()?;
        renameat(
            &self.location.dirfd,
            STAGED_ENTRY_FILE_NAME,
            &self.location.parent_fd,
            target,
        )
        .map_err(std::io::Error::from)?;
        checkpoint("rename applied")?;
        sync_fd(&self.location.parent_fd)?;
        checkpoint("rename destination synced")?;
        sync_fd(&self.location.dirfd)?;
        checkpoint("rename source synced")?;
        after_sync()
    }

    fn verify_source(&self) -> Result<()> {
        let dir = open_dir_child(&self.location.parent_fd, &self.location.dir_name)?;
        if let Ok(fd) = dir
            && self.proof.directory.matches(&fd)?
            && self
                .proof
                .staged
                .matches_file_at(&self.location.dirfd, STAGED_ENTRY_FILE_NAME)?
                == EntryMatch::Owned
        {
            return Ok(());
        }
        Err(Error::Conflict(
            "staged publication source was replaced".into(),
        ))
    }
}

#[cfg(unix)]
fn stage_owned_handle_with_hooks(
    state_dir: &Path,
    stack: &mut StackState,
    target: &Path,
    mode: u32,
    before_mkdir: impl FnOnce(&Path) -> Result<()>,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<StagedHandle> {
    use std::os::unix::fs::PermissionsExt;

    discard_staged_file(state_dir, stack)?;
    ensure_private_dir(state_dir)?;
    let invalid = || Error::InvalidArgument("invalid bootstrap staging path".into());
    let rel_target = target.strip_prefix(state_dir).map_err(|_| invalid())?;
    let parent_segments = normal_segments(rel_target.parent().unwrap_or_else(|| Path::new("")))
        .ok_or_else(invalid)?;
    let (parent_fd, parent_dir) =
        open_dir_chain(state_dir, &parent_segments)?.map_err(|reason| {
            Error::InvalidArgument(format!("invalid staging parent: {reason}").into())
        })?;

    let nonce = generate_owner_id()?;
    let dir_name = format!("{STAGING_DIR_PREFIX}{nonce}");
    let rel_dir = if parent_segments.is_empty() {
        dir_name.clone()
    } else {
        format!("{}/{dir_name}", parent_segments.join("/"))
    };
    let dir_path = parent_dir.join(&dir_name);
    before_mkdir(&dir_path)?;

    EntryProof::check_support(&parent_fd)?;
    let mut proof = StagingProof {
        directory: EntryProof::new(generate_owner_id()?),
        marker: EntryProof::new(generate_owner_id()?),
        staged: EntryProof::new(generate_owner_id()?),
    };
    let journal = StagingJournal {
        dir: rel_dir,
        nonce,
        proof: Some(proof.clone()),
        phase: OwnedFilesPhase::Creating,
    };
    save_staging(state_dir, stack, Some(journal.clone()))?;
    checkpoint("staging intent")?;

    match mkdirat(&parent_fd, &dir_name, Mode::RWXU) {
        Ok(()) => {}
        Err(Errno::EXIST) => {
            save_staging(state_dir, stack, None)?;
            return Err(Error::Conflict(
                format!(
                    "bootstrap staging directory `{}` already exists",
                    dir_path.display()
                )
                .into(),
            ));
        }
        Err(err) => return Err(std::io::Error::from(err).into()),
    }

    let dirfd = open_dir_child(&parent_fd, &dir_name)?
        .map_err(|reason| Error::Conflict(format!("staging directory race: {reason}").into()))?;
    fchmod(&dirfd, Mode::RWXU).map_err(std::io::Error::from)?;

    // A crash before an entry is stamped leaves it unowned. Persist the stamp
    // before syncing the directory entry that makes the inode reachable.
    proof.directory.stamp(&dirfd)?;
    sync_fd(&dirfd)?;
    sync_fd(&parent_fd)?;
    checkpoint("staging directory tagged")?;

    let mut marker = open_excl_file(&dirfd, STAGING_MARKER_FILE_NAME)?;
    proof.marker.stamp(&marker)?;
    marker.write_all(journal.nonce.as_bytes())?;
    marker.sync_all()?;
    sync_fd(&dirfd)?;
    proof.marker.record_contents(&marker)?;
    checkpoint("staging marker tagged")?;

    let mut file = open_excl_file(&dirfd, STAGED_ENTRY_FILE_NAME)?;
    proof.staged.stamp(&file)?;
    file.sync_all()?;
    sync_fd(&dirfd)?;
    checkpoint("staging file tagged")?;

    // During the write, the inode's nonce and identity cover partial contents.
    let mut journal = StagingJournal {
        proof: Some(proof.clone()),
        phase: OwnedFilesPhase::Staged,
        ..journal
    };
    save_staging(state_dir, stack, Some(journal.clone()))?;
    checkpoint("staging recorded")?;

    write(&mut file)?;
    file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    file.sync_all()?;
    proof.staged.record_contents(&file)?;
    journal.proof = Some(proof.clone());
    save_staging(state_dir, stack, Some(journal))?;
    checkpoint("staged contents synced")?;

    Ok(StagedHandle {
        location: StagingLocation {
            parent_fd,
            dirfd,
            parent_dir,
            dir_name,
        },
        path: dir_path.join(STAGED_ENTRY_FILE_NAME),
        proof,
    })
}

#[cfg(unix)]
fn classify_open_dir_err(err: Errno) -> Result<StagingOwnershipLossReason> {
    match err {
        Errno::NOENT => Ok(StagingOwnershipLossReason::Missing),
        Errno::NOTDIR | Errno::LOOP | Errno::MLINK => {
            Ok(StagingOwnershipLossReason::NotDirectoryOrSymlink)
        }
        other => Err(std::io::Error::from(other).into()),
    }
}

#[cfg(unix)]
fn open_dir_child(
    parent: &OwnedFd,
    name: &str,
) -> Result<std::result::Result<OwnedFd, StagingOwnershipLossReason>> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(parent, name, flags, Mode::empty()) {
        Ok(fd) => Ok(Ok(fd)),
        Err(err) => Ok(Err(classify_open_dir_err(err)?)),
    }
}

#[cfg(unix)]
pub(super) fn open_dir_chain(
    state_dir: &Path,
    segments: &[&str],
) -> Result<std::result::Result<(OwnedFd, PathBuf), StagingOwnershipLossReason>> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let mut cur_fd = match openat(CWD, state_dir, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(err) => return Ok(Err(classify_open_dir_err(err)?)),
    };
    let mut cur_path = state_dir.to_path_buf();
    for seg in segments {
        match open_dir_child(&cur_fd, seg)? {
            Ok(fd) => {
                cur_fd = fd;
                cur_path.push(seg);
            }
            Err(reason) => return Ok(Err(reason)),
        }
    }
    Ok(Ok((cur_fd, cur_path)))
}

#[cfg(unix)]
fn open_excl_file(dirfd: &OwnedFd, name: &str) -> Result<File> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(dirfd, name, flags, Mode::RUSR | Mode::WUSR).map_err(std::io::Error::from)?;
    Ok(File::from(fd))
}

#[cfg(unix)]
fn identity_at(dirfd: &OwnedFd, name: impl rustix::path::Arg) -> Result<Option<FileIdentity>> {
    match statat(dirfd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat.into())),
        Err(Errno::NOENT) => Ok(None),
        Err(err) => Err(std::io::Error::from(err).into()),
    }
}

#[cfg(unix)]
fn set_staging_phase(
    state_dir: &Path,
    stack: &mut StackState,
    phase: OwnedFilesPhase,
) -> Result<()> {
    let mut journal = stack
        .staging
        .clone()
        .ok_or_else(|| Error::backend_message("live staging journal is missing"))?;
    journal.phase = phase;
    save_staging(state_dir, stack, Some(journal))
}

#[cfg(unix)]
fn save_staging(
    state_dir: &Path,
    stack: &mut StackState,
    journal: Option<StagingJournal>,
) -> Result<()> {
    let mut next = stack.clone();
    next.staging = journal;
    next.save(state_dir)?;
    stack.staging = next.staging;
    Ok(())
}

#[cfg(unix)]
pub(super) fn sync_fd(fd: &OwnedFd) -> Result<()> {
    Ok(fsync(fd).map_err(std::io::Error::from)?)
}

#[cfg(not(unix))]
#[derive(Debug)]
struct StagedWritesUnsupported;

#[cfg(not(unix))]
impl std::fmt::Display for StagedWritesUnsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("handle-bound staged writes are not supported on this platform")
    }
}

#[cfg(not(unix))]
impl std::error::Error for StagedWritesUnsupported {}

#[cfg(not(unix))]
pub(super) enum StagedHandle {}

#[cfg(not(unix))]
impl StagedHandle {
    fn path(&self) -> &Path {
        match *self {}
    }

    pub(super) fn link_to(&self, _: &str) -> std::io::Result<()> {
        match *self {}
    }

    pub(super) fn sync_parent(&self) -> Result<()> {
        match *self {}
    }

    fn rename_to(
        &self,
        _: &Path,
        _: &mut StackState,
        _: &str,
        _: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        match *self {}
    }
}

#[cfg(not(unix))]
fn stage_owned_handle_with_hooks(
    _: &Path,
    _: &mut StackState,
    _: &Path,
    _: u32,
    _: impl FnOnce(&Path) -> Result<()>,
    _: impl FnOnce(&mut File) -> Result<()>,
) -> Result<StagedHandle> {
    Err(Error::backend(StagedWritesUnsupported))
}
