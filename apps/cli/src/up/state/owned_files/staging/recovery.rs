//! Reopen a journaled staging directory and verify its authority before cleanup.

#[cfg(not(unix))]
use super::StagingOwnershipLost;
#[cfg(unix)]
use super::{
    CleanupStep, EntryMatch, EntryProof, FileIdentity, OwnedFilesPhase, STAGED_ENTRY_FILE_NAME,
    STAGING_DIR_PREFIX, STAGING_MARKER_FILE_NAME, STAGING_NONCE_HEX_LEN, StagingJournal,
    StagingLocation, identity_at, normal_segments, open_dir_chain, open_dir_child,
    set_staging_phase, sync_fd,
};
use super::{Publication, StackState, StagingCleanup, StagingOwnershipLossReason};
#[cfg(unix)]
use model::Error;
use model::Result;
#[cfg(unix)]
use rustix::{
    fd::OwnedFd,
    fs::{AtFlags, Dir, FileType, statat, unlinkat},
    io::Errno,
};
use std::path::Path;

#[cfg(unix)]
fn parse_journal_dir(journal: &StagingJournal) -> Option<(Vec<&str>, &str)> {
    let valid_nonce = journal.nonce.len() == STAGING_NONCE_HEX_LEN
        && journal
            .nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !valid_nonce {
        return None;
    }
    let mut segments = normal_segments(Path::new(&journal.dir))?;
    let dir_name = segments.pop()?;
    (dir_name.strip_prefix(STAGING_DIR_PREFIX) == Some(journal.nonce.as_str()))
        .then_some((segments, dir_name))
}

#[cfg(unix)]
pub(in super::super) fn remove_staged_dir(
    state_dir: &Path,
    stack: &mut StackState,
) -> Result<(StagingCleanup, Publication)> {
    let Some(journal) = stack.staging.clone() else {
        return Ok((StagingCleanup::None, Publication::Unpublished));
    };
    let lost = |reason| Ok((journal.ownership_lost(reason), Publication::Unpublished));
    let Some((parent_segments, dir_name)) = parse_journal_dir(&journal) else {
        return lost(StagingOwnershipLossReason::InvalidJournal);
    };
    // Without a verifiable destination, clearing the journal must also drop
    // the inventory claim that would otherwise authorize a later purge.
    let unverified = |stack: &mut StackState, reason| {
        if let Some(target) = journal.rename_target() {
            relinquish_target(stack, &journal, target)?;
        }
        lost(reason)
    };
    let Some(proof) = &journal.proof else {
        return unverified(stack, StagingOwnershipLossReason::MissingEntryProof);
    };
    let (parent_fd, parent_dir) = match open_dir_chain(state_dir, &parent_segments)? {
        Ok(res) => res,
        Err(reason) => return unverified(stack, reason),
    };

    let opened = open_dir_child(&parent_fd, dir_name)?;
    let (publication, step) = match &journal.phase {
        OwnedFilesPhase::Creating | OwnedFilesPhase::Staged => {
            (Publication::Unpublished, CleanupStep::StagedFile)
        }
        OwnedFilesPhase::Renaming(intent) => {
            validate_target(&intent.target)?;
            if proof.staged.matches_file_at(&parent_fd, &intent.target)? == EntryMatch::Owned {
                (
                    Publication::Published(intent.target.clone()),
                    CleanupStep::Marker,
                )
            } else if let Ok(fd) = &opened
                && proof.directory.matches(fd)?
                && proof.staged.matches_file_at(fd, STAGED_ENTRY_FILE_NAME)? == EntryMatch::Owned
            {
                (
                    Publication::RolledBackRename(intent.clone()),
                    CleanupStep::StagedFile,
                )
            } else {
                // The source is gone or foreign and the destination lacks the publication proof.
                return unverified(stack, StagingOwnershipLossReason::PublishedEntryReplaced);
            }
        }
        OwnedFilesPhase::Cleaning { publication, step } => (publication.clone(), *step),
        _ => return lost(StagingOwnershipLossReason::InvalidJournal),
    };
    match &publication {
        Publication::Published(target) => {
            validate_target(target)?;
            if proof.staged.matches_file_at(&parent_fd, target)? != EntryMatch::Owned {
                return unverified(stack, StagingOwnershipLossReason::PublishedEntryReplaced);
            }
        }
        Publication::RolledBackRename(intent)
            if target_identity(&parent_fd, &intent.target)? != intent.previous =>
        {
            return lost(StagingOwnershipLossReason::RollbackTargetReplaced);
        }
        _ => {}
    }

    // Staging cleanup can lose ownership before its first phase checkpoint.
    // Purge still needs the verified rename outcome in that case.
    let lost = |reason| Ok((journal.ownership_lost(reason), publication.clone()));
    let dirfd = match opened {
        Ok(fd) => fd,
        Err(StagingOwnershipLossReason::Missing) if step == CleanupStep::Directory => {
            sync_fd(&parent_fd)?;
            return Ok((StagingCleanup::Cleaned { parent_dir }, publication));
        }
        Err(StagingOwnershipLossReason::Missing) if journal.phase == OwnedFilesPhase::Creating => {
            sync_fd(&parent_fd)?;
            return Ok((StagingCleanup::None, publication));
        }
        Err(reason) => return lost(reason),
    };
    let location = StagingLocation {
        parent_fd,
        dirfd,
        parent_dir,
        dir_name: dir_name.to_owned(),
    };

    let recovering = matches!(journal.phase, OwnedFilesPhase::Cleaning { .. });
    if let Some(reason) = verify_marker(
        &location.dirfd,
        &proof.marker,
        !proof.marker.is_bound() || (recovering && step != CleanupStep::StagedFile),
    )? {
        return lost(reason);
    }
    if !proof.directory.matches(&location.dirfd)? {
        return lost(StagingOwnershipLossReason::DirectoryReplaced);
    }
    match proof
        .staged
        .matches_file_at(&location.dirfd, STAGED_ENTRY_FILE_NAME)?
    {
        EntryMatch::Owned if step == CleanupStep::StagedFile => {}
        EntryMatch::Missing
            if !proof.staged.is_bound() || recovering || step != CleanupStep::StagedFile => {}
        _ => return lost(StagingOwnershipLossReason::StagedEntryMissingOrReplaced),
    }

    if !recovering && matches!(publication, Publication::Published(_)) {
        // Preserve the publication and its journal intact if cleanup cannot proceed.
        for entry in Dir::read_from(&location.dirfd).map_err(std::io::Error::from)? {
            let entry = entry.map_err(std::io::Error::from)?;
            if !matches!(entry.file_name().to_bytes(), b"." | b"..")
                && entry.file_name().to_bytes() != STAGING_MARKER_FILE_NAME.as_bytes()
            {
                return lost(StagingOwnershipLossReason::UnexpectedEntry);
            }
        }
        // The publisher may have crashed immediately after rename.
        sync_fd(&location.parent_fd)?;
        sync_fd(&location.dirfd)?;
    }

    let cleanup = location.cleanup(state_dir, stack, &journal, &publication, step)?;
    Ok((cleanup, publication))
}

#[cfg(unix)]
fn validate_target(target: &str) -> Result<()> {
    if normal_segments(Path::new(target)).is_some_and(|parts| parts.as_slice() == [target]) {
        Ok(())
    } else {
        Err(Error::InvalidArgument(
            "invalid staged publication target".into(),
        ))
    }
}

#[cfg(unix)]
fn target_identity(parent: &OwnedFd, target: &str) -> Result<Option<FileIdentity>> {
    validate_target(target)?;
    identity_at(parent, target)
}

#[cfg(unix)]
fn relinquish_target(stack: &mut StackState, journal: &StagingJournal, target: &str) -> Result<()> {
    validate_target(target)?;
    let parent = Path::new(&journal.dir)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let path = parent.join(target);
    if let Some(rel) = path.to_str() {
        stack.owned_files.remove(rel);
        stack.pending_direct_tls_files.remove(rel);
        if rel == super::super::OWNER_OVERRIDE_FILE_NAME {
            stack.pending_owner_override_sha256 = None;
        }
        eprintln!("gamja: warning: leaving unproven bootstrap publication `{rel}`");
    }
    Ok(())
}

#[cfg(unix)]
impl StagingLocation {
    fn cleanup(
        self,
        state_dir: &Path,
        stack: &mut StackState,
        journal: &StagingJournal,
        publication: &Publication,
        first: CleanupStep,
    ) -> Result<StagingCleanup> {
        let lost = |reason| Ok(journal.ownership_lost(reason));
        let Some(proof) = &journal.proof else {
            return lost(StagingOwnershipLossReason::InvalidJournal);
        };
        let steps = match first {
            CleanupStep::StagedFile => &[
                CleanupStep::StagedFile,
                CleanupStep::Marker,
                CleanupStep::Directory,
            ][..],
            CleanupStep::Marker => &[CleanupStep::Marker, CleanupStep::Directory],
            CleanupStep::Directory => &[CleanupStep::Directory],
        };
        for &step in steps {
            let phase = OwnedFilesPhase::Cleaning {
                publication: publication.clone(),
                step,
            };
            if stack
                .staging
                .as_ref()
                .is_some_and(|saved| saved.phase != phase)
            {
                set_staging_phase(state_dir, stack, phase)?;
            }
            let (entry, entry_proof, reason) = match step {
                CleanupStep::StagedFile => (
                    STAGED_ENTRY_FILE_NAME,
                    &proof.staged,
                    StagingOwnershipLossReason::StagedEntryMissingOrReplaced,
                ),
                CleanupStep::Marker => (
                    STAGING_MARKER_FILE_NAME,
                    &proof.marker,
                    StagingOwnershipLossReason::MarkerMismatch,
                ),
                CleanupStep::Directory => break,
            };
            // POSIX has no fd-bound unlink. The compare/unlink window inside this private
            // directory requires the same UID, which bootstrap's threat model excludes.
            match entry_proof.matches_file_at(&self.dirfd, entry)? {
                EntryMatch::Foreign => return lost(reason),
                EntryMatch::Owned => {
                    unlinkat(&self.dirfd, entry, AtFlags::empty()).map_err(std::io::Error::from)?
                }
                EntryMatch::Missing => {}
            }
            sync_fd(&self.dirfd)?;
        }

        let Ok(current) = open_dir_child(&self.parent_fd, &self.dir_name)? else {
            return lost(StagingOwnershipLossReason::DirectoryReplaced);
        };
        if !proof.directory.matches(&current)? {
            return lost(StagingOwnershipLossReason::DirectoryReplaced);
        }
        match unlinkat(&self.parent_fd, &self.dir_name, AtFlags::REMOVEDIR) {
            Ok(()) => {
                sync_fd(&self.parent_fd)?;
                Ok(StagingCleanup::Cleaned {
                    parent_dir: self.parent_dir,
                })
            }
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::MLINK) => {
                lost(StagingOwnershipLossReason::DirectoryReplaced)
            }
            Err(Errno::NOTEMPTY | Errno::EXIST) => {
                lost(StagingOwnershipLossReason::UnexpectedEntry)
            }
            Err(err) => Err(std::io::Error::from(err).into()),
        }
    }
}

#[cfg(unix)]
fn verify_marker(
    dirfd: &OwnedFd,
    proof: &EntryProof,
    may_be_missing: bool,
) -> Result<Option<StagingOwnershipLossReason>> {
    Ok(
        match proof.matches_file_at(dirfd, STAGING_MARKER_FILE_NAME)? {
            EntryMatch::Owned => None,
            EntryMatch::Missing if may_be_missing => None,
            EntryMatch::Missing => Some(StagingOwnershipLossReason::MarkerMissingOrUnreadable),
            EntryMatch::Foreign => {
                let stat = statat(dirfd, STAGING_MARKER_FILE_NAME, AtFlags::SYMLINK_NOFOLLOW);
                if stat.is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode).is_file()) {
                    Some(StagingOwnershipLossReason::MarkerMismatch)
                } else {
                    Some(StagingOwnershipLossReason::MarkerMissingOrUnreadable)
                }
            }
        },
    )
}

#[cfg(not(unix))]
pub(in super::super) fn remove_staged_dir(
    _: &Path,
    stack: &mut StackState,
) -> Result<(StagingCleanup, Publication)> {
    let cleanup = match stack.staging.as_ref() {
        None => StagingCleanup::None,
        Some(journal) => StagingCleanup::OwnershipLost(StagingOwnershipLost {
            dir: journal.dir.clone(),
            reason: StagingOwnershipLossReason::UnsupportedPlatform,
        }),
    };
    Ok((cleanup, Publication::Unpublished))
}
