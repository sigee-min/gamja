//! Staging, publishing, and purging files owned by local stack bootstrap.

#[cfg(all(test, unix))]
mod crash_tests;
mod purge;
mod staging;

pub use purge::purge_state_dir;
#[cfg(test)]
pub(crate) use purge::purge_state_dir_reporting_staging;

pub use staging::StagingJournal;
pub(crate) use staging::{StagedWritePhase, replace_staged_file};

use super::{ENV_FILE_MODE, STATE_FILE_NAME, StackState};
use contracts::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use purge::PurgePlan;
use staging::{StagingCleanup, remove_staged_dir_with_hook, stage_owned_handle};
use std::{
    collections::BTreeSet,
    fmt, fs,
    path::{Component, Path, PathBuf},
};

pub(crate) const OWNER_OVERRIDE_FILE_NAME: &str = "compose.owner.yaml";

/// Why recovery or purge refused to delete a journaled staging directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StagingOwnershipLossReason {
    #[cfg(unix)]
    InvalidJournal,
    #[cfg(unix)]
    MissingEntryProof,
    #[cfg(unix)]
    PublishedEntryReplaced,
    #[cfg(unix)]
    RollbackTargetReplaced,
    #[cfg(unix)]
    Missing,
    #[cfg(unix)]
    NotDirectoryOrSymlink,
    #[cfg(unix)]
    MarkerMissingOrUnreadable,
    #[cfg(unix)]
    MarkerMismatch,
    #[cfg(unix)]
    StagedEntryMissingOrReplaced,
    #[cfg(unix)]
    DirectoryReplaced,
    #[cfg(unix)]
    UnexpectedEntry,
    #[cfg(not(unix))]
    UnsupportedPlatform,
}

impl fmt::Display for StagingOwnershipLossReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            #[cfg(unix)]
            Self::InvalidJournal => "invalid staging journal record",
            #[cfg(unix)]
            Self::MissingEntryProof => {
                "no ownership proof for `staged`, `.gamja-staging-marker`, or the staging directory"
            }
            #[cfg(unix)]
            Self::PublishedEntryReplaced => "published file is missing or foreign",
            #[cfg(unix)]
            Self::RollbackTargetReplaced => "rename destination was replaced before publication",
            #[cfg(unix)]
            Self::Missing => "staging directory is missing",
            #[cfg(unix)]
            Self::NotDirectoryOrSymlink => "staging path is a symlink or not a directory",
            #[cfg(unix)]
            Self::MarkerMissingOrUnreadable => "staging marker is missing or not a regular file",
            #[cfg(unix)]
            Self::MarkerMismatch => "staging marker identity or nonce does not match",
            #[cfg(unix)]
            Self::StagedEntryMissingOrReplaced => "`staged` is missing or foreign",
            #[cfg(unix)]
            Self::DirectoryReplaced => "staging directory was replaced",
            #[cfg(unix)]
            Self::UnexpectedEntry => "staging directory contains an unrelated entry",
            #[cfg(not(unix))]
            Self::UnsupportedPlatform => "handle-bound staging cleanup is unsupported on this OS",
        })
    }
}

/// Typed warning emitted when cleanup cannot prove ownership or remove the staging directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StagingOwnershipLost {
    pub(crate) dir: String,
    pub(crate) reason: StagingOwnershipLossReason,
}

impl StagingOwnershipLost {
    fn blocks_publication_recovery(&self) -> bool {
        match self.reason {
            #[cfg(unix)]
            StagingOwnershipLossReason::InvalidJournal
            | StagingOwnershipLossReason::RollbackTargetReplaced
            | StagingOwnershipLossReason::UnexpectedEntry => true,
            #[cfg(not(unix))]
            StagingOwnershipLossReason::UnsupportedPlatform => true,
            #[cfg(unix)]
            _ => false,
        }
    }
}

impl fmt::Display for StagingOwnershipLost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "could not safely finish cleanup of bootstrap staging directory `{}` ({})",
            self.dir, self.reason
        )
    }
}

pub(crate) fn discard_staged_file(state_dir: &Path, stack: &mut StackState) -> Result<()> {
    if let Some(warning) = discard_staged_file_reporting(state_dir, stack)? {
        eprintln!("gamja: warning: {warning}");
    }
    Ok(())
}

pub(crate) fn discard_staged_file_reporting(
    state_dir: &Path,
    stack: &mut StackState,
) -> Result<Option<StagingOwnershipLost>> {
    discard_staged_file_reporting_with_hook(state_dir, stack, || Ok(()))
}

fn discard_staged_file_reporting_with_hook(
    state_dir: &Path,
    stack: &mut StackState,
    before_remove: impl FnOnce() -> Result<()>,
) -> Result<Option<StagingOwnershipLost>> {
    require_no_purge(stack)?;
    if stack.staging.is_none() {
        return Ok(None);
    }
    let (outcome, _) = remove_staged_dir_with_hook(state_dir, stack, before_remove)?;
    let outcome = require_safe_publication_cleanup(stack, outcome)?;
    let mut next = stack.clone();
    next.staging = None;
    if state_dir.join(STATE_FILE_NAME).is_file() {
        next.save(state_dir)?;
    }
    *stack = next;
    checkpoint("staging journal cleared")?;
    Ok(match outcome {
        StagingCleanup::None => None,
        #[cfg(unix)]
        StagingCleanup::Cleaned { .. } => None,
        StagingCleanup::OwnershipLost(warning) => Some(warning),
    })
}

fn require_safe_publication_cleanup(
    stack: &StackState,
    outcome: StagingCleanup,
) -> Result<StagingCleanup> {
    if stack
        .staging
        .as_ref()
        .and_then(StagingJournal::rename_target)
        .is_some()
        && let StagingCleanup::OwnershipLost(warning) = &outcome
        && warning.blocks_publication_recovery()
    {
        return Err(Error::Conflict(warning.to_string().into()));
    }
    Ok(outcome)
}

fn require_no_purge(stack: &StackState) -> Result<()> {
    if stack
        .staging
        .as_ref()
        .is_some_and(StagingJournal::is_purging)
    {
        return Err(Error::Conflict(
            "local state purge is in progress; rerun gamja down --purge".into(),
        ));
    }
    Ok(())
}

fn checkpoint(step: &'static str) -> Result<()> {
    #[cfg(all(test, unix))]
    crash_tests::checkpoint(step)?;
    #[cfg(not(all(test, unix)))]
    let _ = step;
    Ok(())
}

fn normal_segments(path: &Path) -> Option<Vec<&str>> {
    path.components()
        .map(|comp| match comp {
            Component::Normal(seg) => seg.to_str(),
            _ => None,
        })
        .collect()
}

fn override_conflict(path: &Path) -> Error {
    Error::Conflict(
        format!(
            "refusing to replace unowned or non-regular Compose override `{}`",
            path.display()
        )
        .into(),
    )
}

fn file_matches_sha256_no_follow(path: &Path, expected_hex: &str) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => {
            let bytes = model::fs::read_bounded(path, MAX_CONFIG_BYTES)?;
            let actual = model::hex::encode(&model::crypto::sha256(&bytes));
            Ok(model::crypto::ct_eq(
                actual.as_bytes(),
                expected_hex.as_bytes(),
            ))
        }
        Ok(_) => Ok(false),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

/// Publish `<state-dir>/compose.owner.yaml`.
///
/// The first publication records the SHA-256 digest of the rendered override in
/// `pending_owner_override_sha256` and uses an atomic create-only `linkat` from the exclusive
/// staging directory so an interruption before publication can never let bootstrap overwrite or
/// purge a user file placed at the reserved path.
pub(crate) fn publish_owner_override(
    state_dir: &Path,
    stack: &mut StackState,
    yaml: &str,
) -> Result<PathBuf> {
    publish_owner_override_with_hook(state_dir, stack, yaml, &mut || Ok(()))
}

pub(crate) fn publish_owner_override_with_hook(
    state_dir: &Path,
    stack: &mut StackState,
    yaml: &str,
    before_first_publish: &mut dyn FnMut() -> Result<()>,
) -> Result<PathBuf> {
    discard_staged_file(state_dir, stack)?;
    let path = state_dir.join(OWNER_OVERRIDE_FILE_NAME);
    if stack.owned_files.contains(OWNER_OVERRIDE_FILE_NAME) {
        validate_override_file(&path, &stack.owned_files, None)?;
        replace_owned_override(state_dir, stack, &path, yaml)?;
        return Ok(path);
    }

    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_file() => {
            let matches_pending = stack
                .pending_owner_override_sha256
                .as_deref()
                .map(|expected| file_matches_sha256_no_follow(&path, expected))
                .transpose()?
                .unwrap_or(false);
            if !matches_pending {
                return Err(override_conflict(&path));
            }
            stack
                .owned_files
                .insert(OWNER_OVERRIDE_FILE_NAME.to_owned());
            stack.pending_owner_override_sha256 = None;
            replace_owned_override(state_dir, stack, &path, yaml)?;
            return Ok(path);
        }
        Ok(_) => return Err(override_conflict(&path)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    let digest = model::hex::encode(&model::crypto::sha256(yaml.as_bytes()));
    stack.pending_owner_override_sha256 = Some(digest);
    stack.save(state_dir)?;
    checkpoint("owner override intent")?;
    before_first_publish()?;

    let staged = stage_owned_handle(state_dir, stack, &path, yaml.as_bytes(), ENV_FILE_MODE)?;
    let publication = staged.link_to(OWNER_OVERRIDE_FILE_NAME);
    if publication.is_ok() {
        checkpoint("owner override linked")?;
        staged.sync_parent()?;
        checkpoint("owner override link synced")?;
    }
    discard_staged_file(state_dir, stack)?;
    match publication {
        Ok(()) => {
            stack
                .owned_files
                .insert(OWNER_OVERRIDE_FILE_NAME.to_owned());
            stack.pending_owner_override_sha256 = None;
            stack.save(state_dir)?;
            checkpoint("owner override ownership saved")?;
            Ok(path)
        }
        Err(err) => {
            stack.save(state_dir)?;
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                return Err(override_conflict(&path));
            }
            Err(err.into())
        }
    }
}

fn replace_owned_override(
    state_dir: &Path,
    stack: &mut StackState,
    path: &Path,
    yaml: &str,
) -> Result<()> {
    replace_staged_file(
        state_dir,
        stack,
        path,
        yaml.as_bytes(),
        ENV_FILE_MODE,
        &mut |_, _, _| Ok(()),
    )
}

pub(crate) fn validate_owner_override_path(
    path: &Path,
    owned: &BTreeSet<String>,
    pending_sha256: Option<&str>,
) -> Result<()> {
    if let Some(dir) = path.parent()
        && let Some(stack) = StackState::load(dir)?
    {
        require_no_purge(&stack)?;
    }
    validate_override_file(path, owned, pending_sha256)
}

fn validate_override_file(
    path: &Path,
    owned: &BTreeSet<String>,
    pending_sha256: Option<&str>,
) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {
            if owned.contains(OWNER_OVERRIDE_FILE_NAME)
                || pending_sha256
                    .map(|expected| file_matches_sha256_no_follow(path, expected))
                    .transpose()?
                    .unwrap_or(false)
            {
                return Ok(());
            }
            Err(override_conflict(path))
        }
        Ok(_) => Err(override_conflict(path)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

pub(crate) fn owned_override_path(state_dir: &Path, saved: &StackState) -> Result<Option<PathBuf>> {
    let path = state_dir.join(OWNER_OVERRIDE_FILE_NAME);
    if saved.owned_files.contains(OWNER_OVERRIDE_FILE_NAME) {
        validate_override_file(&path, &saved.owned_files, None)?;
        return Ok(path.try_exists()?.then_some(path));
    }
    if let Some(expected) = saved.pending_owner_override_sha256.as_deref()
        && file_matches_sha256_no_follow(&path, expected)?
    {
        return Ok(Some(path));
    }
    Ok(None)
}
