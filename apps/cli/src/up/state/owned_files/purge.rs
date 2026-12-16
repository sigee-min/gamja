//! Durable purge of the local bootstrap file inventory.

use super::{StackState, StagingOwnershipLost};
use model::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[cfg(unix)]
use super::{
    OWNER_OVERRIDE_FILE_NAME, STATE_FILE_NAME, StagingJournal, checkpoint,
    file_matches_sha256_no_follow, normal_segments, remove_staged_dir_with_hook,
    require_safe_publication_cleanup,
    staging::{EntryMatch, OwnedFilesPhase, Publication, StagingCleanup, open_dir_chain, sync_fd},
};
#[cfg(unix)]
use model::Error;
#[cfg(unix)]
use rustix::{
    fd::OwnedFd,
    fs::{AtFlags, FileType, statat, unlinkat},
    io::Errno,
};
#[cfg(unix)]
use std::{collections::BTreeSet, fs, path::PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct PurgePlan {
    files: Vec<PurgeEntry>,
    directories: Vec<PurgeEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PurgeEntry {
    path: String,
    #[serde(deserialize_with = "Option::deserialize")]
    proof: Option<PurgeProof>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PurgeProof {
    Staged(super::staging::EntryProof),
    Inventory {
        identity: super::staging::FileIdentity,
        modified_at: Option<(i128, i128)>,
    },
}

/// Remove bootstrap-owned files without following symlinks or deleting unrelated files.
pub fn purge_state_dir(state_dir: &Path, saved: &StackState) -> Result<bool> {
    let (removed_any, warning) = purge_state_dir_reporting_staging(state_dir, saved)?;
    if let Some(warning) = warning {
        eprintln!("gamja: warning: {warning}");
    }
    Ok(removed_any)
}

#[cfg(unix)]
pub(crate) fn purge_state_dir_reporting_staging(
    state_dir: &Path,
    saved: &StackState,
) -> Result<(bool, Option<StagingOwnershipLost>)> {
    let state_path = state_dir.join(STATE_FILE_NAME);
    let has_state = match fs::symlink_metadata(&state_path) {
        Ok(meta) if meta.is_file() => true,
        Ok(_) => return Err(purge_conflict(&state_path)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(err.into()),
    };
    let mut recovery = saved.clone();
    let mut warning = None;
    let mut removed_any = false;
    if !recovery
        .staging
        .as_ref()
        .is_some_and(StagingJournal::is_purging)
    {
        // Keep the published targets available for verifying the staging journal. The
        // purge plan replaces that journal only after its last operation is durable.
        let (outcome, publication) =
            remove_staged_dir_with_hook(state_dir, &mut recovery, || Ok(()))?;
        let staging_parent = match require_safe_publication_cleanup(&recovery, outcome)? {
            StagingCleanup::None => None,
            StagingCleanup::Cleaned { parent_dir } => {
                removed_any = true;
                Some(parent_dir)
            }
            StagingCleanup::OwnershipLost(lost) => {
                warning = Some(lost);
                None
            }
        };
        let plan = PurgePlan::capture(
            state_dir,
            &recovery,
            &publication,
            staging_parent.as_deref(),
        )?;
        if !has_state && plan.files.is_empty() && plan.directories.is_empty() {
            return Ok((removed_any, warning));
        }
        recovery.staging = Some(StagingJournal::purge(OwnedFilesPhase::Purging(plan)));
        recovery.save(state_dir)?;
        checkpoint("purge plan saved")?;
    }

    if let Some(OwnedFilesPhase::Purging(plan)) = recovery.staging.as_ref().map(|j| &j.phase) {
        for entry in &plan.files {
            removed_any |= entry.remove(state_dir, AtFlags::empty(), FileType::RegularFile)?;
        }
        for entry in &plan.directories {
            removed_any |= entry.remove(state_dir, AtFlags::REMOVEDIR, FileType::Directory)?;
        }
        recovery.staging = Some(StagingJournal::purge(OwnedFilesPhase::RemovingState));
        recovery.save(state_dir)?;
        checkpoint("state unlink intent")?;
    }

    let (root, _) = open_dir_chain(state_dir, &[])?.map_err(|_| purge_conflict(state_dir))?;
    match unlinkat(&root, STATE_FILE_NAME, AtFlags::empty()) {
        Ok(()) => removed_any = true,
        Err(Errno::NOENT) => {}
        Err(err) => return Err(std::io::Error::from(err).into()),
    }
    checkpoint("state unlinked")?;
    sync_fd(&root)?;
    checkpoint("state unlink synced")?;
    Ok((removed_any, warning))
}

#[cfg(unix)]
impl PurgePlan {
    fn capture(
        state_dir: &Path,
        stack: &StackState,
        publication: &Publication,
        staging_parent: Option<&Path>,
    ) -> Result<Self> {
        let mut files = Vec::new();
        let mut parents = BTreeSet::new();
        if let Some(parent) = staging_parent {
            record_ancestors(state_dir, parent, &mut parents);
        }
        let mut candidates: BTreeSet<&str> = stack
            .owned_files
            .union(&stack.pending_direct_tls_files)
            .map(String::as_str)
            .collect();
        if let Some(expected) = stack.pending_owner_override_sha256.as_deref()
            && file_matches_sha256_no_follow(&state_dir.join(OWNER_OVERRIDE_FILE_NAME), expected)?
        {
            candidates.insert(OWNER_OVERRIDE_FILE_NAME);
        }
        candidates.remove(STATE_FILE_NAME);
        for rel in candidates {
            let Some((fd, parent, name)) = open_parent(state_dir, rel)? else {
                continue;
            };
            match statat(&fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) if FileType::from_raw_mode(stat.st_mode).is_file() => {
                    let proof = stack
                        .staging
                        .as_ref()
                        .and_then(|journal| journal.published_proof(publication, rel))
                        .cloned()
                        .map_or_else(
                            || PurgeProof::Inventory {
                                identity: stat.into(),
                                modified_at: Some((
                                    stat.st_mtime.into(),
                                    stat.st_mtime_nsec.into(),
                                )),
                            },
                            PurgeProof::Staged,
                        );
                    files.push(PurgeEntry {
                        path: rel.to_owned(),
                        proof: Some(proof),
                    });
                    record_ancestors(state_dir, &parent, &mut parents);
                }
                Err(Errno::NOENT) => record_ancestors(state_dir, &parent, &mut parents),
                Ok(_) => {}
                Err(err) => return Err(std::io::Error::from(err).into()),
            }
        }

        let mut directories = Vec::new();
        for path in parents {
            let Some(rel) = path.strip_prefix(state_dir).ok().and_then(Path::to_str) else {
                continue;
            };
            let Some((fd, _, name)) = open_parent(state_dir, rel)? else {
                continue;
            };
            match statat(&fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) if FileType::from_raw_mode(stat.st_mode).is_dir() => {
                    directories.push(PurgeEntry {
                        path: rel.to_owned(),
                        proof: Some(PurgeProof::Inventory {
                            identity: stat.into(),
                            modified_at: None,
                        }),
                    });
                }
                Ok(_) | Err(Errno::NOENT) => {}
                Err(err) => return Err(std::io::Error::from(err).into()),
            }
        }
        directories
            .sort_by_key(|entry| std::cmp::Reverse(Path::new(&entry.path).components().count()));
        Ok(Self { files, directories })
    }
}

#[cfg(unix)]
impl PurgeEntry {
    fn remove(&self, state_dir: &Path, flags: AtFlags, kind: FileType) -> Result<bool> {
        let Some(proof) = &self.proof else {
            eprintln!(
                "gamja: warning: leaving purge entry `{}` without ownership proof",
                self.path
            );
            return Ok(false);
        };
        let Some((parent, _, name)) = open_parent(state_dir, &self.path)? else {
            return Ok(false);
        };
        let status = match proof {
            PurgeProof::Staged(staged) => staged.matches_file_at(&parent, name)?,
            PurgeProof::Inventory {
                identity,
                modified_at,
            } => match statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat)
                    if *identity == stat.into()
                        && FileType::from_raw_mode(stat.st_mode) == kind
                        && modified_at.is_none_or(|timestamp| {
                            timestamp == (stat.st_mtime.into(), stat.st_mtime_nsec.into())
                        }) =>
                {
                    EntryMatch::Owned
                }
                Ok(_) => return Err(purge_conflict(&state_dir.join(&self.path))),
                Err(Errno::NOENT) => EntryMatch::Missing,
                Err(err) => return Err(std::io::Error::from(err).into()),
            },
        };
        let removed = match status {
            EntryMatch::Foreign => {
                eprintln!(
                    "gamja: warning: leaving foreign staged purge entry `{}`",
                    self.path
                );
                false
            }
            EntryMatch::Missing => false,
            EntryMatch::Owned => {
                checkpoint("before purge entry removal")?;
                match unlinkat(&parent, name, flags) {
                    Ok(()) => true,
                    Err(Errno::NOENT) => false,
                    Err(Errno::NOTEMPTY | Errno::EXIST | Errno::BUSY) if kind.is_dir() => false,
                    Err(err) => return Err(std::io::Error::from(err).into()),
                }
            }
        };
        checkpoint(if kind.is_dir() {
            "purge directory removed"
        } else {
            "purge file unlinked"
        })?;
        sync_fd(&parent)?;
        checkpoint("purge entry removal synced")?;
        Ok(removed)
    }
}

#[cfg(unix)]
fn open_parent<'a>(state_dir: &Path, rel: &'a str) -> Result<Option<(OwnedFd, PathBuf, &'a str)>> {
    let Some(mut parts) = normal_segments(Path::new(rel)) else {
        return Ok(None);
    };
    let Some(name) = parts.pop() else {
        return Ok(None);
    };
    Ok(open_dir_chain(state_dir, &parts)?
        .ok()
        .map(|(fd, dir)| (fd, dir, name)))
}

#[cfg(unix)]
fn record_ancestors(state_dir: &Path, parent: &Path, dirs: &mut BTreeSet<PathBuf>) {
    for dir in parent
        .ancestors()
        .take_while(|dir| *dir != state_dir && dir.starts_with(state_dir))
    {
        dirs.insert(dir.to_path_buf());
    }
}

#[cfg(unix)]
fn purge_conflict(path: &Path) -> Error {
    Error::Conflict(
        format!(
            "refusing to purge replaced local state entry {}",
            path.display()
        )
        .into(),
    )
}

#[cfg(not(unix))]
pub(crate) fn purge_state_dir_reporting_staging(
    _: &Path,
    _: &StackState,
) -> Result<(bool, Option<StagingOwnershipLost>)> {
    Err(model::Error::InvalidArgument(
        "handle-bound local state purge is unsupported on this OS".into(),
    ))
}
