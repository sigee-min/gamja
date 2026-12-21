//! Durable, no-replace output path checks and publication for offline vector key rebuilds.

use super::{ExitCode, MaintenanceError};
use model::fs::sync_dir;
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

fn output_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn existing_parent<'a>(path: &'a Path, label: &str) -> Result<&'a Path, MaintenanceError> {
    let parent = output_parent(path);
    if !parent.exists() {
        return Err(MaintenanceError::new(
            ExitCode::MissingInput,
            format!(
                "{label} parent directory does not exist: {}",
                parent.display()
            ),
        ));
    }
    Ok(parent)
}

fn sync_parent_dir(parent: &Path, context: &str) -> Result<(), MaintenanceError> {
    sync_dir(parent).map_err(|e| {
        MaintenanceError::new(
            ExitCode::IoError,
            format!("{context} {}: {e}", parent.display()),
        )
    })
}

fn create_or_link_code(err: &io::Error) -> ExitCode {
    if err.kind() == io::ErrorKind::AlreadyExists {
        ExitCode::DuplicateDestination
    } else {
        ExitCode::IoError
    }
}

/// Resolve a target path through parent canonicalization (handles `..`, relative paths, and
/// parent symlinks) even when the final file does not yet exist.
pub(super) fn resolve_output_path(path: &Path, label: &str) -> Result<PathBuf, MaintenanceError> {
    if (path.exists() || fs::symlink_metadata(path).is_ok())
        && let Ok(canon) = fs::canonicalize(path)
    {
        return Ok(canon);
    }
    let parent = existing_parent(path, label)?;
    let name = path.file_name().ok_or_else(|| {
        MaintenanceError::new(
            ExitCode::InvalidInput,
            format!("{label} path has no file name"),
        )
    })?;
    let parent_canon = fs::canonicalize(parent).map_err(|e| {
        MaintenanceError::new(
            ExitCode::IoError,
            format!("canonicalize {label} parent: {e}"),
        )
    })?;
    Ok(parent_canon.join(name))
}

/// Ensure an output path neither exists (including dangling symlinks) nor aliases any protected
/// path (source, catalog pin, inventory, staging, or destination).
pub(super) fn ensure_distinct_output(
    output: &Path,
    protected: &[&Path],
    label: &str,
) -> Result<PathBuf, MaintenanceError> {
    let out_canon = resolve_output_path(output, label)?;
    for p in protected {
        let p_canon = if p.exists() || fs::symlink_metadata(p).is_ok() {
            fs::canonicalize(p).ok()
        } else {
            resolve_output_path(p, "protected path").ok()
        };
        if p_canon.as_deref() == Some(out_canon.as_path()) {
            return Err(MaintenanceError::new(
                ExitCode::DuplicateDestination,
                format!("{label} path aliases protected path {}", p.display()),
            ));
        }
    }
    if output.exists() || fs::symlink_metadata(output).is_ok() {
        return Err(MaintenanceError::new(
            ExitCode::DuplicateDestination,
            format!(
                "{label} already exists (exclusive fresh output required): {}",
                output.display()
            ),
        ));
    }
    Ok(out_canon)
}

/// Create a fresh file exclusively (`O_CREAT | O_EXCL`), write all bytes, `fsync` the file, and
/// `fsync` its parent directory. Propagates every durability error; never replaces existing files.
pub(super) fn write_exclusive_durable(path: &Path, bytes: &[u8]) -> Result<(), MaintenanceError> {
    let parent = existing_parent(path, "output")?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| {
            MaintenanceError::new(
                create_or_link_code(&e),
                format!("create output {}: {e}", path.display()),
            )
        })?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()
    })();
    if let Err(e) = write_res {
        drop(file);
        let _ = fs::remove_file(path);
        let code = if e.raw_os_error() == Some(28) || e.kind() == io::ErrorKind::StorageFull {
            ExitCode::DiskExhausted
        } else {
            ExitCode::IoError
        };
        return Err(MaintenanceError::new(
            code,
            format!("write/sync output {}: {e}", path.display()),
        ));
    }
    drop(file);
    sync_parent_dir(parent, "sync output parent dir")
}

/// Atomically publish `staging` to `dest` without replacing any existing destination (`hard_link`
/// fails with `AlreadyExists` if `dest` appeared after preflight), fsyncing the staging file
/// before linking and propagating parent directory `fsync` errors on both sides of unlink.
pub(super) fn publish_no_replace(
    staging: &Path,
    dest: &Path,
    on_after_link_before_sync: impl FnOnce() -> Result<(), MaintenanceError>,
) -> Result<(), MaintenanceError> {
    let parent = output_parent(dest);
    fs::File::open(staging)
        .and_then(|f| f.sync_all())
        .map_err(|e| {
            MaintenanceError::new(
                ExitCode::IoError,
                format!("sync staging file {}: {e}", staging.display()),
            )
        })?;
    fs::hard_link(staging, dest).map_err(|e| {
        MaintenanceError::new(
            create_or_link_code(&e),
            format!(
                "no-replace publish {} -> {}: {e}",
                staging.display(),
                dest.display()
            ),
        )
    })?;
    on_after_link_before_sync()?;
    sync_parent_dir(parent, "sync dest parent dir after link")?;
    fs::remove_file(staging).map_err(|e| {
        MaintenanceError::new(
            ExitCode::IoError,
            format!("remove staging link {}: {e}", staging.display()),
        )
    })?;
    sync_parent_dir(parent, "sync dest parent dir after unlink")
}
