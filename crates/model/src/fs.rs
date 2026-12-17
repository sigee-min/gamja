//! Crash-safe filesystem durability and bounded file-read helpers.

use crate::{Error, Result};
use std::{
    borrow::Cow,
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{IoSlice, Read, Write},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

static ATOMIC_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

fn next_sibling_temp_path(parent: Option<&Path>, file_name: &OsStr) -> PathBuf {
    let seq = ATOMIC_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut name = OsString::from(".tmp-");
    name.push(file_name);
    name.push(format!("-{}-{seq}.tmp", std::process::id()));
    match parent {
        Some(dir) => dir.join(name),
        None => PathBuf::from(name),
    }
}

fn create_unique_temp_file(
    parent: Option<&Path>,
    file_name: &OsStr,
    mode: Option<u32>,
) -> Result<(File, PathBuf)> {
    const MAX_ATTEMPTS: usize = 64;
    for attempt in 0..MAX_ATTEMPTS {
        let tmp_path = next_sibling_temp_path(parent, file_name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if let Some(mode) = mode {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = mode;

        match opts.open(&tmp_path) {
            Ok(file) => return Ok((file, tmp_path)),
            Err(err)
                if err.kind() == std::io::ErrorKind::AlreadyExists
                    && attempt + 1 < MAX_ATTEMPTS =>
            {
                continue;
            }
            Err(err) => return Err(err.into()),
        }
    }
    unreachable!("MAX_ATTEMPTS loop always returns")
}

/// Return the parent directory to `fsync` for `dst`, falling back to `.` for
/// bare relative paths (`dst.parent() == Some("")` or `None`).
fn parent_dir_for_sync(dst: &Path) -> &Path {
    match dst.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Flush directory metadata changes (file creations, renames, unlinks) to durable storage.
///
/// On Unix, opens the directory and invokes `File::sync_all` (`fsync(2)`).
/// On non-Unix targets, this is a no-op because directory handles cannot be opened
/// with standard `File::open`.
pub fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let handle = fs::File::open(dir)?;
        handle.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Atomically rename `src` to `dst` and `fsync` the destination's parent directory on Unix
/// so the directory entry update survives sudden power loss or kernel crash.
///
/// Callers remain responsible for calling `sync_data`/`sync_all` on `src` (and `sync_dir`
/// on `src` when renaming a newly populated directory) prior to invoking this function.
pub fn atomic_rename(src: &Path, dst: &Path) -> Result<()> {
    fs::rename(src, dst)?;
    #[cfg(unix)]
    {
        sync_dir(parent_dir_for_sync(dst))?;
    }
    Ok(())
}

/// Atomically write a file by streaming into a unique sibling temporary file (`create_new`),
/// enforcing optional Unix `mode` fail-closed via `fchmod`, `fsync`ing the file, and durably
/// renaming it onto `path` (including parent-directory `fsync`). Any failure removes the
/// temporary file before returning.
pub fn atomic_write_with(
    path: &Path,
    mode: Option<u32>,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    let Some(file_name) = path.file_name().filter(|name| !name.is_empty()) else {
        return Err(Error::InvalidArgument(
            "atomic write path must have a file name".into(),
        ));
    };
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let (mut file, tmp_path) = create_unique_temp_file(parent, file_name, mode)?;
    let mut guard = TempFileGuard::new(tmp_path.clone());

    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }

    write(&mut file)?;
    file.sync_all()?;
    drop(file);
    atomic_rename(&tmp_path, path)?;
    guard.disarm();
    Ok(())
}

/// Atomically write `bytes` to `path` with optional Unix `mode` enforcement and full durability
/// (`fsync` temp file + `fs::rename` + parent-directory `fsync`).
pub fn atomic_write(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<()> {
    atomic_write_with(path, mode, |file| {
        file.write_all(bytes)?;
        Ok(())
    })
}

fn create_private_dir_once(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

fn normalize_dir_path(dir: &Path) -> Cow<'_, Path> {
    let bytes = dir.as_os_str().as_encoded_bytes();
    let needs_norm = (bytes.len() > 1 && matches!(bytes.last(), Some(b'/' | b'\\')))
        || bytes.ends_with(b"/.")
        || bytes.ends_with(b"\\.")
        || bytes.windows(3).any(|w| w == b"/./" || w == b"\\.\\");
    if needs_norm {
        Cow::Owned(dir.components().collect())
    } else {
        Cow::Borrowed(dir)
    }
}

fn ensure_existing_dir(path: &Path, not_dir_err: &'static str) -> Result<()> {
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(Error::InvalidArgument(not_dir_err.into()));
    }
    Ok(())
}

fn is_allowed_os_root_symlink_ancestor(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        let expected = match path.to_str() {
            Some("/tmp") => "private/tmp",
            Some("/var") => "private/var",
            Some("/etc") => "private/etc",
            _ => return false,
        };
        fs::read_link(path).is_ok_and(|target| target == Path::new(expected))
            && fs::metadata(path).is_ok_and(|meta| meta.is_dir())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

fn is_permission_denied(err: &Error) -> bool {
    matches!(err, Error::Io(io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied)
}

fn is_non_writable_ancestor(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use rustix::fs::{Access, AtFlags, CWD, accessat};
        // Query effective credentials (AT_EACCESS) — the same credentials `mkdir(2)` uses.
        // Only treat an existing upper ancestor as non-writable when the kernel explicitly
        // denies W_OK (EACCES / EROFS); all other outcomes fail closed.
        matches!(
            accessat(CWD, path, Access::WRITE_OK, AtFlags::EACCESS),
            Err(rustix::io::Errno::ACCESS | rustix::io::Errno::ROFS)
        )
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn create_private_dir_tree<F>(
    dir: &Path,
    not_dir_err: &'static str,
    mut sync_dir_fn: F,
) -> Result<()>
where
    F: FnMut(&Path) -> Result<()>,
{
    if dir.as_os_str().is_empty() {
        return Err(
            std::io::Error::new(std::io::ErrorKind::NotFound, "directory path is empty").into(),
        );
    }

    let normalized = normalize_dir_path(dir);
    let target = normalized.as_ref();

    let mut current = PathBuf::new();
    let mut saw_normal = false;
    let mut components = target.components().peekable();

    while let Some(component) = components.next() {
        current.push(component.as_os_str());
        match component {
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => continue,
            Component::Normal(_) => {
                saw_normal = true;
                let is_leaf = components.peek().is_none();
                let created = match fs::symlink_metadata(&current) {
                    Ok(meta) => {
                        if !meta.is_dir()
                            && (is_leaf
                                || !meta.file_type().is_symlink()
                                || !is_allowed_os_root_symlink_ancestor(&current))
                        {
                            return Err(Error::InvalidArgument(not_dir_err.into()));
                        }
                        false
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        match create_private_dir_once(&current) {
                            Ok(()) => true,
                            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                                ensure_existing_dir(&current, not_dir_err)?;
                                false
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => {
                                return Err(Error::InvalidArgument(not_dir_err.into()));
                            }
                            Err(err) => return Err(err.into()),
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => {
                        return Err(Error::InvalidArgument(not_dir_err.into()));
                    }
                    Err(err) => return Err(err.into()),
                };

                let parent = parent_dir_for_sync(&current);
                if let Err(err) = sync_dir_fn(parent) {
                    // Always fail closed when we created this child, when syncing the leaf's
                    // parent, on any non-PermissionDenied error, or when the ancestor is writable
                    // (meaning a prior attempt could have created a child entry that still needs
                    // syncing). Only skip PermissionDenied on genuinely non-writable traverse-only
                    // upper ancestors (e.g. root-owned 0711 or 0111 directories above data root).
                    if created
                        || is_leaf
                        || !is_permission_denied(&err)
                        || !is_non_writable_ancestor(parent)
                    {
                        return Err(err);
                    }
                }
            }
        }
    }

    if !saw_normal {
        ensure_existing_dir(target, not_dir_err)?;
    }
    sync_dir_fn(target)?;
    Ok(())
}

/// Ensure directory `dir` exists, validating every ancestor component as a real directory,
/// creating any missing components one at a time with mode `0o700` on Unix, and rejecting
/// non-directory or symlink components.
pub fn private_dir(dir: &Path) -> Result<()> {
    create_private_dir_tree(dir, "path is not a directory", |_| Ok(()))
}

/// Ensure directory `dir` exists durably with mode `0o700` on Unix for every newly created
/// component, validating every ancestor component as a real directory, rejecting non-directory
/// or symlink paths with `Error::InvalidArgument(not_dir_err)`, and `fsync`ing every directory
/// component's parent chain plus `dir` so both initial creation and retries after a prior
/// `fsync` failure establish full durability before returning `Ok(())`.
pub fn ensure_dir(dir: &Path, not_dir_err: &'static str) -> Result<()> {
    create_private_dir_tree(dir, not_dir_err, sync_dir)
}

/// Read at most `max_bytes` bytes from `path`, failing closed with [`Error::ResourceExhausted`]
/// if the file exceeds `max_bytes`.
pub fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    read_open_file_bounded(File::open(path)?, path, max_bytes)
}

fn read_open_file_bounded(file: File, path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(Error::ResourceExhausted(
            format!("file '{}' exceeds {max_bytes}-byte limit", path.display()).into(),
        ));
    }
    Ok(bytes)
}

/// Write all bytes across `bufs` to `writer` using vectored I/O, advancing across
/// partial writes and retrying on `ErrorKind::Interrupted`. Fails closed with
/// `Error::Io(WriteZero)` if `write_vectored` returns `Ok(0)` while non-empty slices remain.
pub fn write_all_vectored<W: Write>(writer: &mut W, mut bufs: &mut [IoSlice<'_>]) -> Result<()> {
    IoSlice::advance_slices(&mut bufs, 0);
    while !bufs.is_empty() {
        match writer.write_vectored(bufs) {
            Ok(0) => {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "write_vectored returned 0 bytes written",
                )));
            }
            Ok(written) => IoSlice::advance_slices(&mut bufs, written),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(Error::Io(err)),
        }
    }
    Ok(())
}

/// Read a UTF-8 text file bounded to `max_bytes`, failing closed with [`Error::ResourceExhausted`]
/// when oversized or [`Error::InvalidArgument`] when the bytes are not valid UTF-8.
pub fn read_text(path: &Path, max_bytes: usize) -> Result<String> {
    let bytes = read_bounded(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|err| Error::invalid_input("file must be valid UTF-8", err))
}

/// Read a private UTF-8 configuration file. Open non-blocking so non-regular
/// special files (such as named pipes) cannot stall the caller, then validate
/// file type and exact `0600` permissions on the same open file descriptor
/// before reading bytes.
pub fn read_private_text(path: &Path, max_bytes: usize) -> Result<String> {
    let invalid_file = || {
        Error::InvalidArgument(
            format!(
                "private configuration file '{}' must be a regular file with mode 0600",
                path.display()
            )
            .into(),
        )
    };
    #[cfg(unix)]
    {
        use rustix::fs::{CWD, Mode, OFlags, openat};
        use std::os::unix::fs::PermissionsExt;

        let fd = match openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NXIO | rustix::io::Errno::OPNOTSUPP) => {
                return Err(invalid_file());
            }
            Err(err) => return Err(std::io::Error::from(err).into()),
        };
        let file = File::from(fd);
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o7777 != 0o600 {
            return Err(invalid_file());
        }
        let bytes = read_open_file_bounded(file, path, max_bytes)?;
        String::from_utf8(bytes)
            .map_err(|_| Error::InvalidArgument("private configuration must be valid UTF-8".into()))
    }
    #[cfg(not(unix))]
    {
        let _ = max_bytes;
        let _file = File::open(path)?;
        Err(invalid_file())
    }
}

