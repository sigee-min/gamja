//! Physical device lifecycle and I/O wrappers delegating to `direct_io`.
use super::{AlignedBuf, IoFile, IoOp, direct_io};
use crate::{Error, PAGE_BYTES, Result, format};
#[cfg(target_os = "linux")]
use std::io::{Seek, SeekFrom};
use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg(all(test, unix))]
std::thread_local! {
    static READ_SYSCALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static WRITE_SYSCALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[cfg(all(test, unix))]
pub(crate) fn read_syscalls() -> usize {
    READ_SYSCALLS.with(std::cell::Cell::get)
}
#[cfg(all(test, unix))]
pub(super) fn write_syscalls() -> usize {
    WRITE_SYSCALLS.with(std::cell::Cell::get)
}
pub(super) fn record_write_syscall() {
    #[cfg(all(test, unix))]
    WRITE_SYSCALLS.with(|calls| calls.set(calls.get() + 1));
}

pub(crate) struct Physical {
    pub file: Arc<IoFile>,
    pub path: PathBuf,
    pub capacity: u64,
    pub logical_sector: u32,
    pub physical_sector: u32,
    pub image: bool,
}

impl Physical {
    pub(crate) fn require_blank(&self) -> Result<()> {
        self.require_blank_except(None)
    }

    pub(super) fn require_blank_except(&self, known_page: Option<u64>) -> Result<()> {
        let mut bytes = AlignedBuf::new_zeroed(64 * 1024, None)?;
        let mut offset = 0;
        while offset < self.capacity {
            if known_page == Some(offset) {
                offset += PAGE_BYTES as u64;
                continue;
            }
            let end = known_page
                .filter(|page| *page > offset)
                .unwrap_or(self.capacity);
            let size = (end - offset).min(bytes.len() as u64) as usize;
            let part = &mut bytes[..size];
            read(&self.file, offset, part)?;
            if part.iter().any(|byte| *byte != 0) {
                return Err(Error::Conflict("device is not entirely blank".into()));
            }
            offset += size as u64;
        }
        if self.observed_capacity()? != self.capacity {
            return Err(Error::Conflict(
                "device capacity changed during blank check".into(),
            ));
        }
        Ok(())
    }
    pub(super) fn observed_capacity(&self) -> Result<u64> {
        let raw = geometry(&self.file)?.1;
        if let Some((base, window_len)) = self.file.window() {
            if base.saturating_add(window_len) > raw {
                return Err(Error::Corruption(
                    "backing device shrank below container window".into(),
                ));
            }
            return Ok(window_len);
        }
        Ok(raw)
    }
    pub fn create_image(path: &Path, capacity: u64) -> Result<Self> {
        let file = Self::new_image_file(path, capacity)?;
        Self::size_image(file, path, capacity)
    }

    fn new_image_file(path: &Path, capacity: u64) -> Result<IoFile> {
        direct_io::verify_io_backend()?;
        if !format::capacity_valid(capacity) {
            return Err(Error::InvalidArgument(
                "image capacity must be page-aligned and contain header plus payload".into(),
            ));
        }
        Ok(IoFile::new(direct_io::open_device_file(
            path,
            direct_io::DirectOpenFlags::create_new(),
        )?))
    }

    fn size_image(mut file: IoFile, path: &Path, capacity: u64) -> Result<Self> {
        lock(&mut file)?;
        File::set_len(&file, capacity)?;
        Ok(Self {
            file: Arc::new(file),
            path: path.to_owned(),
            capacity,
            logical_sector: PAGE_BYTES as u32,
            physical_sector: PAGE_BYTES as u32,
            image: true,
        })
    }
    /// Keep the locked file description across initialization and exclusive rename.
    /// Only the staging directory entry uses the temporary name.
    pub(super) fn publish_image<T>(
        path: &Path,
        capacity: u64,
        initialize: impl FnOnce(Self) -> Result<T>,
    ) -> Result<T> {
        use rustix::fs::{AtFlags, RenameFlags, fstat, renameat_with, statat, unlinkat};

        match fs::symlink_metadata(path) {
            Ok(_) => return Err(io::Error::from(io::ErrorKind::AlreadyExists).into()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        let parent = image_parent(path);
        let dir = File::open(parent)?;
        let name = path
            .file_name()
            .filter(|name| {
                path.as_os_str()
                    .as_encoded_bytes()
                    .rsplit(|&b| b == b'/')
                    .next()
                    == Some(name.as_encoded_bytes())
            })
            .ok_or_else(|| Error::InvalidArgument("expected a new image filename".into()))?;
        let stage = format!(".gamja-{:032x}.tmp", u128::from_le_bytes(super::uuid()?));
        let file = Self::new_image_file(&parent.join(&stage), capacity)?;
        let handle = file.try_clone()?;
        let owned = || -> io::Result<bool> {
            let opened = fstat(&handle)?;
            let entry = statat(&dir, &stage, AtFlags::SYMLINK_NOFOLLOW)?;
            Ok(opened.st_dev == entry.st_dev
                && opened.st_ino == entry.st_ino
                && entry.st_nlink == 1)
        };
        let prepare = || -> Result<T> {
            let image =
                initialize(Self::size_image(file, path, capacity)?).map_err(|err| match err {
                    Error::OutcomeUnknown(_) => Error::backend(err),
                    _ => err,
                })?;
            handle.sync_all()?;
            if !owned()? {
                return Err(Error::conflict("staged image identity changed"));
            }
            renameat_with(&dir, &stage, &dir, name, RenameFlags::NOREPLACE)
                .map_err(io::Error::from)?;
            Ok(image)
        };
        let image = prepare().inspect_err(|_| {
            if matches!(owned(), Ok(true)) {
                let _ = unlinkat(&dir, &stage, AtFlags::empty());
            }
        })?;
        dir.sync_all().map_err(|err| {
            Error::outcome_unknown(format!(
                "image published but directory sync failed, inspect before retrying: {err}"
            ))
        })?;
        Ok(image)
    }
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_access(path, true)
    }

    pub(super) fn open_image_for_inspection(path: &Path) -> Result<Self> {
        Self::open_with_access(path, false)
    }

    fn open_with_access(path: &Path, writable: bool) -> Result<Self> {
        direct_io::verify_io_backend()?;
        let metadata = fs::metadata(path)?;
        if !metadata.is_file() && !is_block(&metadata) {
            return Err(Error::InvalidArgument(
                "only regular images and Linux block devices are supported".into(),
            ));
        }
        if !writable && !metadata.is_file() {
            return Err(Error::InvalidArgument(
                "image inspection requires a regular file".into(),
            ));
        }
        let block_excl = is_block(&metadata);
        let mut file = IoFile::new(direct_io::open_device_file(
            path,
            direct_io::DirectOpenFlags::open_existing(writable, block_excl),
        )?);
        lock(&mut file)?;
        let (image, capacity, logical_sector, physical_sector) = geometry(&file)?;
        if image != metadata.is_file() {
            return Err(Error::Conflict(
                "device path changed type while opening".into(),
            ));
        }
        Ok(Self {
            file: Arc::new(file),
            path: path.to_owned(),
            capacity,
            logical_sector,
            physical_sector,
            image,
        })
    }
    pub fn refresh(&mut self) -> Result<u64> {
        let (image, raw_capacity, logical, physical) = geometry(&self.file)?;
        if image != self.image || logical != self.logical_sector || physical != self.physical_sector
        {
            return Err(Error::Corruption(
                "device geometry changed incompatibly".into(),
            ));
        }
        let capacity = if let Some((base, window_len)) = self.file.window() {
            if base.saturating_add(window_len) > raw_capacity {
                return Err(Error::Corruption(
                    "backing device shrank below container window".into(),
                ));
            }
            window_len
        } else {
            raw_capacity
        };
        self.capacity = capacity;
        Ok(capacity)
    }
    pub fn same(&self, path: &Path) -> Result<bool> {
        let other = match fs::metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let own = self.file.metadata()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            if own.file_type().is_block_device() && other.file_type().is_block_device() {
                return Ok(own.rdev() == other.rdev());
            }
            Ok(own.dev() == other.dev() && own.ino() == other.ino())
        }
        #[cfg(not(unix))]
        {
            Ok(fs::canonicalize(&self.path)? == fs::canonicalize(path)?)
        }
    }
}
fn is_block(metadata: &fs::Metadata) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::FileTypeExt;
        metadata.file_type().is_block_device()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = metadata;
        false
    }
}
fn lock(file: &mut IoFile) -> Result<()> {
    file.try_lock().map_err(|error| {
        Error::Conflict(format!("device already owned or cannot be locked: {error}").into())
    })?;
    file.mark_locked();
    Ok(())
}
fn geometry(file: &File) -> Result<(bool, u64, u32, u32)> {
    let metadata = file.metadata()?;
    if metadata.is_file() {
        let capacity = metadata.len();
        if !format::capacity_valid(capacity) {
            return Err(Error::Corruption(
                "invalid image capacity or geometry".into(),
            ));
        }
        return Ok((true, capacity, PAGE_BYTES as u32, PAGE_BYTES as u32));
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::FileTypeExt;
        if metadata.file_type().is_block_device() {
            let logical = rustix::fs::ioctl_blksszget(file)
                .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
            let physical = rustix::fs::ioctl_blkpbszget(file)
                .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
            if logical == 0
                || !logical.is_power_of_two()
                || physical < logical
                || !physical.is_power_of_two()
                || physical > PAGE_BYTES as u32
                || !(PAGE_BYTES as u32).is_multiple_of(logical)
            {
                return Err(Error::InvalidArgument(
                    "unsupported raw block sector geometry".into(),
                ));
            }
            let capacity = file.try_clone()?.seek(SeekFrom::End(0))?;
            if !format::capacity_valid(capacity) {
                return Err(Error::Corruption(
                    "unaligned or too small raw block capacity".into(),
                ));
            }
            return Ok((false, capacity, logical, physical));
        }
    }
    Err(Error::InvalidArgument(
        "only regular images and Linux block devices are supported".into(),
    ))
}
pub(super) fn read(file: &IoFile, mut offset: u64, mut output: &mut [u8]) -> Result<()> {
    #[cfg(unix)]
    {
        while !output.is_empty() {
            #[cfg(test)]
            READ_SYSCALLS.with(|calls| calls.set(calls.get() + 1));
            match file.read_at(output, offset) {
                Ok(0) => return Err(Error::Corruption("short raw device read".into())),
                Ok(count) => {
                    offset = offset
                        .checked_add(count as u64)
                        .ok_or(Error::InvalidArgument("device offset overflow".into()))?;
                    output = &mut output[count..];
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (file, offset, output);
        Err(Error::InvalidArgument(
            "positional raw I/O requires a supported Unix target".into(),
        ))
    }
}
pub(super) fn write(file: &IoFile, mut offset: u64, mut input: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        while !input.is_empty() {
            #[cfg(test)]
            WRITE_SYSCALLS.with(|calls| calls.set(calls.get() + 1));
            match file.write_at(input, offset) {
                Ok(0) => {
                    return Err(
                        io::Error::new(io::ErrorKind::WriteZero, "short raw device write").into(),
                    );
                }
                Ok(count) => {
                    offset = offset
                        .checked_add(count as u64)
                        .ok_or(Error::InvalidArgument("device offset overflow".into()))?;
                    input = &input[count..];
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (file, offset, input);
        Err(Error::InvalidArgument(
            "positional raw I/O requires a supported Unix target".into(),
        ))
    }
}
pub(super) fn tear_write(file: &IoFile, offset: u64, partial: &[u8]) -> Result<()> {
    record_write_syscall();
    file.queued(IoOp::Write, partial.len(), || {
        direct_io::tear_write(file, offset, partial).map(|()| partial.len())
    })?;
    Ok(())
}
fn image_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub(crate) fn parent_sync(path: &Path) -> Result<()> {
    IoFile::new(File::open(image_parent(path))?).sync_all()?;
    Ok(())
}
