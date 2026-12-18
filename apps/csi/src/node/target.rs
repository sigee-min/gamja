//! Resolve and classify paths supplied by kubelet before touching a bind mount.
use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};
use tonic::Status;

pub(super) fn resolve(kubelet: &Path, path: &str) -> Result<PathBuf, Status> {
    let path = Path::new(path);
    let name = path
        .file_name()
        .ok_or_else(|| Status::invalid_argument("invalid kubelet target path"))?;
    let parent = path
        .parent()
        .and_then(|p| p.canonicalize().ok())
        .ok_or_else(|| Status::invalid_argument("kubelet target parent must exist"))?;
    if !path.is_absolute() || parent == kubelet || !parent.starts_with(kubelet) {
        return Err(Status::invalid_argument(
            "target must be under the configured kubelet root",
        ));
    }
    let exact = parent.join(name);
    if fs::symlink_metadata(&exact).is_ok_and(|metadata| metadata.is_symlink()) {
        return Err(Status::invalid_argument(
            "kubelet target cannot be a symlink",
        ));
    }
    Ok(exact)
}

pub(super) enum Target {
    Missing,
    Placeholder,
    Block(u64),
    Occupied,
}

impl Target {
    pub fn inspect(path: &Path) -> io::Result<Self> {
        match fs::metadata(path) {
            Ok(metadata) if metadata.file_type().is_block_device() => {
                Ok(Self::Block(metadata.rdev()))
            }
            Ok(metadata) if metadata.is_file() && metadata.len() == 0 => Ok(Self::Placeholder),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::Missing),
            Ok(_) => Ok(Self::Occupied),
            Err(error) => Err(error),
        }
    }
}
