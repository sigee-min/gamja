//! Disk spec validation.

use super::DiskSpec;
use model::{Error, Result};
use std::collections::BTreeSet;

const MAX_DISK_ID_BYTES: usize = 128;
pub(super) const DUPLICATE_DISK_ID: &str = "duplicate disk_id in storage configuration";

fn validate_disk_id(disk_id: &str) -> Result<()> {
    if disk_id.is_empty()
        || disk_id.len() > MAX_DISK_ID_BYTES
        || disk_id == "."
        || disk_id == ".."
        || !disk_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument(
            "invalid MicroStore DiskSpec disk_id".into(),
        ));
    }
    Ok(())
}

/// Every spec is well formed and no disk ID is configured twice.
pub(super) fn validate_disks<'a>(disks: impl IntoIterator<Item = &'a DiskSpec>) -> Result<()> {
    let mut seen = BTreeSet::new();
    for disk in disks {
        validate_disk_id(&disk.disk_id)?;
        if disk.control_path.as_os_str().is_empty() {
            return Err(Error::InvalidArgument(
                "MicroStore DiskSpec control_path must not be empty".into(),
            ));
        }
        if !seen.insert(disk.disk_id.as_str()) {
            return Err(Error::InvalidArgument(DUPLICATE_DISK_ID.into()));
        }
    }
    Ok(())
}
