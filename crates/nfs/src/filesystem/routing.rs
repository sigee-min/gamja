//! Qualified shard-inode addressing and directory translation helpers.

use crate::wire::{NfsError, RESOURCE, Result, SERVERFAULT, STALE};
use contracts::{
    files::{DirPage, FileAttributes},
    routing::ShardId,
};

pub use contracts::files::{INODE_BITS, LOCAL_INODE_MAX};
const SHARD_MAX: u32 = (1 << (u64::BITS - INODE_BITS)) - 1;
pub const EXPORT_ROOT: u64 = 1;
pub const DIRECTORY_PAGE_MAX: usize = 128;

/// The shard number belongs to the namespace. It must follow the data during relocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InodeAddress {
    pub shard: ShardId,
    pub local: u64,
}

impl InodeAddress {
    pub fn decode(inode: u64) -> Result<Self> {
        let local = inode & LOCAL_INODE_MAX;
        if local == 0 {
            return Err(NfsError(STALE));
        }
        Ok(Self {
            shard: ShardId((inode >> INODE_BITS) as u32),
            local,
        })
    }

    pub fn encode(shard: ShardId, local: u64) -> Result<u64> {
        if local == 0 || local > LOCAL_INODE_MAX || shard.0 > SHARD_MAX {
            return Err(NfsError(RESOURCE));
        }
        Ok((u64::from(shard.0) << INODE_BITS) | local)
    }

    pub(crate) fn attributes(self, mut attributes: FileAttributes) -> Result<FileAttributes> {
        if attributes.inode != self.local {
            return Err(NfsError(SERVERFAULT));
        }
        attributes.inode = Self::encode(self.shard, self.local)?;
        Ok(attributes)
    }
}

pub(crate) fn qualify_dir_page(shard: ShardId, mut page: DirPage, limit: usize) -> Result<DirPage> {
    if page.entries.len() > limit {
        return Err(NfsError(SERVERFAULT));
    }
    for entry in &mut page.entries {
        let local = entry.inode;
        entry.inode = InodeAddress::encode(shard, local)?;
        if let Some(attrs) = entry.attrs.take() {
            entry.attrs = Some(InodeAddress { shard, local }.attributes(attrs)?);
        }
    }
    Ok(page)
}
