//! `FileSystem` dispatch implementation for [`RoutedFileSystem`].

use super::{
    Access, DIRECTORY_PAGE_MAX, EXPORT_ROOT, InodeAddress, MountRouter, RoutedFileSystem,
    address::{local_write_group, qualify_dir_page},
    prepared::{RoutedPrepared, RoutedRead},
};
use crate::{
    filesystem::{FileSystem, PreparedWriteBatch, ReadPreparation},
    wire::{INVAL, NfsError, Result, XDEV},
};
use contracts::{
    files::{DirPage, FileAttributes, FileKind, FileSetAttributes},
    shard::ReadBody,
};

impl<R: MountRouter> FileSystem for RoutedFileSystem<R> {
    fn export_id(&self) -> [u8; 16] {
        self.router.export_id()
    }

    fn fsid(&self, inode: u64) -> Result<[u8; 16]> {
        if inode == EXPORT_ROOT {
            return Ok(self.export_id());
        }
        self.run(inode, Access::Observe, |owner, address| {
            owner.fsid(address.local)
        })
    }

    fn root(&self) -> u64 {
        EXPORT_ROOT
    }

    fn getattr(&self, inode: u64) -> Result<FileAttributes> {
        if inode == EXPORT_ROOT {
            return self.router.root_attributes();
        }
        self.run(inode, Access::Observe, |owner, address| {
            address.attributes(owner.getattr(address.local)?)
        })
    }

    fn lookup(&self, directory: u64, name: &str) -> Result<u64> {
        if directory == EXPORT_ROOT {
            if matches!(name, "." | "..") {
                return Ok(EXPORT_ROOT);
            }
            if let Some(inode) = self.router.root_lookup(name)? {
                return Ok(inode);
            }
        }
        self.run(directory, Access::Observe, |owner, address| {
            if name == ".." && address.local == owner.root() {
                return Ok(EXPORT_ROOT);
            }
            InodeAddress::encode(address.shard, owner.lookup(address.local, name)?)
        })
    }

    fn parent(&self, inode: u64) -> Result<u64> {
        if inode == EXPORT_ROOT {
            return Ok(EXPORT_ROOT);
        }
        self.run(inode, Access::Observe, |owner, address| {
            if address.local == owner.root() {
                return Ok(EXPORT_ROOT);
            }
            InodeAddress::encode(address.shard, owner.parent(address.local)?)
        })
    }

    fn readdir(&self, directory: u64, after: u64, limit: usize) -> Result<DirPage> {
        if limit == 0 || limit > DIRECTORY_PAGE_MAX {
            return Err(NfsError(INVAL));
        }
        if directory == EXPORT_ROOT {
            return self.router.root_readdir(after, limit);
        }
        self.run(directory, Access::Observe, |owner, address| {
            qualify_dir_page(
                address.shard,
                owner.readdir(address.local, after, limit)?,
                limit,
            )
        })
    }

    fn readdir_plus(&self, directory: u64, after: u64, limit: usize) -> Result<DirPage> {
        if limit == 0 || limit > DIRECTORY_PAGE_MAX {
            return Err(NfsError(INVAL));
        }
        if directory == EXPORT_ROOT {
            return self.router.root_readdir_plus(after, limit);
        }
        self.run(directory, Access::Observe, |owner, address| {
            qualify_dir_page(
                address.shard,
                owner.readdir_plus(address.local, after, limit)?,
                limit,
            )
        })
    }

    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> Result<u64> {
        self.run(directory, Access::Modify, |owner, address| {
            self.router.check_create_name(directory, name)?;
            InodeAddress::encode(
                address.shard,
                owner.create(address.local, name, kind, attributes, exclusive_verifier)?,
            )
        })
    }

    fn remove(&self, directory: u64, name: &str) -> Result<()> {
        self.run(directory, Access::Modify, |owner, address| {
            self.router.check_create_name(directory, name)?;
            owner.remove(address.local, name)
        })
    }

    fn rename(&self, from: u64, source: &str, to: u64, target: &str) -> Result<()> {
        let destination = InodeAddress::decode(to)?;
        if InodeAddress::decode(from)?.shard != destination.shard {
            return Err(NfsError(XDEV));
        }
        self.run(from, Access::Modify, |owner, address| {
            self.router.check_create_name(from, source)?;
            self.router.check_create_name(to, target)?;
            owner.rename(address.local, source, destination.local, target)
        })
    }

    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> Result<usize> {
        self.run(inode, Access::Observe, |owner, address| {
            owner.read(address.local, offset, output)
        })
    }

    fn prepare_read(&self, inode: u64) -> Option<Result<ReadPreparation>> {
        (|| {
            let address = InodeAddress::decode(inode)?;
            self.router
                .with_owner(address.shard, Access::Observe, |owner, lease| {
                    let Some(prepared) = owner.prepare_read(address.local).transpose()? else {
                        return Ok(None);
                    };
                    let attributes = address.attributes(prepared.attributes)?;
                    let body = prepared.body.map(|body| {
                        Box::new(RoutedRead {
                            body,
                            _lease: lease,
                        }) as Box<dyn ReadBody>
                    });
                    Ok(Some(ReadPreparation { attributes, body }))
                })
        })()
        .transpose()
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> Result<usize> {
        self.run(inode, Access::Modify, |owner, address| {
            owner.write(address.local, offset, input)
        })
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> Result<usize> {
        self.run(inode, Access::Modify, |owner, address| {
            owner.write_checked(address.local, generation, change, offset, input)
        })
    }

    fn write_batch_limit(&self, inode: u64) -> Option<Result<usize>> {
        self.optional(inode, |owner, local| owner.write_batch_limit(local))
    }

    fn reserve_write_buffer(&self, inode: u64, bytes: usize) -> Option<Result<Box<dyn Send>>> {
        self.optional(inode, |owner, local| {
            owner.reserve_write_buffer(local, bytes)
        })
    }

    fn prepare_write_batch<'a>(
        &self,
        inode: u64,
        writes: &[(u64, &'a [u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch + 'a>>> {
        (|| {
            let address = InodeAddress::decode(inode)?;
            self.router
                .with_owner(address.shard, Access::Modify, |owner, lease| {
                    let Some(prepared) = owner
                        .prepare_write_batch(address.local, writes)
                        .transpose()?
                    else {
                        return Ok(None);
                    };
                    Ok(Some(Box::new(RoutedPrepared {
                        prepared,
                        router: self.router.clone(),
                        address,
                        lease,
                        multiple: false,
                    })
                        as Box<dyn PreparedWriteBatch + 'a>))
                })
        })()
        .transpose()
    }

    fn can_group_writes(&self, first: u64, second: u64) -> bool {
        matches!((InodeAddress::decode(first), InodeAddress::decode(second)),
            (Ok(a), Ok(b)) if a.shard == b.shard)
    }

    fn prepare_write_group<'a>(
        &self,
        writes: &[(u64, u64, &'a [u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch + 'a>>> {
        (|| {
            let mut entries = [(0, 0, &[][..]); 4];
            let Some(entries) = entries.get_mut(..writes.len()) else {
                return Ok(None);
            };
            let Some(address) = local_write_group(writes, entries)? else {
                return Ok(None);
            };
            self.router
                .with_owner(address.shard, Access::Modify, |owner, lease| {
                    Ok(owner
                        .prepare_write_group(entries)
                        .transpose()?
                        .map(|prepared| {
                            Box::new(RoutedPrepared {
                                prepared,
                                router: self.router.clone(),
                                address,
                                lease,
                                multiple: true,
                            }) as Box<dyn PreparedWriteBatch + 'a>
                        }))
                })
        })()
        .transpose()
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> Result<()> {
        self.run(inode, Access::Modify, |owner, address| {
            owner.setattr(address.local, attributes)
        })
    }

    fn commit(&self, inode: u64, offset: u64, count: u32) -> Result<()> {
        self.run(inode, Access::Observe, |owner, address| {
            owner.commit(address.local, offset, count)
        })
    }

    fn readlink(&self, inode: u64) -> Result<String> {
        self.run(inode, Access::Observe, |owner, address| {
            owner.readlink(address.local)
        })
    }

    fn link(&self, inode: u64, directory: u64, name: &str) -> Result<()> {
        let destination = InodeAddress::decode(directory)?;
        if InodeAddress::decode(inode)?.shard != destination.shard {
            return Err(NfsError(XDEV));
        }
        self.run(inode, Access::Modify, |owner, address| {
            self.router.check_create_name(directory, name)?;
            owner.link(address.local, destination.local, name)
        })
    }

    fn open(&self, inode: u64) -> Result<()> {
        self.run(inode, Access::Observe, |owner, address| {
            owner.open(address.local)
        })
    }

    fn close(&self, inode: u64) -> Result<()> {
        self.run(inode, Access::Observe, |owner, address| {
            owner.close(address.local)
        })
    }
}
