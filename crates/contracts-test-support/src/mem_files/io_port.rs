//! Read and write I/O implementation for [`MemFiles`].

use super::{MemFiles, State};
use contracts::{
    FileProperty,
    files::{
        EntryCondition, FileAttributes, FileKind, FileSetAttributes, FilesError,
        FilesNamespaceReadPort, FilesReadIoPort, FilesResult, FilesWriteIoPort,
        MAX_WRITE_GROUP_OPS, WriteGroupError, WriteOp, WriteSlice,
    },
};
use std::io::Read;

impl FilesReadIoPort for MemFiles {
    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
        let state = self.lock();
        let entry = state.inodes.get(&inode).ok_or(FilesError::NotFound)?;
        if entry.attrs.kind == FileKind::Directory {
            return Err(FilesError::IsDirectory);
        }
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(entry.data.len());
        let count = (entry.data.len() - start).min(output.len());
        output[..count].copy_from_slice(&entry.data[start..start + count]);
        Ok(count)
    }

    fn read_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> FilesResult<usize> {
        let state = self.lock();
        let entry = state.inodes.get(&inode).ok_or(FilesError::NotFound)?;
        if entry.attrs.generation != generation || entry.attrs.change != change {
            return Err(FilesError::conflict("file version changed"));
        }
        if entry.attrs.kind == FileKind::Directory {
            return Err(FilesError::IsDirectory);
        }
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(entry.data.len());
        let count = (entry.data.len() - start).min(output.len());
        output[..count].copy_from_slice(&entry.data[start..start + count]);
        Ok(count)
    }
}

impl FilesWriteIoPort for MemFiles {
    fn commit(&self, inode: u64, _offset: u64, _count: u32) -> FilesResult<()> {
        let attrs = self.getattr(inode)?;
        if attrs.kind == FileKind::Directory {
            return Err(FilesError::IsDirectory);
        }
        Ok(())
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        self.lock().write_inode(inode, offset, input)
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        _change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        let mut state = self.lock();
        let entry = state.inodes.get(&inode).ok_or(FilesError::NotFound)?;
        if entry.attrs.generation != generation {
            return Err(FilesError::Stale);
        }
        state.write_inode(inode, offset, input)
    }

    fn replace_file(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        application_metadata: &[u8],
        properties: Option<&[FileProperty]>,
        input: &mut dyn Read,
    ) -> FilesResult<FileAttributes> {
        State::validate_name(name)?;
        let mut data = Vec::new();
        input.read_to_end(&mut data)?;

        let mut state = self.lock();
        state.ensure_dir(parent)?;
        state.check_condition(parent, name, condition)?;
        if let Some(existing) = state.entries.get(&(parent, name.to_owned())).copied() {
            if state
                .inodes
                .get(&existing)
                .is_some_and(|e| e.attrs.kind != FileKind::File)
            {
                return Err(FilesError::IsDirectory);
            }
            state.unlink_entry(parent, name)?;
        }
        let inode =
            state.allocate_inode(parent, FileKind::File, &FileSetAttributes::default(), None);
        if let Some(entry) = state.inodes.get_mut(&inode) {
            entry.attrs.size = data.len() as u64;
            entry.data = data;
            entry.application_metadata = application_metadata.to_vec();
            if let Some(props) = properties {
                entry.properties = props.to_vec();
            }
        }
        state.entries.insert((parent, name.to_owned()), inode);
        state.bump_parent_change(parent);
        Ok(state
            .inodes
            .get(&inode)
            .ok_or(FilesError::NotFound)?
            .attrs
            .clone())
    }

    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        let slices: Vec<WriteSlice<'_>> = ops
            .iter()
            .map(|op| WriteSlice {
                inode: op.inode,
                offset: op.offset,
                data: &op.data,
                precondition: op.precondition.as_ref(),
            })
            .collect();
        self.write_group_slices(&slices)
    }

    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        if ops.len() > MAX_WRITE_GROUP_OPS {
            return Err(WriteGroupError::Failed {
                error: FilesError::invalid("write group exceeds MAX_WRITE_GROUP_OPS"),
            });
        }
        let mut state = self.lock();
        for op in ops {
            let entry = state
                .inodes
                .get(&op.inode)
                .ok_or(WriteGroupError::Rejected {
                    inode: op.inode,
                    error: FilesError::NotFound,
                })?;
            if let Some(pre) = op.precondition {
                pre.check(&entry.attrs)
                    .map_err(|error| WriteGroupError::Rejected {
                        inode: op.inode,
                        error,
                    })?;
            } else if entry.attrs.kind == FileKind::Directory {
                return Err(WriteGroupError::Rejected {
                    inode: op.inode,
                    error: FilesError::IsDirectory,
                });
            }
        }
        let mut written = Vec::with_capacity(ops.len());
        for op in ops {
            let count = state
                .write_inode(op.inode, op.offset, op.data)
                .map_err(|error| WriteGroupError::Failed { error })?;
            written.push(count);
        }
        Ok(written)
    }
}
