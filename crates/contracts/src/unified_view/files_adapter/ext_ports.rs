#![forbid(unsafe_code)]
//! [`FilesPropertyPort`] and [`FilesTreePort`] implementations for [`ProjectedFilesAdapter`].

use super::ProjectedFilesAdapter;
use crate::files::ROOT_INODE;
use crate::{
    FileProperty,
    files::{
        EntryCondition, FileAttributes, FilesError, FilesNamespaceReadPort, FilesPropertyPort,
        FilesResult, FilesTreePort, PropertyChange, TreeEditRequest,
    },
};
use std::sync::atomic::AtomicBool;

impl FilesPropertyPort for ProjectedFilesAdapter {
    fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>> {
        let _ = self.getattr(inode)?;
        Ok(Vec::new())
    }

    fn properties_patch(
        &self,
        parent: u64,
        name: &str,
        _condition: EntryCondition,
        _changes: &[PropertyChange],
    ) -> FilesResult<FileAttributes> {
        self.ensure_writable()?;
        let _ = self.lookup_inode(parent, name)?;
        Err(FilesError::invalid(
            "extended properties are not supported on projected overlays",
        ))
    }

    fn metadata_for_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
        self.check_version_match(inode, generation, change)?;
        Ok((None, Vec::new()))
    }
}

impl FilesTreePort for ProjectedFilesAdapter {
    fn tree_epoch(&self) -> FilesResult<u64> {
        let _ = self
            .port
            .getattr(
                &self.projection_id,
                ROOT_INODE,
                &self.principal,
                &self.roles,
            )
            .map_err(FilesError::from)?;
        Ok(1)
    }

    fn tree_edit(
        &self,
        _request: &TreeEditRequest,
        _cancel: &AtomicBool,
    ) -> FilesResult<FileAttributes> {
        self.ensure_writable()?;
        Err(FilesError::invalid(
            "tree_edit is not supported on projected overlays",
        ))
    }
}
