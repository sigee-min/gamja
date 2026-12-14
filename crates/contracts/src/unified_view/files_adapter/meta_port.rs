#![forbid(unsafe_code)]
//! Namespace and handle implementation for [`ProjectedFilesAdapter`].

use super::{ProjectedFilesAdapter, STREAM_CHUNK_BYTES, helpers::to_file_attributes};
use crate::{
    files::{
        DirPage, EntryCondition, FileAttributes, FileKind, FileSetAttributes, FilesError,
        FilesExportInfo, FilesHandlePort, FilesNamespaceReadPort, FilesNamespaceWritePort,
        FilesResult, MAX_WRITE_GROUP_OPS, NameDirPage, ROOT_INODE,
    },
    unified_view::ProjectionActor,
};

impl ProjectedFilesAdapter {
    fn extend_file_with_zeros(
        &self,
        inode: u64,
        cur_size: u64,
        target_size: u64,
    ) -> FilesResult<()> {
        let mut pos = cur_size;
        let mut remaining = target_size - cur_size;
        let zeros = vec![0u8; STREAM_CHUNK_BYTES.min(remaining as usize)];
        while remaining > 0 {
            let take = remaining.min(zeros.len() as u64) as usize;
            let wrote = self
                .port
                .write_overlay(
                    &self.projection_id,
                    inode,
                    pos,
                    &zeros[..take],
                    ProjectionActor::new(&self.principal, &self.roles),
                )
                .map_err(FilesError::from)?;
            pos = pos
                .checked_add(wrote)
                .ok_or_else(|| FilesError::invalid("projected size overflow"))?;
            remaining -= wrote;
        }
        Ok(())
    }
}

impl FilesNamespaceReadPort for ProjectedFilesAdapter {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        Ok(FilesExportInfo {
            export_id: self.export_id,
            root: ROOT_INODE,
            dataset: self.dataset,
            write_batch_limit: Some(MAX_WRITE_GROUP_OPS),
        })
    }

    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        let node = self
            .port
            .getattr(&self.projection_id, inode, &self.principal, &self.roles)
            .map_err(FilesError::from)?;
        Ok(to_file_attributes(&node))
    }

    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        if name == "." {
            return self.getattr(directory).map(|attrs| attrs.inode);
        }
        if name == ".." {
            return self.parent(directory);
        }
        Ok(self.lookup_inode(directory, name)?.inode)
    }

    fn parent(&self, inode: u64) -> FilesResult<u64> {
        let node = self
            .port
            .getattr(&self.projection_id, inode, &self.principal, &self.roles)
            .map_err(FilesError::from)?;
        Ok(node.parent_inode)
    }

    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
        if let Some(cache) = &self.cursor_cache {
            return self.readdir_with_cursor_cache(cache, directory, after_cookie, limit);
        }
        self.readdir_select_nth_page(
            directory,
            limit,
            "readdir limit must be positive",
            |node| node.inode > after_cookie,
            |a, b| a.inode.cmp(&b.inode),
        )
    }

    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<NameDirPage> {
        self.readdir_by_names(directory, after_name, limit)
    }

    fn readlink(&self, inode: u64) -> FilesResult<String> {
        let _ = self.getattr(inode)?;
        Err(FilesError::invalid("projected inode is not a symlink"))
    }
}

impl FilesNamespaceWritePort for ProjectedFilesAdapter {
    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        _exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        self.ensure_writable()?;
        let node = match kind {
            FileKind::File => self
                .port
                .create_overlay_file(
                    &self.projection_id,
                    directory,
                    name,
                    attributes.mode.unwrap_or(0o644),
                    &self.principal,
                    &self.roles,
                )
                .map_err(FilesError::from)?,
            FileKind::Directory => self
                .port
                .mkdir_overlay(
                    &self.projection_id,
                    directory,
                    name,
                    attributes.mode.unwrap_or(0o755),
                    &self.principal,
                    &self.roles,
                )
                .map_err(FilesError::from)?,
            FileKind::Symlink => {
                return Err(FilesError::invalid(
                    "symlinks are not supported in projected overlays",
                ));
            }
        };
        Ok(node.inode)
    }

    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        self.ensure_writable()?;
        self.port
            .unlink_overlay(
                &self.projection_id,
                directory,
                name,
                &self.principal,
                &self.roles,
            )
            .map_err(FilesError::from)
    }

    fn remove_checked(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()> {
        self.ensure_writable()?;
        if matches!(condition, EntryCondition::Missing) {
            return Err(FilesError::NotFound);
        }
        self.verify_entry_condition(directory, name, condition)?;
        self.port
            .unlink_overlay(
                &self.projection_id,
                directory,
                name,
                &self.principal,
                &self.roles,
            )
            .map_err(FilesError::from)
    }

    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> FilesResult<()> {
        self.ensure_writable()?;
        self.port
            .rename_overlay(
                &self.projection_id,
                source_directory,
                source,
                target_directory,
                target,
                ProjectionActor::new(&self.principal, &self.roles),
            )
            .map_err(FilesError::from)
    }

    fn rename_checked(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
        source_condition: EntryCondition,
        target_condition: EntryCondition,
    ) -> FilesResult<()> {
        self.ensure_writable()?;
        if matches!(source_condition, EntryCondition::Missing) {
            return Err(FilesError::NotFound);
        }
        self.verify_entry_condition(source_directory, source, source_condition)?;
        self.verify_entry_condition(target_directory, target, target_condition)?;
        self.port
            .rename_overlay(
                &self.projection_id,
                source_directory,
                source,
                target_directory,
                target,
                ProjectionActor::new(&self.principal, &self.roles),
            )
            .map_err(FilesError::from)
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        self.ensure_writable()?;
        if attributes.symlink_target.is_some() {
            return Err(FilesError::invalid(
                "symlinks are not supported in projected overlays",
            ));
        }
        let cur = self.getattr(inode)?;
        if let Some(target_size) = attributes.size {
            if cur.kind != FileKind::File {
                return Err(FilesError::IsDirectory);
            }
            if target_size < cur.size {
                return Err(FilesError::invalid(
                    "shrinking truncate is not supported in projected overlays",
                ));
            }
            if target_size > cur.size {
                self.extend_file_with_zeros(inode, cur.size, target_size)?;
            }
        }
        Ok(())
    }

    fn link(&self, inode: u64, _directory: u64, _name: &str) -> FilesResult<()> {
        self.ensure_writable()?;
        let _ = self.getattr(inode)?;
        Err(FilesError::invalid(
            "hard links are not supported in projected overlays",
        ))
    }
}

impl FilesHandlePort for ProjectedFilesAdapter {
    fn open(&self, inode: u64) -> FilesResult<()> {
        let _ = self.getattr(inode)?;
        Ok(())
    }

    fn close(&self, _inode: u64) -> FilesResult<()> {
        Ok(())
    }
}
