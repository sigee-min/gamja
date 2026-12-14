use super::FilesClient;
use crate::wire::files as files_wire;
use contracts::files::{
    DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes, FilesError,
    FilesExportInfo, FilesHandlePort, FilesNamespaceReadPort, FilesNamespaceWritePort,
    FilesPropertyPort, FilesResult, FilesTreePort, MAX_DIR_PAGE_LIMIT, NameDirPage, PropertyChange,
    TreeEditRequest,
};
use std::sync::atomic::{AtomicBool, Ordering};

impl FilesNamespaceReadPort for FilesClient {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        self.call_empty(files_wire::CMD_EXPORT_INFO)
    }

    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        self.call_u64(files_wire::CMD_GETATTR, inode)
    }

    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        self.call_json(
            files_wire::CMD_LOOKUP,
            &files_wire::LookupReq {
                directory,
                name: name.to_owned(),
            },
        )
    }

    fn parent(&self, inode: u64) -> FilesResult<u64> {
        self.call_u64(files_wire::CMD_PARENT, inode)
    }

    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
        self.call_json(
            files_wire::CMD_READDIR,
            &files_wire::ReaddirReq {
                directory,
                after_cookie: Some(after_cookie),
                after_name: None,
                limit: limit.clamp(1, MAX_DIR_PAGE_LIMIT),
                include_attrs: false,
            },
        )
    }

    fn readdir_plus(
        &self,
        directory: u64,
        after_cookie: u64,
        limit: usize,
    ) -> FilesResult<DirPage> {
        self.call_json(
            files_wire::CMD_READDIR,
            &files_wire::ReaddirReq {
                directory,
                after_cookie: Some(after_cookie),
                after_name: None,
                limit: limit.clamp(1, MAX_DIR_PAGE_LIMIT),
                include_attrs: true,
            },
        )
    }

    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<NameDirPage> {
        self.call_json(
            files_wire::CMD_READDIR,
            &files_wire::ReaddirReq {
                directory,
                after_cookie: None,
                after_name: after_name.map(str::to_owned),
                limit: limit.clamp(1, MAX_DIR_PAGE_LIMIT),
                include_attrs: true,
            },
        )
    }

    fn readlink(&self, inode: u64) -> FilesResult<String> {
        self.call_u64(files_wire::CMD_READLINK, inode)
    }
}

impl FilesNamespaceWritePort for FilesClient {
    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        self.call_json(
            files_wire::CMD_CREATE,
            &files_wire::CreateReq {
                directory,
                name: name.to_owned(),
                kind,
                attributes: attributes.clone(),
                exclusive_verifier,
            },
        )
    }

    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        self.call_json(
            files_wire::CMD_REMOVE,
            &files_wire::RemoveReq {
                directory,
                name: name.to_owned(),
                condition: None,
            },
        )
    }

    fn remove_checked(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()> {
        self.call_json(
            files_wire::CMD_REMOVE,
            &files_wire::RemoveReq {
                directory,
                name: name.to_owned(),
                condition: Some(condition),
            },
        )
    }

    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> FilesResult<()> {
        self.call_json(
            files_wire::CMD_RENAME,
            &files_wire::RenameReq {
                source_directory,
                source: source.to_owned(),
                target_directory,
                target: target.to_owned(),
                conditions: None,
            },
        )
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
        self.call_json(
            files_wire::CMD_RENAME,
            &files_wire::RenameReq {
                source_directory,
                source: source.to_owned(),
                target_directory,
                target: target.to_owned(),
                conditions: Some((source_condition, target_condition)),
            },
        )
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        self.call_json(
            files_wire::CMD_SETATTR,
            &files_wire::SetattrReq {
                inode,
                attributes: attributes.clone(),
            },
        )
    }

    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()> {
        self.call_json(
            files_wire::CMD_LINK,
            &files_wire::LinkReq {
                inode,
                directory,
                name: name.to_owned(),
            },
        )
    }
}

impl FilesHandlePort for FilesClient {
    fn open(&self, inode: u64) -> FilesResult<()> {
        self.call_u64(files_wire::CMD_OPEN, inode)
    }

    fn close(&self, inode: u64) -> FilesResult<()> {
        self.call_u64(files_wire::CMD_CLOSE, inode)
    }
}

impl FilesPropertyPort for FilesClient {
    fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>> {
        self.call_u64(files_wire::CMD_PROPERTIES_GET, inode)
    }

    fn properties_patch(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        changes: &[PropertyChange],
    ) -> FilesResult<FileAttributes> {
        self.call_json(
            files_wire::CMD_PROPERTIES_PATCH,
            &files_wire::PropertiesPatchReq {
                parent,
                name: std::borrow::Cow::Borrowed(name),
                condition,
                changes: std::borrow::Cow::Borrowed(changes),
            },
        )
    }

    fn metadata_for_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
        let reply: files_wire::MetadataForVersionReply = self.call_json(
            files_wire::CMD_TREE_COPY_MOVE,
            &files_wire::TreeOpReq::MetadataForVersion {
                inode,
                generation,
                change,
            },
        )?;
        Ok((reply.digest, reply.metadata))
    }
}

impl FilesTreePort for FilesClient {
    fn tree_epoch(&self) -> FilesResult<u64> {
        self.call_json(
            files_wire::CMD_TREE_COPY_MOVE,
            &files_wire::TreeOpReq::TreeEpoch,
        )
    }

    fn tree_edit(
        &self,
        request: &TreeEditRequest,
        cancel: &AtomicBool,
    ) -> FilesResult<FileAttributes> {
        if cancel.load(Ordering::Acquire) {
            return Err(FilesError::conflict("tree edit cancelled"));
        }
        self.call_json(
            files_wire::CMD_TREE_COPY_MOVE,
            &files_wire::TreeOpReq::TreeEdit(request.clone()),
        )
    }
}
