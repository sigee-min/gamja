//! Remote `contracts::files::FilesPort` client over `/v1/files`, `/v1/files/read`, and `/v1/files/write`.

mod io;
mod stream;
#[cfg(test)]
mod tests;

use super::{AgentPool, ClientConfig, Connection, Target};
use crate::wire::{Encoder, files as files_wire};
use contracts::files::{
    DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes, FilesError,
    FilesExportInfo, FilesHandlePort, FilesNamespaceReadPort, FilesNamespaceWritePort,
    FilesPropertyPort, FilesResult, FilesTreePort, MAX_DIR_PAGE_LIMIT, NameDirPage, PropertyChange,
    TreeEditRequest,
};
use model::{DatasetId, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone)]
pub struct FilesClient {
    target: Target,
    dataset: Option<DatasetId>,
}

impl FilesClient {
    pub fn with_config(config: ClientConfig, dataset: Option<DatasetId>) -> Result<Self> {
        Self::with_tls_config(config, dataset, None)
    }

    pub fn with_tls(
        config: ClientConfig,
        dataset: Option<DatasetId>,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        let tls = pki::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Self::with_tls_config(config, dataset, Some(tls))
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        dataset: Option<DatasetId>,
        tls: Option<pki::tls::ClientTlsConfig>,
    ) -> Result<Self> {
        Ok(Self::from_connection(
            Connection::peer(config, tls)?,
            dataset,
        ))
    }

    pub(crate) fn from_connection(mut connection: Connection, dataset: Option<DatasetId>) -> Self {
        connection.files_dataset = dataset.map(|d| d.0.into());
        Self {
            target: Target::Direct(connection),
            dataset,
        }
    }

    pub(crate) fn from_pool(pool: AgentPool, dataset: Option<DatasetId>) -> Self {
        Self {
            target: Target::Pooled(pool),
            dataset,
        }
    }

    /// Return a lightweight cloned client scoped to `dataset` (`x-gamja-dataset`).
    pub fn for_dataset(&self, dataset: DatasetId) -> Self {
        let mut cloned = self.clone();
        cloned.dataset = Some(dataset);
        if let Target::Direct(ref mut conn) = cloned.target {
            conn.files_dataset = Some(dataset.0.into());
        }
        cloned
    }

    pub(super) fn connection(&self) -> FilesResult<Connection> {
        let mut conn = self
            .target
            .for_dataset(self.dataset)
            .map_err(FilesError::from)?;
        if matches!(self.target, Target::Pooled(_)) {
            conn.files_dataset = self.dataset.map(|d| d.0.into());
        }
        Ok(conn)
    }

    pub(super) fn call_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        cmd: u8,
        req: &Req,
    ) -> FilesResult<Resp> {
        let enc = Encoder::json_request(cmd, req).map_err(FilesError::from)?;
        self.connection()?
            .message(files_wire::PATH, enc, |d| d.json_response())
            .map_err(FilesError::from)?
    }

    fn call_u64<Resp: DeserializeOwned>(&self, cmd: u8, value: u64) -> FilesResult<Resp> {
        let mut enc = Encoder::request(cmd);
        enc.u64(value);
        self.connection()?
            .message(files_wire::PATH, enc, |d| d.json_response())
            .map_err(FilesError::from)?
    }

    fn call_empty<Resp: DeserializeOwned>(&self, cmd: u8) -> FilesResult<Resp> {
        self.connection()?
            .message(files_wire::PATH, Encoder::request(cmd), |d| {
                d.json_response()
            })
            .map_err(FilesError::from)?
    }
}

impl FilesNamespaceReadPort for FilesClient {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        self.call_empty(files_wire::CMD_EXPORT_INFO)
    }
    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        self.call_u64(files_wire::CMD_GETATTR, inode)
    }
    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        self.call_json(files_wire::CMD_LOOKUP, &(directory, name))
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
            &(directory, name, kind, attributes, exclusive_verifier),
        )
    }
    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        self.call_json(
            files_wire::CMD_REMOVE,
            &(directory, name, None::<EntryCondition>),
        )
    }
    fn remove_checked(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()> {
        self.call_json(files_wire::CMD_REMOVE, &(directory, name, Some(condition)))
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
            &(
                source_directory,
                source,
                target_directory,
                target,
                None::<(EntryCondition, EntryCondition)>,
            ),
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
            &(
                source_directory,
                source,
                target_directory,
                target,
                Some((source_condition, target_condition)),
            ),
        )
    }
    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        self.call_json(files_wire::CMD_SETATTR, &(inode, attributes))
    }
    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()> {
        self.call_json(files_wire::CMD_LINK, &(inode, directory, name))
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
            &(parent, name, condition, changes),
        )
    }
    fn metadata_for_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
        self.call_json(
            files_wire::CMD_TREE_COPY_MOVE,
            &files_wire::TreeOpReq::MetadataForVersion {
                inode,
                generation,
                change,
            },
        )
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
