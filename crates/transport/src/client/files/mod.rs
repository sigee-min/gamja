//! Remote `contracts::files::FilesPort` client over `/v1/files`, `/v1/files/read`, and `/v1/files/write`.

mod io;
mod stream;

use super::{AgentPool, ClientConfig, Connection, Target};
use crate::wire::{Encoder, files as files_wire};
use contracts::files::{
    DirPage, EntryCondition, FileAttributes, FilesError, FilesHandlePort, FilesNamespaceReadPort,
    FilesNamespaceWritePort, FilesPropertyPort, FilesResult, FilesTreePort, MAX_DIR_PAGE_LIMIT,
    NameDirPage, TreeEditRequest,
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
        Ok(Self::from_connection(
            Connection::peer_tls(
                config,
                server_ca_pem,
                client_certificate_pem,
                client_key_pem,
            )?,
            dataset,
        ))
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
        self.connection()?
            .call_json(files_wire::PATH, cmd, req)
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
            .call_cmd_json(files_wire::PATH, cmd)
            .map_err(FilesError::from)?
    }
}

impl FilesClient {
    fn readdir_page<Resp: DeserializeOwned>(
        &self,
        directory: u64,
        after_cookie: Option<u64>,
        after_name: Option<&str>,
        limit: usize,
        include_attrs: bool,
    ) -> FilesResult<Resp> {
        self.call_json(
            files_wire::CMD_READDIR,
            &files_wire::ReaddirReq {
                directory,
                after_cookie,
                after_name: after_name.map(str::to_owned),
                limit: limit.clamp(1, MAX_DIR_PAGE_LIMIT),
                include_attrs,
            },
        )
    }
}

macro_rules! files_client_simple_methods {
    ($target:ident; $( $port:ident, $kind:ident $cmd:literal, $const:ident, $fn:ident => $resp:ty; )*) => {
        $( files_client_simple_methods!(@one $target, $port; $kind, $const, $fn, $resp); )*
    };
    (@one read, read; $k:ident, $c:ident, $f:ident, $r:ty) => { files_client_simple_methods!(@emit $k, $c, $f, $r); };
    (@one handle, handle; $k:ident, $c:ident, $f:ident, $r:ty) => { files_client_simple_methods!(@emit $k, $c, $f, $r); };
    (@one prop, prop; $k:ident, $c:ident, $f:ident, $r:ty) => { files_client_simple_methods!(@emit $k, $c, $f, $r); };
    (@one $a:ident, $b:ident; $k:ident, $c:ident, $f:ident, $r:ty) => {};
    (@emit empty, $c:ident, $f:ident, $r:ty) => {
        fn $f(&self) -> FilesResult<$r> { self.call_empty(files_wire::$c) }
    };
    (@emit inode, $c:ident, $f:ident, $r:ty) => {
        fn $f(&self, inode: u64) -> FilesResult<$r> { self.call_u64(files_wire::$c, inode) }
    };
}

macro_rules! files_client_json_methods {
    ($target:ident; $( $port:ident, $cmd:literal, $const:ident, $fn:ident, ( $( $arg:ident : $arg_ty:ty ),* ) => $wire_ty:ty => $resp:ty, |$p:ident, $pat:pat_param| $body:expr; )*) => {
        $( files_client_json_methods!(@one $target, $port; $const, $fn, ( $( $arg : $arg_ty ),* ), $resp); )*
    };
    (@one read, read; $c:ident, $f:ident, $args:tt, $r:ty) => { files_client_json_methods!(@emit $c, $f, $args, $r); };
    (@one write, write; $c:ident, $f:ident, $args:tt, $r:ty) => { files_client_json_methods!(@emit $c, $f, $args, $r); };
    (@one prop, prop; $c:ident, $f:ident, $args:tt, $r:ty) => { files_client_json_methods!(@emit $c, $f, $args, $r); };
    (@one $a:ident, $b:ident; $c:ident, $f:ident, $args:tt, $r:ty) => {};
    (@emit $c:ident, $f:ident, ( $( $arg:ident : $arg_ty:ty ),* ), $r:ty) => {
        fn $f(&self, $( $arg: $arg_ty ),*) -> FilesResult<$r> {
            self.call_json(files_wire::$c, &($( $arg ),*))
        }
    };
}

impl FilesNamespaceReadPort for FilesClient {
    files_wire::for_each_files_simple_op!(files_client_simple_methods, read);
    files_wire::for_each_files_json_op!(files_client_json_methods, read);
    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
        self.readdir_page(directory, Some(after_cookie), None, limit, false)
    }
    fn readdir_plus(
        &self,
        directory: u64,
        after_cookie: u64,
        limit: usize,
    ) -> FilesResult<DirPage> {
        self.readdir_page(directory, Some(after_cookie), None, limit, true)
    }
    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<NameDirPage> {
        self.readdir_page(directory, None, after_name, limit, true)
    }
}

impl FilesNamespaceWritePort for FilesClient {
    files_wire::for_each_files_json_op!(files_client_json_methods, write);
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
}

impl FilesHandlePort for FilesClient {
    files_wire::for_each_files_simple_op!(files_client_simple_methods, handle);
}

impl FilesPropertyPort for FilesClient {
    files_wire::for_each_files_simple_op!(files_client_simple_methods, prop);
    files_wire::for_each_files_json_op!(files_client_json_methods, prop);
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
