use crate::client::{
    AgentPool, FilesClient,
    pool::{CachedClient, resolve_cached},
};
use contracts::files::{
    FilesError, FilesHandlePort, FilesNamespaceReadPort, FilesNamespaceWritePort,
    FilesPropertyPort, FilesReadIoPort, FilesResult, FilesTreePort, FilesWriteIoPort,
};
use model::DatasetId;
use std::sync::Arc;

/// Live hot-swapping `FilesPort` backed by [`AgentPool`].
#[derive(Clone)]
pub struct PooledFilesClient {
    pub(in crate::client) pool: AgentPool,
    pub(in crate::client) dataset: Option<DatasetId>,
    pub(in crate::client) cached: CachedClient<FilesClient>,
}

impl PooledFilesClient {
    pub fn for_dataset(&self, dataset: DatasetId) -> Self {
        self.pool.pooled_files(Some(dataset))
    }

    fn current(&self) -> FilesResult<Arc<FilesClient>> {
        resolve_cached(&self.pool, &self.cached, || {
            self.pool.files_client(self.dataset)
        })
        .map_err(FilesError::from)
    }
}

impl FilesNamespaceReadPort for PooledFilesClient {
    contracts::delegate_files_namespace_read_port!(self => try self.current(); all);
}

impl FilesNamespaceWritePort for PooledFilesClient {
    contracts::delegate_files_namespace_write_port!(self => try self.current(); all);
}

impl FilesHandlePort for PooledFilesClient {
    contracts::delegate_files_handle_port!(self => try self.current(); all);
}

impl FilesReadIoPort for PooledFilesClient {
    contracts::delegate_files_read_io_port!(self => try self.current(); all);
}

impl FilesWriteIoPort for PooledFilesClient {
    contracts::delegate_files_write_io_port!(self => try self.current(); all);
}

impl FilesPropertyPort for PooledFilesClient {
    contracts::delegate_files_property_port!(self => try self.current(); all);
}

impl FilesTreePort for PooledFilesClient {
    contracts::delegate_files_tree_port!(self => try self.current(); all);
}
