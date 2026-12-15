use crate::client::{
    AgentPool, FilesClient,
    pool::{CachedClient, resolve_cached},
};
use contracts::files::{FilesError, FilesResult};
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

contracts::forward_files!(PooledFilesClient, self => &*self.current()?;);
