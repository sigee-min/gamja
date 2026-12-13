//! Protocol and service view constructors over a shared Pool owner.

use crate::blob::NativeBlob;
use metadata::MetadataStore;
use model::{DatasetId, Error, Result};
use std::sync::Arc;

use super::{Files, FilesApprovalFactory, Objects, Pool, dataset_shard};

impl Pool {
    pub fn objects(&self) -> Arc<Objects> {
        Arc::clone(&self.objects)
    }

    /// Open the unapproved block view (internal/offline only; live serving MUST use `approval::Owner`).
    pub(crate) fn block_owner(
        &self,
        shard: contracts::routing::ShardId,
        frame_format: contracts::branch::BranchFrameFormatSource,
    ) -> crate::block::NativeBlockShard {
        crate::block::NativeBlockShard::new(
            Arc::clone(&self.store),
            shard,
            self.blob.slab().clone(),
            frame_format,
        )
    }

    /// Offline/test-only unapproved block view bypassing `ApprovalJournal` and Tier-1 replication.
    /// Live serving MUST flow exclusively through [`crate::approval::Owner`] / [`crate::MicroStoreShard`].
    #[doc(hidden)]
    pub fn offline_block_owner(
        &self,
        shard: contracts::routing::ShardId,
        frame_format: contracts::branch::BranchFrameFormatSource,
    ) -> crate::block::NativeBlockShard {
        self.block_owner(shard, frame_format)
    }

    /// Unapproved user object service (internal/offline only; live serving MUST use `approval::Owner`).
    pub(crate) fn user_objects(&self) -> Arc<dyn contracts::ObjectService> {
        Arc::clone(&self.default_user_objects)
    }

    /// Offline/test-only unapproved user object service bypassing `ApprovalJournal` and Tier-1 replication.
    /// Live serving MUST flow exclusively through [`crate::approval::Owner`] / [`crate::MicroStoreShard`].
    #[doc(hidden)]
    pub fn offline_user_objects(&self) -> Arc<dyn contracts::ObjectService> {
        self.user_objects()
    }

    pub(super) fn build_user_service(
        objects: &Arc<Objects>,
        metadata: &Arc<MetadataStore>,
        blob: &Arc<NativeBlob>,
        threshold: usize,
    ) -> Arc<dyn contracts::ObjectService> {
        let service: Arc<dyn contracts::ObjectService> =
            Arc::new(crate::objects::SmallObjects::new(
                Arc::clone(objects),
                Arc::clone(metadata),
                Arc::clone(blob),
                threshold,
            ));
        Arc::new(crate::protocol::UserObjects(service))
    }

    pub fn protocol_objects(&self, scope: &str) -> Result<Arc<dyn contracts::ObjectService>> {
        Ok(Arc::new(crate::protocol::ScopedObjects::new(
            Arc::clone(&self.protocol_service),
            scope,
        )?))
    }

    pub fn tenant_protocol_objects(
        &self,
        scope: &str,
    ) -> Result<Arc<dyn contracts::ObjectService>> {
        Ok(Arc::new(crate::protocol::ScopedObjects::tenant(
            Arc::clone(&self.protocol_service),
            scope,
        )?))
    }

    pub fn projection_store(
        &self,
        frame_format: contracts::branch::BranchFrameFormatSource,
    ) -> crate::projection::ProjectionStore {
        crate::projection::ProjectionStore::new(
            Arc::clone(&self.store),
            Arc::clone(&self.blob),
            frame_format,
        )
    }

    pub fn worm_lock_store(&self) -> crate::backup::WormLockStore {
        crate::backup::WormLockStore::with_slab(
            Arc::clone(&self.store),
            Arc::clone(self.blob.slab()),
        )
    }

    /// Read the registration without opening or initializing a Files dataset.
    pub fn contains_filesystem(&self, dataset: DatasetId) -> Result<bool> {
        if dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state".into(),
            ));
        }
        let key = crate::filesystem::catalogue_key(dataset);
        crate::filesystem::read_registration(self.store.get(&key)?.as_deref())
    }

    pub fn files_port(
        &self,
        dataset: DatasetId,
        create: bool,
    ) -> Result<Arc<dyn contracts::files::FilesPort>> {
        Ok(self.filesystem(dataset, create)?)
    }

    pub fn filesystem(&self, dataset: DatasetId, create: bool) -> Result<Arc<Files>> {
        if dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state".into(),
            ));
        }
        if create && self.metadata.is_retired(dataset)? {
            return Err(Error::DatasetRetiring);
        }
        self.check_files_move(dataset)?;
        let shard = dataset_shard(dataset);
        if let Some(existing) = self.files.get_cached(shard, &dataset) {
            return Ok(existing);
        }
        let approval_factory = self.files_approval.load_full();
        self.files.get_or_insert_with(
            shard,
            &dataset,
            |&id| id,
            "configured filesystem limit reached",
            || {
                let namespace = crate::filesystem::namespace(dataset);
                let key = crate::filesystem::catalogue_key(dataset);
                let exists = self.contains_filesystem(dataset)?;
                if !exists && !create {
                    return Err(Error::NotFound);
                }
                let database = kv::Database::raw(Arc::clone(&self.store), &namespace)?;
                let filesystem = if exists {
                    Files::open_database(
                        database,
                        dataset,
                        Arc::clone(&self.metadata),
                        Arc::clone(&self.blob),
                    )
                } else {
                    Files::initialize_with_commit(
                        database,
                        dataset,
                        Arc::clone(&self.metadata),
                        Arc::clone(&self.blob),
                        |tx| {
                            tx.with_native(|raw| raw.put(&key, crate::filesystem::REGISTRATION))
                                .map_err(filesystem::model::Error::from)
                        },
                    )
                }?;
                let filesystem = filesystem
                    .with_dataset_byte_accounting(true)
                    .with_atomic_writer(Arc::new(crate::filesystem::Blocks(Arc::clone(
                        &self.blob,
                    ))))?
                    .with_native_reads(
                        NativeBlob::read_range_at,
                        |blob, snapshot, receipt| {
                            let head = blob
                                .store()
                                .reserve_memory(size_of::<contracts::files::FileAttributes>())?;
                            blob.pinned_body(snapshot, receipt, head, false)
                        },
                        NativeBlob::read_frames_at,
                    );
                let filesystem = if let Some(factory) = approval_factory.as_deref() {
                    filesystem.with_approval(factory(dataset))
                } else {
                    filesystem
                };
                Ok(Arc::new(filesystem))
            },
        )
    }

    /// Install a `Weak<Runtime>`-backed factory so `Pool::filesystem` attaches `FilesApproval`
    /// without forming any `Arc<Runtime>` reference cycle.
    pub(crate) fn set_files_approval_factory(&self, factory: FilesApprovalFactory) -> Result<()> {
        self.files_approval.store(Some(Arc::new(factory)));
        Ok(())
    }

    /// A live checkpoint checks the move fence inside its admitted writer.
    pub(crate) fn filesystem_for_checkpoint(&self, dataset: DatasetId) -> Result<Arc<Files>> {
        match self.files.get_cached(dataset_shard(dataset), &dataset) {
            Some(files) => Ok(files),
            None => self.filesystem(dataset, false),
        }
    }
}
