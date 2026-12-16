//! Domain-plane service registries mounted on the multiplexed listener.

use crate::server::{BlockAdminPeer, ControllerHandler, TableServices};
use contracts::{
    ObjectService,
    agent::AgentAdmin,
    block::BlockOwner,
    containers::{Directory, UploadActivity},
    files::FilesPort,
    replication::QuorumReplica,
};
use model::{DatasetId, Error, Result};
use std::{collections::BTreeMap, num::NonZeroU64, sync::Arc};

pub type ObjectScopeResolver = dyn Fn(&str) -> Result<Arc<dyn ObjectService>> + Send + Sync;
pub type FilesDatasetResolver = dyn Fn(DatasetId) -> Result<Arc<dyn FilesPort>> + Send + Sync;
pub type FilesAdmissionHook = dyn Fn(DatasetId) -> Result<Box<dyn Send + Sync>> + Send + Sync;

/// Scoped object backends served under `/v1/objects*`.
#[derive(Clone, Default)]
pub struct ObjectServices {
    pub epoch: Option<NonZeroU64>,
    pub default_scope: Option<Arc<dyn ObjectService>>,
    pub scopes: BTreeMap<String, Arc<dyn ObjectService>>,
    pub resolver: Option<Arc<ObjectScopeResolver>>,
}

impl ObjectServices {
    pub fn single(service: Arc<dyn ObjectService>, epoch: NonZeroU64) -> Self {
        Self {
            epoch: Some(epoch),
            default_scope: Some(service),
            scopes: BTreeMap::new(),
            resolver: None,
        }
    }

    pub fn scoped() -> Self {
        Self::default()
    }

    pub fn with_epoch(mut self, epoch: NonZeroU64) -> Self {
        self.epoch = Some(epoch);
        self
    }

    pub fn with_scope(mut self, scope: impl Into<String>, service: Arc<dyn ObjectService>) -> Self {
        self.scopes.insert(scope.into(), service);
        self
    }

    pub fn with_resolver(mut self, resolver: Arc<ObjectScopeResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    pub(in crate::server) fn resolve(&self, scope: &str) -> Result<Arc<dyn ObjectService>> {
        if let Some(svc) = self.scopes.get(scope) {
            return Ok(svc.clone());
        }
        if let Some(resolver) = &self.resolver {
            return resolver(scope);
        }
        if scope == "user"
            && let Some(default) = &self.default_scope
        {
            return Ok(default.clone());
        }
        Err(Error::InvalidArgument("unknown object scope".into()))
    }
}

/// Filesystem dataset ports served under `/v1/files*`.
#[derive(Clone, Default)]
pub struct FilesServices {
    pub default: Option<Arc<dyn FilesPort>>,
    pub datasets: BTreeMap<u64, Arc<dyn FilesPort>>,
    pub resolver: Option<Arc<FilesDatasetResolver>>,
    pub admission: Option<Arc<FilesAdmissionHook>>,
}

type ResolvedFilesPort = (Arc<dyn FilesPort>, Option<Box<dyn Send + Sync>>);

impl FilesServices {
    pub fn single(port: Arc<dyn FilesPort>) -> Self {
        Self {
            default: Some(port),
            datasets: BTreeMap::new(),
            resolver: None,
            admission: None,
        }
    }

    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_default(mut self, port: Arc<dyn FilesPort>) -> Self {
        self.default = Some(port);
        self
    }

    pub fn with_dataset(mut self, dataset: DatasetId, port: Arc<dyn FilesPort>) -> Self {
        self.datasets.insert(dataset.0, port);
        self
    }

    pub fn with_resolver(mut self, resolver: Arc<FilesDatasetResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    pub fn with_admission(mut self, admission: Arc<FilesAdmissionHook>) -> Self {
        self.admission = Some(admission);
        self
    }

    pub(in crate::server) fn resolve(
        &self,
        dataset: Option<DatasetId>,
    ) -> Result<ResolvedFilesPort> {
        let lease = match (dataset, &self.admission) {
            (Some(ds), Some(admit)) => Some(admit(ds)?),
            _ => None,
        };
        if let Some(ds) = dataset {
            if let Some(port) = self.datasets.get(&ds.0) {
                return Ok((port.clone(), lease));
            }
            if let Some(resolver) = &self.resolver {
                return Ok((resolver(ds)?, lease));
            }
        }
        if let Some(default) = &self.default {
            return Ok((default.clone(), lease));
        }
        Err(Error::NotFound)
    }
}

/// Container catalog directory and optional upload-activity probe served under `/v1/catalog`.
#[derive(Clone)]
pub struct CatalogServices {
    pub directory: Arc<dyn Directory>,
    pub upload_activity: Option<Arc<dyn UploadActivity>>,
}

impl CatalogServices {
    pub fn new(directory: Arc<dyn Directory>) -> Self {
        Self {
            directory,
            upload_activity: None,
        }
    }

    pub fn with_upload_activity(mut self, activity: Arc<dyn UploadActivity>) -> Self {
        self.upload_activity = Some(activity);
        self
    }
}

/// Block owner service served under `/v1/block` and `/v1/block/read`.
#[derive(Clone)]
pub struct BlockServices {
    pub owner: Arc<dyn BlockOwner>,
    pub local_writer: Option<[u8; 16]>,
}

/// Foreground data, catalog, and table services mounted on `:7000`.
#[derive(Clone, Default)]
pub struct DataPlaneServices {
    pub objects: Option<ObjectServices>,
    pub files: Option<FilesServices>,
    pub catalog: Option<CatalogServices>,
    pub block: Option<BlockServices>,
    pub table: Option<TableServices>,
}

impl DataPlaneServices {
    pub fn is_empty(&self) -> bool {
        self.objects.is_none()
            && self.files.is_none()
            && self.catalog.is_none()
            && self.block.is_none()
            && self.table.is_none()
    }

    pub fn with_objects(mut self, objects: ObjectServices) -> Self {
        self.objects = Some(objects);
        self
    }

    pub fn with_files(mut self, files: FilesServices) -> Self {
        self.files = Some(files);
        self
    }

    pub fn with_catalog(mut self, catalog: CatalogServices) -> Self {
        self.catalog = Some(catalog);
        self
    }

    pub fn with_block(mut self, block: BlockServices) -> Self {
        self.block = Some(block);
        self
    }

    pub fn with_table(mut self, table: TableServices) -> Self {
        self.table = Some(table);
        self
    }

    pub(in crate::server) fn wants_keep_alive(&self) -> bool {
        self.objects.is_some()
            || self.files.is_some()
            || self.catalog.is_some()
            || self.block.is_some()
            || self.table.is_some()
    }
}

/// Tier 1 quorum consensus replication service mounted on `:7000`.
#[derive(Clone, Default)]
pub struct ReplicationPlaneServices {
    pub quorum: Option<Arc<dyn QuorumReplica>>,
}

impl ReplicationPlaneServices {
    pub fn is_empty(&self) -> bool {
        self.quorum.is_none()
    }

    pub fn with_quorum(mut self, quorum: Arc<dyn QuorumReplica>) -> Self {
        self.quorum = Some(quorum);
        self
    }

    pub(in crate::server) fn wants_keep_alive(&self) -> bool {
        !self.is_empty()
    }
}

/// Administrative and control-plane RPC services mounted on `:7000` / `:7443`.
#[derive(Clone, Default)]
pub struct ControlPlaneServices {
    pub block_admin: Option<BlockAdminPeer>,
    pub agent_admin: Option<Arc<dyn AgentAdmin>>,
    pub controller_api: Option<Arc<ControllerHandler>>,
}

impl ControlPlaneServices {
    pub fn is_empty(&self) -> bool {
        self.block_admin.is_none() && self.agent_admin.is_none() && self.controller_api.is_none()
    }

    pub fn with_block_admin(mut self, admin: BlockAdminPeer) -> Self {
        self.block_admin = Some(admin);
        self
    }

    pub fn with_agent_admin(mut self, agent_admin: Arc<dyn AgentAdmin>) -> Self {
        self.agent_admin = Some(agent_admin);
        self
    }

    pub fn with_controller_api(mut self, controller_api: Arc<ControllerHandler>) -> Self {
        self.controller_api = Some(controller_api);
        self
    }

    pub(in crate::server) fn wants_keep_alive(&self) -> bool {
        !self.is_empty()
    }
}
