//! Domain-plane service registries mounted on the multiplexed listener.

use crate::server::ControllerHandler;
use contracts::{
    agent::AgentAdmin,
    containers::{Directory, UploadActivity},
    replication::QuorumReplica,
};
use std::sync::Arc;

crate::cfg_items! {
    feature = "object" => {
        use contracts::ObjectService;
        use std::num::NonZeroU64;
        pub type ObjectScopeResolver = dyn Fn(&str) -> model::Result<Arc<dyn ObjectService>> + Send + Sync;
        /// Scoped object backends served under `/v1/objects*`.
        #[derive(Clone, Default)]
        pub struct ObjectServices {
            pub epoch: Option<NonZeroU64>,
            pub default_scope: Option<Arc<dyn ObjectService>>,
            pub scopes: std::collections::BTreeMap<String, Arc<dyn ObjectService>>,
            pub resolver: Option<Arc<ObjectScopeResolver>>,
        }
        impl ObjectServices {
            pub fn single(service: Arc<dyn ObjectService>, epoch: NonZeroU64) -> Self {
                Self {
                    epoch: Some(epoch),
                    default_scope: Some(service),
                    ..Self::default()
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
            pub(in crate::server) fn resolve(&self, scope: &str) -> model::Result<Arc<dyn ObjectService>> {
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
                Err(model::Error::InvalidArgument("unknown object scope".into()))
            }
        }
    }
    feature = "files" => {
        use contracts::files::FilesPort;
        use model::DatasetId;
        pub type FilesDatasetResolver = dyn Fn(DatasetId) -> model::Result<Arc<dyn FilesPort>> + Send + Sync;
        pub type FilesAdmissionHook = dyn Fn(DatasetId) -> model::Result<Box<dyn Send + Sync>> + Send + Sync;
        type ResolvedFilesPort = (Arc<dyn FilesPort>, Option<Box<dyn Send + Sync>>);
        /// Filesystem dataset ports served under `/v1/files*`.
        #[derive(Clone, Default)]
        pub struct FilesServices {
            pub default: Option<Arc<dyn FilesPort>>,
            pub default_dataset: Option<DatasetId>,
            pub datasets: std::collections::BTreeMap<u64, Arc<dyn FilesPort>>,
            pub resolver: Option<Arc<FilesDatasetResolver>>,
            pub admission: Option<Arc<FilesAdmissionHook>>,
        }
        impl FilesServices {
            pub fn single(port: Arc<dyn FilesPort>) -> Self {
                Self {
                    default: Some(port),
                    ..Self::default()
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
            ) -> model::Result<ResolvedFilesPort> {
                let dataset = dataset.or(self.default_dataset);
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
                self.default
                    .as_ref()
                    .map(|d| (d.clone(), lease))
                    .ok_or(model::Error::NotFound)
            }
        }
    }
    feature = "block" => {
        use crate::server::BlockAdminPeer;
        use contracts::block::BlockOwner;
        /// Block owner service served under `/v1/block` and `/v1/block/read`.
        #[derive(Clone)]
        pub struct BlockServices {
            pub owner: Arc<dyn BlockOwner>,
            pub local_writer: Option<[u8; 16]>,
        }
    }
    feature = "table" => {
        use crate::server::TableServices;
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

macro_rules! define_plane {
    ($(#[$meta:meta])* $name:ident { $( $(#[$fmeta:meta])* $field:ident : $ty:ty => $setter:ident ),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Default)]
        pub struct $name {
            $( $(#[$fmeta])* pub $field: Option<$ty>, )*
        }
        impl $name {
            pub fn is_empty(&self) -> bool {
                let mut empty = true;
                $( $(#[$fmeta])* { empty &= self.$field.is_none(); } )*
                empty
            }
            $( $(#[$fmeta])* pub fn $setter(mut self, v: $ty) -> Self { self.$field = Some(v); self } )*
            pub(in crate::server) fn wants_keep_alive(&self) -> bool { !self.is_empty() }
        }
    };
}

define_plane!(
    /// Foreground data, catalog, and table services mounted on `:7000`.
    DataPlaneServices {
        #[cfg(feature = "object")] objects: ObjectServices => with_objects,
        #[cfg(feature = "files")] files: FilesServices => with_files,
        catalog: CatalogServices => with_catalog,
        #[cfg(feature = "block")] block: BlockServices => with_block,
        #[cfg(feature = "table")] table: TableServices => with_table,
    }
);

define_plane!(
    /// Tier 1 quorum consensus replication service mounted on `:7000`.
    ReplicationPlaneServices { quorum: Arc<dyn QuorumReplica> => with_quorum }
);

define_plane!(
    /// Administrative and control-plane RPC services mounted on `:7000` / `:7443`.
    ControlPlaneServices {
        #[cfg(feature = "block")] block_admin: BlockAdminPeer => with_block_admin,
        agent_admin: Arc<dyn AgentAdmin> => with_agent_admin,
        controller_api: Arc<ControllerHandler> => with_controller_api,
    }
);
