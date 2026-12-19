//! Multiplexed RPC service registries organized into data, replication, and control planes.

mod multiplex;
mod planes;

pub use multiplex::{MultiplexServices, MultiplexServicesBuilder};
#[cfg(feature = "block")]
pub use planes::BlockServices;
pub use planes::{
    CatalogServices, ControlPlaneServices, DataPlaneServices, ReplicationPlaneServices,
};
#[cfg(feature = "files")]
pub use planes::{FilesAdmissionHook, FilesDatasetResolver, FilesServices};
#[cfg(feature = "object")]
pub use planes::{ObjectScopeResolver, ObjectServices};
