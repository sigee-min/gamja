//! Composite [`MultiplexServices`] registry and fluent [`MultiplexServicesBuilder`].

use super::planes::{
    BlockServices, CatalogServices, ControlPlaneServices, DataPlaneServices, FilesServices,
    ObjectServices, ReplicationPlaneServices,
};
use crate::server::{
    BlockAdminPeer, ControllerHandler, ExtensionRoute, MultiplexRouter, RpcServiceExtension,
    TableServices,
};
use contracts::{agent::AgentAdmin, replication::QuorumReplica};
use model::Result;
use std::sync::Arc;

/// Multiplexed service registry mounted on a single `:7000` (or `:7443`) mTLS listener,
/// organized into cohesive data, replication, control, and dynamic extension planes.
#[derive(Clone, Default)]
pub struct MultiplexServices {
    pub data: DataPlaneServices,
    pub publications: Option<Arc<dyn contracts::stack_rpc::mutation::ServiceOwner>>,
    pub replication: ReplicationPlaneServices,
    pub control: ControlPlaneServices,
    pub extensions: MultiplexRouter,
}

impl MultiplexServices {
    pub fn with_publications(
        mut self,
        owner: Arc<dyn contracts::stack_rpc::mutation::ServiceOwner>,
    ) -> Self {
        self.publications = Some(owner);
        self
    }

    pub(in crate::server) fn publication(
        &self,
        role: Option<pki::PeerRole>,
        path: &str,
        bytes: &[u8],
    ) -> Result<Vec<u8>> {
        use contracts::stack_rpc::{decode, encode, mutation::PublicationRequest};
        let call: PublicationRequest = decode(bytes)?;
        let (required, route) = crate::client::publication::destination(&call);
        if role != Some(required) || path != route {
            return Err(model::Error::Unauthorized);
        }
        let owner = self
            .publications
            .as_ref()
            .ok_or(model::Error::FeatureNotActive)?;
        match call {
            PublicationRequest::Publish(call) => encode(&owner.execute(call)?),
            PublicationRequest::ObserveFunction(read) => encode(&owner.observe_function(*read)?),
            PublicationRequest::ObserveIam(read) => encode(&owner.observe_iam(*read)?),
        }
    }

    pub fn new() -> Self {
        Self::default()
    }

    pub fn builder() -> Self {
        Self::default()
    }

    pub fn build(self) -> Self {
        self
    }

    pub fn data_plane(self, data: DataPlaneServices) -> Self {
        self.with_data_plane(data)
    }

    pub fn replication_plane(self, replication: ReplicationPlaneServices) -> Self {
        self.with_replication_plane(replication)
    }

    pub fn control_plane(self, control: ControlPlaneServices) -> Self {
        self.with_control_plane(control)
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
            && self.replication.is_empty()
            && self.control.is_empty()
            && self.extensions.is_empty()
    }

    pub fn with_data_plane(mut self, data: DataPlaneServices) -> Self {
        self.data = data;
        self
    }

    pub fn with_replication_plane(mut self, replication: ReplicationPlaneServices) -> Self {
        self.replication = replication;
        self
    }

    pub fn with_control_plane(mut self, control: ControlPlaneServices) -> Self {
        self.control = control;
        self
    }

    pub fn with_objects(mut self, objects: ObjectServices) -> Self {
        self.data.objects = Some(objects);
        self
    }

    pub fn with_files(mut self, files: FilesServices) -> Self {
        self.data.files = Some(files);
        self
    }

    pub fn with_catalog(mut self, catalog: CatalogServices) -> Self {
        self.data.catalog = Some(catalog);
        self
    }

    pub fn with_block(mut self, block: BlockServices) -> Self {
        self.data.block = Some(block);
        self
    }

    pub fn with_block_admin(mut self, admin: BlockAdminPeer) -> Self {
        self.control.block_admin = Some(admin);
        self
    }

    pub fn with_quorum(mut self, quorum: Arc<dyn QuorumReplica>) -> Self {
        self.replication.quorum = Some(quorum);
        self
    }

    pub fn with_agent_admin(mut self, agent_admin: Arc<dyn AgentAdmin>) -> Self {
        self.control.agent_admin = Some(agent_admin);
        self
    }

    pub fn with_table(mut self, table: TableServices) -> Self {
        self.data.table = Some(table);
        self
    }

    pub fn with_controller_api(mut self, controller_api: Arc<ControllerHandler>) -> Self {
        self.control.controller_api = Some(controller_api);
        self
    }

    /// Merge a pre-built [`MultiplexRouter`] into this listener's dynamic extension registry.
    pub fn with_router(mut self, router: MultiplexRouter) -> Result<Self> {
        self.extensions.merge(router)?;
        Ok(self)
    }

    /// Register a single custom [`ExtensionRoute`] onto this `:7000` listener.
    pub fn with_route(mut self, route: ExtensionRoute) -> Result<Self> {
        self.extensions.register(route)?;
        Ok(self)
    }

    /// Register an [`RpcServiceExtension`] plugin onto this `:7000` listener.
    pub fn with_extension<E: RpcServiceExtension + ?Sized>(
        mut self,
        extension: &E,
    ) -> Result<Self> {
        self.extensions.register_extension(extension)?;
        Ok(self)
    }

    pub(in crate::server) fn wants_keep_alive(&self) -> bool {
        self.data.wants_keep_alive()
            || self.replication.wants_keep_alive()
            || self.control.wants_keep_alive()
            || !self.extensions.is_empty()
    }
}

/// Type alias retained for fluent `MultiplexServices::builder()...build()` callers.
pub type MultiplexServicesBuilder = MultiplexServices;
