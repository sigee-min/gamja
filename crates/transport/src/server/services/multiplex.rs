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

    pub fn builder() -> MultiplexServicesBuilder {
        MultiplexServicesBuilder::default()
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

    pub fn with_control(mut self, control: Arc<crate::control::Handler>) -> Self {
        self.control.control = Some(control);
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

/// Fluent builder for assembling [`MultiplexServices`] by domain plane or individual service.
#[derive(Clone, Default)]
pub struct MultiplexServicesBuilder {
    services: MultiplexServices,
}

impl MultiplexServicesBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn data_plane(mut self, data: DataPlaneServices) -> Self {
        self.services.data = data;
        self
    }

    pub fn replication_plane(mut self, replication: ReplicationPlaneServices) -> Self {
        self.services.replication = replication;
        self
    }

    pub fn control_plane(mut self, control: ControlPlaneServices) -> Self {
        self.services.control = control;
        self
    }

    pub fn with_objects(mut self, objects: ObjectServices) -> Self {
        self.services = self.services.with_objects(objects);
        self
    }

    pub fn with_files(mut self, files: FilesServices) -> Self {
        self.services = self.services.with_files(files);
        self
    }

    pub fn with_catalog(mut self, catalog: CatalogServices) -> Self {
        self.services = self.services.with_catalog(catalog);
        self
    }

    pub fn with_block(mut self, block: BlockServices) -> Self {
        self.services = self.services.with_block(block);
        self
    }

    pub fn with_block_admin(mut self, admin: BlockAdminPeer) -> Self {
        self.services = self.services.with_block_admin(admin);
        self
    }

    pub fn with_quorum(mut self, quorum: Arc<dyn QuorumReplica>) -> Self {
        self.services = self.services.with_quorum(quorum);
        self
    }

    pub fn with_agent_admin(mut self, agent_admin: Arc<dyn AgentAdmin>) -> Self {
        self.services = self.services.with_agent_admin(agent_admin);
        self
    }

    pub fn with_table(mut self, table: TableServices) -> Self {
        self.services = self.services.with_table(table);
        self
    }

    pub fn with_control(mut self, control: Arc<crate::control::Handler>) -> Self {
        self.services = self.services.with_control(control);
        self
    }

    pub fn with_controller_api(mut self, controller_api: Arc<ControllerHandler>) -> Self {
        self.services = self.services.with_controller_api(controller_api);
        self
    }

    /// Merge a pre-built [`MultiplexRouter`] into the builder's extension registry.
    pub fn with_router(mut self, router: MultiplexRouter) -> Result<Self> {
        self.services = self.services.with_router(router)?;
        Ok(self)
    }

    /// Register a single custom [`ExtensionRoute`] into the builder's extension registry.
    pub fn with_route(mut self, route: ExtensionRoute) -> Result<Self> {
        self.services = self.services.with_route(route)?;
        Ok(self)
    }

    /// Register an [`RpcServiceExtension`] plugin into the builder's extension registry.
    pub fn with_extension<E: RpcServiceExtension + ?Sized>(
        mut self,
        extension: &E,
    ) -> Result<Self> {
        self.services = self.services.with_extension(extension)?;
        Ok(self)
    }

    pub fn build(self) -> MultiplexServices {
        self.services
    }
}

impl From<MultiplexServicesBuilder> for MultiplexServices {
    fn from(builder: MultiplexServicesBuilder) -> Self {
        builder.build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::ControllerHttpResponse;

    #[test]
    fn observations_require_the_exact_service_peer_and_route() -> Result<()> {
        use contracts::stack_rpc::{
            self, Lease, StackTarget,
            mutation::{EpochGuards, Evaluated, Kind, PublicationRequest},
            publication::SigningSession,
        };
        use pki::PeerRole::{Console, GatewayFunction};
        fn evaluation<C>(context: C) -> Result<Evaluated<C>> {
            Ok(Evaluated {
                context,
                session: SigningSession::verified("key")?,
                account: "root".into(),
                arn: "caller".into(),
                userid: "caller".into(),
                region: "east".into(),
                guards: EpochGuards::new(None, None, None, None, u64::MAX)?,
            })
        }
        let target = StackTarget::new("root", "shop", "main");
        let lease = Lease {
            token: "token".into(),
            holder: "plan".into(),
            expires_at_ms: u64::MAX,
        };
        let function: PublicationRequest = PublicationRequest::ObserveFunction(Box::new(
            evaluation(stack_rpc::function::Observe {
                target: target.clone(),
                lease: lease.clone(),
                name: "orders".into(),
                logical: "orders".into(),
            })?,
        ));
        let iam: PublicationRequest =
            PublicationRequest::ObserveIam(Box::new(evaluation(stack_rpc::iam::Observe {
                target,
                lease,
                name: "caller".into(),
                kind: Kind::IamRole,
            })?));
        let services = MultiplexServices::default();
        let path = crate::wire::table::PATH_PLATFORM_RPC;
        for (request, allowed, other) in [
            (function, GatewayFunction, Console),
            (iam, Console, GatewayFunction),
        ] {
            let bytes = stack_rpc::encode(&request)?;
            // Only the authorized route may reach the unconfigured owner.
            assert!(matches!(
                services.publication(Some(allowed), path, &bytes),
                Err(model::Error::FeatureNotActive)
            ));
            for (role, route) in [
                (None, path),
                (Some(other), path),
                (Some(allowed), crate::wire::table::PATH_OP),
            ] {
                assert!(matches!(
                    services.publication(role, route, &bytes),
                    Err(model::Error::Unauthorized)
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn multiplex_services_domain_planes_and_builder_invariants() {
        let empty = MultiplexServices::builder().build();
        assert!(empty.is_empty());
        assert!(empty.data.is_empty());
        assert!(empty.replication.is_empty());
        assert!(empty.control.is_empty());
        assert!(!empty.wants_keep_alive());

        let data = DataPlaneServices::default()
            .with_objects(ObjectServices::scoped())
            .with_files(FilesServices::new());
        assert!(!data.is_empty());
        assert!(data.wants_keep_alive());

        let ctrl_handler: Arc<ControllerHandler> =
            Arc::new(|_| Box::pin(async { ControllerHttpResponse::json(200, b"{}".to_vec()) }));
        let control = ControlPlaneServices::default().with_controller_api(ctrl_handler);
        assert!(!control.is_empty());
        assert!(control.wants_keep_alive());

        let built = MultiplexServices::builder()
            .data_plane(data)
            .control_plane(control)
            .build();
        assert!(!built.is_empty());
        assert!(built.replication.is_empty());
        assert!(built.data.objects.is_some());
        assert!(built.data.files.is_some());
        assert!(built.control.controller_api.is_some());
        assert!(built.wants_keep_alive());

        let control_only = MultiplexServices::builder()
            .with_control(Arc::new(|_| Ok(())))
            .build();
        assert!(!control_only.is_empty());
        assert!(!control_only.wants_keep_alive());
    }
}
