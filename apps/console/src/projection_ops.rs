#![forbid(unsafe_code)]
//! Admin & tenant-scoped unified projection catalog service for `gamja-console`.
//!
//! Forwards all projection operations directly to `gamja-agent`'s live
//! `pool::projection::ProjectionStore` over typed binary `:7000` `/v1/projection/*` RPCs,
//! or fails closed via [`UnavailableProjectionBackend`] when no agent client is configured.

use crate::shared::controller_unavailable;
use contracts::projection::ProjectionId;
use contracts::{
    projection::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectionMode,
        ProjectionRbacScope, ProjectionRef,
    },
    projection_rpc::{MountedProjection, ProjectionOrigin, ProjectionRpcReq, ProjectionRpcResp},
};
use model::{Error, Result};
use std::sync::Arc;
use transport::{ProjectionClient, unexpected_rpc_reply};

fn default_projection_rbac(default_owner: &str) -> ProjectionRbacScope {
    ProjectionRbacScope {
        owner_principal: default_owner.to_owned(),
        allowed_principals: Vec::new(),
        allow_read_roles: Vec::new(),
        allow_write_roles: Vec::new(),
        read_only_for_non_owners: true,
    }
}

/// Parses either a canonical [`CreateProjectionReq`] (`{"spec": MountProjectionSpec}`)
/// or a flat [`MountProjectionSpec`] payload (with optional `mode`/`rbac` defaults)
/// directly into `(CreateProjectionReq, explicit_rbac)`.
pub(crate) fn parse_create_projection_payload(
    body_bytes: &[u8],
    default_owner: &str,
) -> Result<(CreateProjectionReq, bool)> {
    let raw: serde_json::Value = serde_json::from_slice(body_bytes)
        .map_err(|_| Error::InvalidArgument("invalid projection create JSON payload".into()))?;
    let serde_json::Value::Object(mut map) = raw else {
        return Err(Error::InvalidArgument(
            "invalid projection create JSON payload".into(),
        ));
    };
    if map.contains_key("spec") {
        let req: CreateProjectionReq = serde_json::from_value(serde_json::Value::Object(map))
            .map_err(|_| Error::InvalidArgument("invalid projection create JSON payload".into()))?;
        req.validate()?;
        return Ok((req, true));
    }
    let explicit_rbac = matches!(map.get("rbac"), Some(v) if !v.is_null());
    if !explicit_rbac {
        map.insert(
            "rbac".to_owned(),
            serde_json::to_value(default_projection_rbac(default_owner)).map_err(Error::backend)?,
        );
    }
    if !map.contains_key("mode") {
        map.insert(
            "mode".to_owned(),
            serde_json::to_value(ProjectionMode::default()).map_err(Error::backend)?,
        );
    }
    let spec: MountProjectionSpec = serde_json::from_value(serde_json::Value::Object(map))
        .map_err(|_| Error::InvalidArgument("invalid projection create JSON payload".into()))?;
    let req = CreateProjectionReq::new(spec);
    req.validate()?;
    Ok((req, explicit_rbac))
}

/// Persistence port for [`ProjectionCatalogService`].
pub(crate) trait ProjectionBackend: Send + Sync {
    fn list_projections(&self) -> Result<Vec<ProjectionRef>>;
    fn origin(&self, _id: &contracts::branch::BranchId) -> Result<Box<ProjectionOrigin>> {
        Err(Error::FeatureNotActive)
    }
    fn inspect(&self, id: &ProjectionId) -> Result<MountedProjection>;
    fn create_projection(
        &self,
        req: &CreateProjectionReq,
        _proof: Option<Box<ProjectionOrigin>>,
    ) -> Result<ProjectionRef>;
    fn delete_projection(&self, req: &DeleteProjectionReq, _incarnation: u64) -> Result<()>;
}

/// Typed `:7000` `/v1/projection/*` RPC backend forwarding to `gamja-agent`.
pub(crate) struct RpcProjectionBackend {
    client: ProjectionClient,
}

impl RpcProjectionBackend {
    pub(crate) fn new(client: ProjectionClient) -> Self {
        Self { client }
    }
}

impl ProjectionBackend for RpcProjectionBackend {
    fn origin(&self, id: &contracts::branch::BranchId) -> Result<Box<ProjectionOrigin>> {
        match self.client.call(&ProjectionRpcReq::Origin(id.clone()))? {
            ProjectionRpcResp::Origin(Some(o)) if o.branch.branch_id == *id => Ok(o),
            _ => Err(unexpected_rpc_reply("ProjectionOrigin")),
        }
    }
    fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        match self.client.call(&ProjectionRpcReq::List)? {
            ProjectionRpcResp::List(list) => Ok(list),
            _ => Err(unexpected_rpc_reply("ProjectionRpcResp::List")),
        }
    }

    fn inspect(&self, id: &ProjectionId) -> Result<MountedProjection> {
        match self.client.call(&ProjectionRpcReq::Inspect(id.clone()))? {
            ProjectionRpcResp::Inspect(Some(p)) => Ok(*p),
            ProjectionRpcResp::Inspect(None) => Err(Error::NotFound),
            _ => Err(unexpected_rpc_reply("ProjectionRpcResp::Inspect")),
        }
    }

    fn create_projection(
        &self,
        req: &CreateProjectionReq,
        _proof: Option<Box<ProjectionOrigin>>,
    ) -> Result<ProjectionRef> {
        req.validate()?;
        let create = match _proof {
            Some(proof) => ProjectionRpcReq::CreateOverlay(Box::new(req.clone()), proof),
            None => ProjectionRpcReq::Create(Box::new(req.clone())),
        };
        match self.client.call(&create)? {
            ProjectionRpcResp::Create(p) => Ok(p),
            _ => Err(unexpected_rpc_reply("ProjectionRpcResp::Create")),
        }
    }

    fn delete_projection(&self, req: &DeleteProjectionReq, _incarnation: u64) -> Result<()> {
        req.validate()?;
        match self
            .client
            .call(&ProjectionRpcReq::DeleteBound(req.clone(), _incarnation))?
        {
            ProjectionRpcResp::Unit => Ok(()),
            _ => Err(unexpected_rpc_reply("ProjectionRpcResp::Unit")),
        }
    }
}

/// Fail-closed projection catalog backend used when no agent RPC client is configured.
#[derive(Default)]
pub(crate) struct UnavailableProjectionBackend;

impl ProjectionBackend for UnavailableProjectionBackend {
    fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        Err(controller_unavailable())
    }

    fn inspect(&self, _id: &ProjectionId) -> Result<MountedProjection> {
        Err(controller_unavailable())
    }

    fn create_projection(
        &self,
        _req: &CreateProjectionReq,
        _proof: Option<Box<ProjectionOrigin>>,
    ) -> Result<ProjectionRef> {
        Err(controller_unavailable())
    }

    fn delete_projection(&self, _req: &DeleteProjectionReq, _incarnation: u64) -> Result<()> {
        Err(controller_unavailable())
    }
}

pub struct ProjectionCatalogService {
    backend: Arc<dyn ProjectionBackend>,
}

impl ProjectionCatalogService {
    pub fn new(client: Option<ProjectionClient>) -> Self {
        let backend: Arc<dyn ProjectionBackend> = match client {
            Some(c) => Arc::new(RpcProjectionBackend::new(c)),
            None => Arc::new(UnavailableProjectionBackend),
        };
        Self { backend }
    }

    pub fn list_projections(&self, source_kind: Option<&str>) -> Result<Vec<ProjectionRef>> {
        let list = self.backend.list_projections()?;
        Ok(list
            .into_iter()
            .filter(|p| source_kind.is_none_or(|kind| p.source.kind_str() == kind))
            .collect())
    }

    pub fn inspect(&self, id: &ProjectionId) -> Result<MountedProjection> {
        self.backend.inspect(id)
    }

    pub fn origin(&self, id: &contracts::branch::BranchId) -> Result<Box<ProjectionOrigin>> {
        self.backend.origin(id)
    }

    pub fn mount(
        &self,
        req: &CreateProjectionReq,
        proof: Option<Box<ProjectionOrigin>>,
    ) -> Result<ProjectionRef> {
        req.validate()?;
        self.backend.create_projection(req, proof)
    }

    #[cfg(any(test, feature = "admin"))]
    pub fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        let proof = match &req.spec.mode {
            ProjectionMode::ReadOnly => None,
            ProjectionMode::CowBranchOverlay { branch_id } => Some(self.origin(branch_id)?),
        };
        self.mount(req, proof)
    }

    pub fn delete_bound(&self, req: &DeleteProjectionReq, incarnation: u64) -> Result<()> {
        req.validate()?;
        self.backend.delete_projection(req, incarnation)
    }

    #[cfg(any(test, feature = "admin"))]
    pub fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        self.delete_bound(req, self.inspect(&req.projection_id)?.incarnation)
    }
}

