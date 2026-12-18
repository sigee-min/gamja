#![forbid(unsafe_code)]
//! Admin & tenant-scoped unified projection catalog service for `gamja-console`.
//!
//! Forwards all projection operations directly to `gamja-agent`'s live
//! `pool::projection::ProjectionStore` over typed binary `:7000` `/v1/projection/*` RPCs,
//! or fails closed when no agent client is configured.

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

pub struct ProjectionCatalogService {
    client: Option<ProjectionClient>,
}

impl ProjectionCatalogService {
    pub fn new(client: Option<ProjectionClient>) -> Self {
        Self { client }
    }

    fn client(&self) -> Result<&ProjectionClient> {
        self.client.as_ref().ok_or_else(controller_unavailable)
    }

    pub fn list_projections(&self, source_kind: Option<&str>) -> Result<Vec<ProjectionRef>> {
        let list = match self.client()?.call(&ProjectionRpcReq::List)? {
            ProjectionRpcResp::List(list) => list,
            _ => return Err(unexpected_rpc_reply("ProjectionRpcResp::List")),
        };
        Ok(list
            .into_iter()
            .filter(|p| source_kind.is_none_or(|kind| p.source.kind_str() == kind))
            .collect())
    }

    pub fn inspect(&self, id: &ProjectionId) -> Result<MountedProjection> {
        match self
            .client()?
            .call(&ProjectionRpcReq::Inspect(id.clone()))?
        {
            ProjectionRpcResp::Inspect(Some(p)) => Ok(*p),
            ProjectionRpcResp::Inspect(None) => Err(Error::NotFound),
            _ => Err(unexpected_rpc_reply("ProjectionRpcResp::Inspect")),
        }
    }

    pub fn origin(&self, id: &contracts::branch::BranchId) -> Result<Box<ProjectionOrigin>> {
        let client = self.client.as_ref().ok_or(Error::FeatureNotActive)?;
        match client.call(&ProjectionRpcReq::Origin(id.clone()))? {
            ProjectionRpcResp::Origin(Some(o)) if o.branch.branch_id == *id => Ok(o),
            _ => Err(unexpected_rpc_reply("ProjectionOrigin")),
        }
    }

    pub fn mount(
        &self,
        req: &CreateProjectionReq,
        proof: Option<Box<ProjectionOrigin>>,
    ) -> Result<ProjectionRef> {
        req.validate()?;
        let create = match proof {
            Some(proof) => ProjectionRpcReq::CreateOverlay(Box::new(req.clone()), proof),
            None => ProjectionRpcReq::Create(Box::new(req.clone())),
        };
        match self.client()?.call(&create)? {
            ProjectionRpcResp::Create(p) => Ok(p),
            _ => Err(unexpected_rpc_reply("ProjectionRpcResp::Create")),
        }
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
        match self
            .client()?
            .call(&ProjectionRpcReq::DeleteBound(req.clone(), incarnation))?
        {
            ProjectionRpcResp::Unit => Ok(()),
            _ => Err(unexpected_rpc_reply("ProjectionRpcResp::Unit")),
        }
    }

    #[cfg(any(test, feature = "admin"))]
    pub fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        self.delete_bound(req, self.inspect(&req.projection_id)?.incarnation)
    }
}
