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

/// Test-only in-memory unified projection catalog backend.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct InMemoryProjectionBackend {
    pub(crate) branches: Option<crate::branch_ops::BranchCatalogService>,
    pub(crate) projections: parking_lot::Mutex<std::collections::BTreeMap<String, ProjectionRef>>,
}

#[cfg(test)]
impl ProjectionBackend for InMemoryProjectionBackend {
    fn origin(&self, id: &contracts::branch::BranchId) -> Result<Box<ProjectionOrigin>> {
        use contracts::{
            replication::{AuthorityTerm, ReplicaGroupId},
            table::decision::{BranchPlacement, DecisionAuthority},
        };
        let branch = self
            .branches
            .as_ref()
            .ok_or(Error::FeatureNotActive)?
            .get_branch(id)?;
        Ok(Box::new(ProjectionOrigin {
            branch,
            incarnation: 1,
            placement: BranchPlacement {
                participant: DecisionAuthority {
                    group: ReplicaGroupId([1; 16]),
                    term: AuthorityTerm(1),
                },
                shard: 0,
                epoch: 1,
                revision: 1,
            },
        }))
    }

    fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        Ok(self.projections.lock().values().cloned().collect())
    }

    fn inspect(&self, id: &ProjectionId) -> Result<MountedProjection> {
        self.projections
            .lock()
            .get(id.as_str())
            .cloned()
            .map(|projection| MountedProjection {
                projection,
                incarnation: 1,
            })
            .ok_or(Error::NotFound)
    }

    fn create_projection(
        &self,
        req: &CreateProjectionReq,
        _proof: Option<Box<ProjectionOrigin>>,
    ) -> Result<ProjectionRef> {
        req.validate()?;
        let mut guard = self.projections.lock();
        if guard.contains_key(req.spec.projection_id.as_str()) {
            return Err(Error::Conflict(
                format!("projection '{}' already exists", req.spec.projection_id).into(),
            ));
        }
        let mut dirs = std::collections::BTreeSet::new();
        let mut total_bytes = 0u64;
        for entry in &req.spec.entries {
            let segments = contracts::projection::normalize_relative_path(&entry.logical_path)?;
            let mut prefix = String::new();
            for seg in &segments[..segments.len().saturating_sub(1)] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(seg);
                dirs.insert(prefix.clone());
            }
            total_bytes =
                total_bytes
                    .checked_add(entry.size_bytes)
                    .ok_or(Error::InvalidArgument(
                        "projection total_bytes overflow".into(),
                    ))?;
        }
        let proj = ProjectionRef {
            projection_id: req.spec.projection_id.clone(),
            export_path: req.spec.export_path.clone(),
            source: req.spec.source.clone(),
            mode: req.spec.mode.clone(),
            rbac: req.spec.rbac.clone(),
            file_count: req.spec.entries.len() as u64,
            dir_count: 1u64.saturating_add(dirs.len() as u64),
            total_bytes,
            copied_bytes: 0,
            created_at_ms: crate::shared::now_ms(),
        };
        guard.insert(proj.projection_id.as_str().to_owned(), proj.clone());
        Ok(proj)
    }

    fn delete_projection(&self, req: &DeleteProjectionReq, _incarnation: u64) -> Result<()> {
        req.validate()?;
        self.projections
            .lock()
            .remove(req.projection_id.as_str())
            .map(|_| ())
            .ok_or(Error::NotFound)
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
        Self::with_backend(backend)
    }

    pub(crate) fn with_backend(backend: Arc<dyn ProjectionBackend>) -> Self {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::error_mapper::ConsoleErrorMapper;
    use http::StatusCode;
    use std::net::{Ipv4Addr, SocketAddr};
    use transport::{AgentEndpoint, AgentPool};

    #[test]
    fn projection_catalog_forwards_and_fails_closed() -> Result<()> {
        let dead = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        let pool = AgentPool::direct(
            AgentEndpoint::direct(dead),
            crate::test_mtls::get().pool_cfg(),
        )?;
        let failing = ProjectionCatalogService::new(pool.projection_client().ok());
        let id = ProjectionId::parse("proj-fail-1")?;
        let (create_req, _) = parse_create_projection_payload(
            br#"{"projection_id":"proj-fail-1","export_path":"/s3/fail","source":{"kind":"s3_bucket","bucket":"bucket-a","prefix":""}}"#,
            "alice",
        )?;
        assert!(failing.list_projections(None).is_err());
        assert!(failing.create_projection(&create_req).is_err());
        assert!(
            failing
                .delete_projection(&DeleteProjectionReq {
                    projection_id: id.clone(),
                })
                .is_err()
        );

        let svc =
            ProjectionCatalogService::with_backend(Arc::new(InMemoryProjectionBackend::default()));
        let created = svc.create_projection(&create_req)?;
        assert_eq!(created.copied_bytes, 0);
        assert_eq!(svc.list_projections(Some("s3_bucket"))?.len(), 1);
        assert_eq!(svc.inspect(&id)?.projection, created);
        svc.delete_projection(&DeleteProjectionReq {
            projection_id: id.clone(),
        })?;
        assert!(svc.list_projections(None)?.is_empty());

        let unavail = ProjectionCatalogService::new(None);
        let is_503 = |e: Error| {
            ConsoleErrorMapper::to_response(&e).status() == StatusCode::SERVICE_UNAVAILABLE
        };
        assert!(is_503(unavail.list_projections(None).unwrap_err()));
        assert!(is_503(unavail.create_projection(&create_req).unwrap_err()));
        assert!(is_503(
            unavail
                .delete_projection(&DeleteProjectionReq { projection_id: id })
                .unwrap_err()
        ));
        Ok(())
    }

    #[test]
    fn parse_create_projection_payload_accepts_flat_and_canonical_mount_specs() -> Result<()> {
        // Dashboard Web `CreateProjectionRequest` flat payload (explicit mode, omitted rbac).
        let (web_req, web_explicit) = parse_create_projection_payload(
            br#"{"projection_id":"proj-s3-lake","export_path":"/s3/lake","source":{"kind":"s3_bucket","bucket":"lake","prefix":"ml/"},"mode":{"kind":"read_only"}}"#,
            "alice",
        )?;
        assert!(!web_explicit);
        assert_eq!(web_req.spec.projection_id.as_str(), "proj-s3-lake");
        assert_eq!(web_req.spec.rbac.owner_principal, "alice");
        assert!(web_req.spec.rbac.read_only_for_non_owners);
        assert!(web_req.spec.mode.is_read_only());

        // Minimal flat payload omitting both mode and rbac defaults to ReadOnly + owner rbac.
        let (min_req, min_explicit) = parse_create_projection_payload(
            br#"{"projection_id":"proj-min","export_path":"/s3/min","source":{"kind":"s3_bucket","bucket":"min","prefix":""}}"#,
            "bob",
        )?;
        assert!(!min_explicit);
        assert!(min_req.spec.mode.is_read_only());
        assert_eq!(min_req.spec.rbac.owner_principal, "bob");

        // Flat payload with explicit rbac preserves explicit_rbac = true.
        let (rbac_req, rbac_explicit) = parse_create_projection_payload(
            br#"{"projection_id":"proj-rbac","export_path":"/s3/r","source":{"kind":"s3_bucket","bucket":"r","prefix":""},"rbac":{"owner_principal":"carol","allowed_principals":["dave"],"allow_read_roles":[],"allow_write_roles":[],"read_only_for_non_owners":true}}"#,
            "bob",
        )?;
        assert!(rbac_explicit);
        assert_eq!(rbac_req.spec.rbac.owner_principal, "carol");

        // Flat payload with `"rbac": null` falls back to default owner rbac with explicit_rbac = false.
        let (null_rbac_req, null_explicit) = parse_create_projection_payload(
            br#"{"projection_id":"proj-null-rbac","export_path":"/s3/n","source":{"kind":"s3_bucket","bucket":"n","prefix":""},"rbac":null}"#,
            "eve",
        )?;
        assert!(!null_explicit);
        assert_eq!(null_rbac_req.spec.rbac.owner_principal, "eve");

        // Canonical `CreateProjectionReq` wrapper round-trips cleanly.
        let canonical_bytes = serde_json::to_vec(&web_req).unwrap();
        let (canon_req, canon_explicit) = parse_create_projection_payload(&canonical_bytes, "zoe")?;
        assert!(canon_explicit);
        assert_eq!(canon_req, web_req);

        // Unknown fields must still be rejected by `MountProjectionSpec`'s `deny_unknown_fields`.
        assert!(
            parse_create_projection_payload(
                br#"{"projection_id":"proj-bad","export_path":"/s3/bad","source":{"kind":"s3_bucket","bucket":"b","prefix":""},"unexpected":1}"#,
                "alice",
            )
            .is_err()
        );
        // Non-object JSON must be rejected.
        assert!(parse_create_projection_payload(br#"[]"#, "alice").is_err());
        Ok(())
    }
}
