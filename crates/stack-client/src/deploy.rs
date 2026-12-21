//! Public-edge [`stack::deploy::BranchDeployClient`] implementation shared by the CLI and tests.

use crate::{DriverSet, StackRegistryClient};
use async_trait::async_trait;
use contracts::branch_stack::{
    BranchRequest, CreateStackReq, DeleteStackReq, StackBranchError, StackRef,
};
use flate2::{Compression, write::GzEncoder};
use http::StatusCode;
use stack::{
    deploy::BranchDeployClient,
    engine::{
        self, ApplyOptions, ApplyReport, DeploymentRecord, Digest, DriverRegistry, EngineError,
        JournalEntry, Lease, LeaseIntent, Plan, PlanOptions, ResourceGraph, StackStatePort,
        StackTarget, StateError, apply::BranchApplyContext, plan::BranchPlanContext,
    },
    spec::{self, ValidatedStack},
};
use std::{io::Write, sync::Arc};
use transport::{
    http_client::Bytes,
    public_client::{PublicApiError, PublicClient},
};

/// Client adapter implementing [`BranchDeployClient`] over the signed public edge.
#[derive(Clone)]
pub struct StackDeployClient {
    data: Arc<PublicClient>,
    registry: Arc<PublicClient>,
    branch: Arc<PublicClient>,
    drivers: DriverRegistry,
    takeover: bool,
    apply_options: ApplyOptions,
}

impl StackDeployClient {
    /// Routes data, registry, and stack-branch calls through one public edge origin.
    pub fn public(client: Arc<PublicClient>) -> Self {
        let drivers = DriverSet::standard(client.clone());
        Self {
            registry: client.clone(),
            branch: client.clone(),
            data: client,
            drivers,
            takeover: false,
            apply_options: ApplyOptions::default(),
        }
    }

    pub fn with_registry(mut self, registry: Arc<PublicClient>) -> Self {
        self.registry = registry;
        self
    }

    pub fn with_branch(mut self, branch: Arc<PublicClient>) -> Self {
        self.branch = branch;
        self
    }

    pub fn with_drivers(mut self, drivers: DriverRegistry) -> Self {
        self.drivers = drivers;
        self
    }

    pub fn with_takeover(mut self, takeover: bool) -> Self {
        self.takeover = takeover;
        self
    }

    pub fn with_apply_options(mut self, opts: ApplyOptions) -> Self {
        self.apply_options = opts;
        self
    }

    fn registry_client(
        &self,
        spec_toml_gz: Vec<u8>,
        manager: &str,
        destroy: bool,
    ) -> StackRegistryClient {
        StackRegistryClient::public(self.registry.clone(), spec_toml_gz).managed(
            manager.to_owned(),
            self.takeover,
            destroy,
        )
    }

    async fn branch_rpc(&self, req: BranchRequest, name: &str) -> Result<Bytes, StackBranchError> {
        let payload = serde_json::to_vec(&req)
            .map_err(|e| StackBranchError::Internal(format!("encode branch request: {e}")))?;
        let response = self
            .branch
            .branch_call(Bytes::from(payload))
            .await
            .map_err(|err| map_branch_api_error(err, name))?;
        if response.status == StatusCode::CONFLICT {
            if let Ok(typed) = serde_json::from_slice::<StackBranchError>(&response.body) {
                return Err(typed);
            }
            return Err(StackBranchError::StackExists(name.to_owned()));
        }
        Ok(response.body)
    }
}

fn map_branch_api_error(err: PublicApiError, name: &str) -> StackBranchError {
    match err {
        PublicApiError::Response {
            status: StatusCode::NOT_FOUND,
            ..
        } => StackBranchError::StackNotFound(name.to_owned()),
        PublicApiError::Response {
            status: StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED,
            ..
        } => StackBranchError::Unauthorized("AccessDenied".into()),
        PublicApiError::Response {
            status: StatusCode::CONFLICT,
            ..
        } => StackBranchError::StackExists(name.to_owned()),
        other => StackBranchError::Internal(other.to_string()),
    }
}

fn compress_spec(spec: Option<&ValidatedStack>) -> Result<Vec<u8>, EngineError> {
    let Some(spec) = spec else {
        return Ok(Vec::new());
    };
    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    gzip.write_all(spec::to_toml(spec.as_spec()).as_bytes())
        .map_err(|e| EngineError::Serialization(e.to_string()))?;
    gzip.finish()
        .map_err(|e| EngineError::Serialization(e.to_string()))
}

#[async_trait]
impl BranchDeployClient for StackDeployClient {
    fn endpoint(&self) -> &str {
        self.data.origin()
    }

    fn region(&self) -> &str {
        self.data.region()
    }

    async fn load_deployment(&self, target: &StackTarget) -> Result<DeploymentRecord, StateError> {
        let (_, record, _) = StackRegistryClient::public(self.registry.clone(), Vec::new())
            .get(target)
            .await?;
        Ok(record)
    }

    async fn acquire_deployment_lease(
        &self,
        target: &StackTarget,
        manager: &str,
        destroy: bool,
    ) -> Result<Lease, StateError> {
        self.registry_client(Vec::new(), manager, destroy)
            .acquire_lease(
                target,
                &self.apply_options.holder,
                LeaseIntent::Apply,
                self.apply_options.lease_ttl,
            )
            .await
    }

    async fn release_deployment_lease(
        &self,
        target: &StackTarget,
        lease: &Lease,
    ) -> Result<(), StateError> {
        StackRegistryClient::public(self.registry.clone(), Vec::new())
            .release_lease(target, lease)
            .await
    }

    async fn journal_deployment(
        &self,
        target: &StackTarget,
        lease: &Lease,
        entry: JournalEntry,
    ) -> Result<(), StateError> {
        StackRegistryClient::public(self.registry.clone(), Vec::new())
            .journal(target, lease, entry)
            .await
    }

    async fn get_stack_branch(&self, name: &str) -> Result<Option<StackRef>, StackBranchError> {
        match self
            .branch_rpc(BranchRequest::GetBranch(name.to_owned()), name)
            .await
        {
            Ok(body) => serde_json::from_slice(&body)
                .map(Some)
                .map_err(|e| StackBranchError::Internal(format!("decode branch response: {e}"))),
            Err(StackBranchError::StackNotFound(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    async fn create_stack_branch(&self, req: CreateStackReq) -> Result<StackRef, StackBranchError> {
        let name = req.name.clone();
        let body = self
            .branch_rpc(BranchRequest::CreateBranch(req), &name)
            .await?;
        serde_json::from_slice(&body)
            .map_err(|e| StackBranchError::Internal(format!("decode branch response: {e}")))
    }

    async fn delete_stack_branch(
        &self,
        name: &str,
        expected_stack_id: &str,
    ) -> Result<(), StackBranchError> {
        let body = self
            .branch_rpc(
                BranchRequest::DeleteBranch(DeleteStackReq::expected(name, expected_stack_id)),
                name,
            )
            .await?;
        serde_json::from_slice::<()>(&body)
            .map_err(|e| StackBranchError::Internal(format!("decode branch response: {e}")))
    }

    fn expected_plan_digest(&self) -> Option<&Digest> {
        self.apply_options.expected_plan_digest.as_ref()
    }

    async fn plan_target(
        &self,
        target: &StackTarget,
        graph: &ResourceGraph,
        manager: &str,
        destroy: bool,
    ) -> Result<Plan, EngineError> {
        self.plan_target_with_branch(target, graph, manager, destroy, None)
            .await
    }

    async fn plan_target_with_branch(
        &self,
        target: &StackTarget,
        graph: &ResourceGraph,
        manager: &str,
        destroy: bool,
        branch: Option<&BranchPlanContext>,
    ) -> Result<Plan, EngineError> {
        let state = self.registry_client(Vec::new(), manager, destroy);
        engine::plan::plan_with_branch(
            target,
            graph,
            &state,
            &self.drivers,
            &PlanOptions::default(),
            branch,
        )
        .await
    }

    async fn apply_target(
        &self,
        target: &StackTarget,
        graph: &ResourceGraph,
        spec: Option<&ValidatedStack>,
        manager: &str,
        destroy: bool,
    ) -> Result<ApplyReport, EngineError> {
        self.apply_target_with_branch(target, graph, spec, manager, destroy, None)
            .await
    }

    async fn apply_target_with_branch(
        &self,
        target: &StackTarget,
        graph: &ResourceGraph,
        spec: Option<&ValidatedStack>,
        manager: &str,
        destroy: bool,
        branch: Option<&BranchApplyContext>,
    ) -> Result<ApplyReport, EngineError> {
        let compressed = if destroy {
            let (_, _, stored) = StackRegistryClient::public(self.registry.clone(), Vec::new())
                .get(target)
                .await?;
            stored
        } else {
            compress_spec(spec)?
        };
        let state = self.registry_client(compressed, manager, destroy);
        Box::pin(engine::apply::apply_with_branch(
            target,
            graph,
            &state,
            &self.drivers,
            &self.apply_options,
            branch,
        ))
        .await
    }

    async fn delete_deployment(&self, target: &StackTarget) -> Result<(), StateError> {
        StackRegistryClient::public(self.registry.clone(), Vec::new())
            .delete(target)
            .await
    }
}
