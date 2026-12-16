#![forbid(unsafe_code)]
//! Admin & tenant-scoped COW branch catalog service for `gamja-console`.
//!
//! Forwards all branch operations directly to `gamja-agent`'s live `pool::BranchStore`
//! over typed binary `:7000` `/v1/branch/call` RPCs, or fails closed
//! via [`UnavailableBranchBackend`] when no agent client is configured.

use crate::shared::controller_unavailable;
use contracts::{
    branch::{
        AsOfPoint, BranchId, BranchPort, BranchRef, BranchScope, CreateBranchReq, DeleteBranchReq,
        DiffBranchReq, DiffPage, MergeBranchReq, MergeReport,
    },
    branch_rpc::{BranchRpcReq, BranchRpcResp},
};
use model::{Error, Result};
#[cfg(feature = "admin")]
use std::collections::BTreeMap;
use std::sync::Arc;
use transport::{BranchClient, unexpected_rpc_reply};

/// Typed `:7000` `/v1/branch/call` RPC backend forwarding to `gamja-agent`.
pub(crate) struct RpcBranchBackend {
    client: BranchClient,
}

impl RpcBranchBackend {
    pub(crate) fn new(client: BranchClient) -> Self {
        Self { client }
    }
}

impl BranchPort for RpcBranchBackend {
    fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        req.validate()?;
        match self.client.call(&BranchRpcReq::CreateBranch(req.clone()))? {
            BranchRpcResp::CreatedBranch(b) => Ok(b),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::CreatedBranch")),
        }
    }

    fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        match self
            .client
            .call(&BranchRpcReq::GetBranch(branch_id.clone()))?
        {
            BranchRpcResp::Branch(Some(b)) => Ok(b),
            BranchRpcResp::Branch(None) => Err(Error::NotFound),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::Branch")),
        }
    }

    fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        if let Some(s) = scope {
            s.validate()?;
        }
        match self.client.call(&BranchRpcReq::ListBranches {
            scope: scope.cloned(),
        })? {
            BranchRpcResp::Branches(list) => Ok(list),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::Branches")),
        }
    }

    fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        req.validate()?;
        match self.client.call(&BranchRpcReq::DeleteBranch(req.clone()))? {
            BranchRpcResp::Unit => Ok(()),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::Unit")),
        }
    }

    fn diff_branches(&self, req: &DiffBranchReq) -> Result<DiffPage> {
        req.validate()?;
        match self.client.call(&BranchRpcReq::DiffBranches(req.clone()))? {
            BranchRpcResp::Diff(page) => Ok(page),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::Diff")),
        }
    }

    fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        req.validate()?;
        match self.client.call(&BranchRpcReq::MergeBranch(req.clone()))? {
            BranchRpcResp::Merge(report) => Ok(report),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::Merge")),
        }
    }

    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        as_of.validate()?;
        match self.client.call(&BranchRpcReq::ResolveAsOf(as_of))? {
            BranchRpcResp::ResolvedGen(gen_num) => Ok(gen_num),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::ResolvedGen")),
        }
    }
}

/// Fail-closed branch catalog backend used when no agent RPC client is configured.
#[derive(Default)]
pub(crate) struct UnavailableBranchBackend;

impl BranchPort for UnavailableBranchBackend {
    fn create_branch(&self, _req: &CreateBranchReq) -> Result<BranchRef> {
        Err(controller_unavailable())
    }

    fn get_branch(&self, _branch_id: &BranchId) -> Result<BranchRef> {
        Err(controller_unavailable())
    }

    fn list_branches(&self, _scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        Err(controller_unavailable())
    }

    fn delete_branch(&self, _req: &DeleteBranchReq) -> Result<()> {
        Err(controller_unavailable())
    }

    fn diff_branches(&self, _req: &DiffBranchReq) -> Result<DiffPage> {
        Err(controller_unavailable())
    }

    fn merge_branch(&self, _req: &MergeBranchReq) -> Result<MergeReport> {
        Err(controller_unavailable())
    }

    fn resolve_as_of(&self, _as_of: AsOfPoint) -> Result<u64> {
        Err(controller_unavailable())
    }
}

#[derive(Clone)]
pub struct BranchCatalogService {
    backend: Arc<dyn BranchPort>,
}

impl BranchCatalogService {
    pub fn new(client: Option<BranchClient>) -> Self {
        let backend: Arc<dyn BranchPort> = match client {
            Some(c) => Arc::new(RpcBranchBackend::new(c)),
            None => Arc::new(UnavailableBranchBackend),
        };
        Self { backend }
    }

    #[cfg(test)]
    pub(crate) fn with_backend(backend: Arc<dyn BranchPort>) -> Self {
        Self { backend }
    }

    pub fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        if let Some(s) = scope {
            s.validate()?;
        }
        self.backend.list_branches(scope)
    }

    #[cfg(any(test, feature = "user"))]
    pub fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        self.backend.get_branch(branch_id)
    }

    pub fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        as_of.validate()?;
        self.backend.resolve_as_of(as_of)
    }
}

#[cfg(any(test, feature = "admin"))]
impl BranchCatalogService {
    pub fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        req.validate()?;
        self.backend.create_branch(req)
    }

    pub fn diff_branches(&self, req: &DiffBranchReq) -> Result<DiffPage> {
        req.validate()?;
        self.backend.diff_branches(req)
    }

    pub fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        req.validate()?;
        self.backend.merge_branch(req)
    }

    pub fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        req.validate()?;
        self.backend.delete_branch(req)
    }
}

#[cfg(feature = "admin")]
pub(crate) fn parse_scope_query(params: &BTreeMap<String, String>) -> Result<Option<BranchScope>> {
    let kind = params.get("kind").map(String::as_str).map(str::trim);
    let target = params.get("target").map(String::as_str).map(str::trim);
    match (kind, target) {
        (None, None) | (Some(""), _) | (_, Some("")) => Ok(None),
        (Some("bucket"), Some(t)) => {
            let s = BranchScope::Bucket(t.to_owned());
            s.validate()?;
            Ok(Some(s))
        }
        (Some("table"), Some(t)) => {
            let s = BranchScope::Table(t.to_owned());
            s.validate()?;
            Ok(Some(s))
        }
        (Some("volume"), Some(t)) => {
            let s = BranchScope::Volume(t.to_owned());
            s.validate()?;
            Ok(Some(s))
        }
        (Some("namespace"), Some(t)) => {
            let s = BranchScope::Namespace(t.to_owned());
            s.validate()?;
            Ok(Some(s))
        }
        _ => Err(Error::InvalidArgument(
            "branch scope requires both kind (bucket|table|volume|namespace) and target".into(),
        )),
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
    fn branch_catalog_fails_closed_without_agent() -> Result<()> {
        let dead = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        let pool = AgentPool::direct(
            AgentEndpoint::direct(dead),
            crate::test_mtls::get().pool_cfg(),
        )?;
        let failing = BranchCatalogService::new(pool.branch_client().ok());
        assert!(failing.list_branches(None).is_err());

        let unavail = BranchCatalogService::new(None);
        let is_503 = |e: Error| {
            ConsoleErrorMapper::to_response(&e).status() == StatusCode::SERVICE_UNAVAILABLE
        };
        let create_req: CreateBranchReq = serde_json::from_str(
            r#"{"branch_id":"exp/no-store","scope":{"kind":"table","target":"orders"}}"#,
        )
        .unwrap();
        assert!(is_503(unavail.list_branches(None).unwrap_err()));
        assert!(is_503(unavail.create_branch(&create_req).unwrap_err()));
        assert!(is_503(
            unavail
                .delete_branch(&DeleteBranchReq {
                    branch_id: BranchId::parse("exp/no-store")?,
                })
                .unwrap_err()
        ));
        assert!(is_503(
            unavail.resolve_as_of(AsOfPoint::Latest).unwrap_err()
        ));
        Ok(())
    }
}
