#![forbid(unsafe_code)]
//! Admin & tenant-scoped COW branch catalog service for `gamja-console`.
//!
//! Forwards all branch operations directly to `gamja-agent`'s live `pool::BranchStore`
//! over typed binary `:7000` `/v1/branch/call` RPCs, or fails closed when no agent
//! client is configured.

use crate::shared::controller_unavailable;
#[cfg(any(test, feature = "user"))]
use contracts::branch::BranchId;
#[cfg(any(test, feature = "admin"))]
use contracts::branch::{
    CreateBranchReq, DeleteBranchReq, DiffBranchReq, DiffPage, MergeBranchReq, MergeReport,
};
use contracts::{
    branch::{AsOfPoint, BranchRef, BranchScope},
    branch_rpc::{BranchRpcReq, BranchRpcResp},
};
#[cfg(any(test, feature = "user", feature = "admin"))]
use model::Error;
use model::Result;
#[cfg(feature = "admin")]
use std::collections::BTreeMap;
use transport::{BranchClient, unexpected_rpc_reply};

#[derive(Clone)]
pub struct BranchCatalogService {
    client: Option<BranchClient>,
}

impl BranchCatalogService {
    pub fn new(client: Option<BranchClient>) -> Self {
        Self { client }
    }

    fn client(&self) -> Result<&BranchClient> {
        self.client.as_ref().ok_or_else(controller_unavailable)
    }

    pub fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        if let Some(s) = scope {
            s.validate()?;
        }
        match self.client()?.call(&BranchRpcReq::ListBranches {
            scope: scope.cloned(),
        })? {
            BranchRpcResp::Branches(list) => Ok(list),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::Branches")),
        }
    }

    #[cfg(any(test, feature = "user"))]
    pub fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        match self
            .client()?
            .call(&BranchRpcReq::GetBranch(branch_id.clone()))?
        {
            BranchRpcResp::Branch(Some(b)) => Ok(b),
            BranchRpcResp::Branch(None) => Err(Error::NotFound),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::Branch")),
        }
    }

    pub fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        as_of.validate()?;
        match self.client()?.call(&BranchRpcReq::ResolveAsOf(as_of))? {
            BranchRpcResp::ResolvedGen(gen_num) => Ok(gen_num),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::ResolvedGen")),
        }
    }
}

#[cfg(any(test, feature = "admin"))]
impl BranchCatalogService {
    pub fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        req.validate()?;
        match self
            .client()?
            .call(&BranchRpcReq::CreateBranch(req.clone()))?
        {
            BranchRpcResp::CreatedBranch(b) => Ok(b),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::CreatedBranch")),
        }
    }

    pub fn diff_branches(&self, req: &DiffBranchReq) -> Result<DiffPage> {
        req.validate()?;
        match self
            .client()?
            .call(&BranchRpcReq::DiffBranches(req.clone()))?
        {
            BranchRpcResp::Diff(page) => Ok(page),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::Diff")),
        }
    }

    pub fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        req.validate()?;
        match self
            .client()?
            .call(&BranchRpcReq::MergeBranch(req.clone()))?
        {
            BranchRpcResp::Merge(report) => Ok(report),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::Merge")),
        }
    }

    pub fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        req.validate()?;
        match self
            .client()?
            .call(&BranchRpcReq::DeleteBranch(req.clone()))?
        {
            BranchRpcResp::Unit => Ok(()),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::Unit")),
        }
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
