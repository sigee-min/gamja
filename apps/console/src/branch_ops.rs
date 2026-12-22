#![forbid(unsafe_code)]
//! Admin & tenant-scoped COW branch catalog service for `gamja-console`.
//!
//! Forwards all branch operations directly to `gamja-agent`'s live `pool::BranchStore`
//! over typed binary `:7000` `/v1/branch/call` RPCs, or fails closed when no agent
//! client is configured.

use crate::shared::controller_unavailable;
#[cfg(any(test, feature = "user", feature = "admin"))]
use contracts::branch::BranchScope;
#[cfg(any(test, feature = "user"))]
use contracts::branch::{AsOfPoint, BranchId, BranchRef};
use contracts::branch_rpc::{BranchRpcReq, BranchRpcResp};
use model::{Error, Result};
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

    pub(crate) fn call(&self, req: &BranchRpcReq) -> Result<BranchRpcResp> {
        use {BranchRpcReq as Q, BranchRpcResp as R};
        let expected = match req {
            Q::ListBranches { scope } => {
                scope.as_ref().map_or(Ok(()), BranchScope::validate)?;
                "BranchRpcResp::Branches"
            }
            Q::GetBranch(_) => "BranchRpcResp::Branch",
            Q::ResolveAsOf(p) => {
                p.validate()?;
                "BranchRpcResp::ResolvedGen"
            }
            Q::CreateBranch(r) => {
                r.validate()?;
                "BranchRpcResp::CreatedBranch"
            }
            Q::DiffBranches(r) => {
                r.validate()?;
                "BranchRpcResp::Diff"
            }
            Q::MergeBranch(r) => {
                r.validate()?;
                "BranchRpcResp::Merge"
            }
            Q::DeleteBranch(r) => {
                r.validate()?;
                "BranchRpcResp::Unit"
            }
            _ => return Err(Error::InvalidArgument("unsupported branch RPC".into())),
        };
        let client = self.client.as_ref().ok_or_else(controller_unavailable)?;
        match (req, client.call(req)?) {
            (Q::ListBranches { .. }, r @ R::Branches(_))
            | (Q::GetBranch(_), r @ R::Branch(Some(_)))
            | (Q::ResolveAsOf(_), r @ R::ResolvedGen(_))
            | (Q::CreateBranch(_), r @ R::CreatedBranch(_))
            | (Q::DiffBranches(_), r @ R::Diff(_))
            | (Q::MergeBranch(_), r @ R::Merge(_))
            | (Q::DeleteBranch(_), r @ R::Unit) => Ok(r),
            (Q::GetBranch(_), R::Branch(None)) => Err(Error::NotFound),
            _ => Err(unexpected_rpc_reply(expected)),
        }
    }

    #[cfg(any(test, feature = "user"))]
    pub fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        let req = BranchRpcReq::ListBranches {
            scope: scope.cloned(),
        };
        match self.call(&req)? {
            BranchRpcResp::Branches(list) => Ok(list),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::Branches")),
        }
    }

    #[cfg(any(test, feature = "user"))]
    pub fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        match self.call(&BranchRpcReq::GetBranch(branch_id.clone()))? {
            BranchRpcResp::Branch(Some(b)) => Ok(b),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::Branch")),
        }
    }

    #[cfg(any(test, feature = "user"))]
    pub fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        match self.call(&BranchRpcReq::ResolveAsOf(as_of))? {
            BranchRpcResp::ResolvedGen(g) => Ok(g),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::ResolvedGen")),
        }
    }
}

#[cfg(feature = "admin")]
pub(crate) fn parse_scope_query(params: &BTreeMap<String, String>) -> Result<Option<BranchScope>> {
    let get = |k| params.get(k).map(|v| v.trim());
    Ok(Some(match (get("kind"), get("target")) {
        (None, None) | (Some(""), _) | (_, Some("")) => return Ok(None),
        (Some("bucket"), Some(t)) => BranchScope::Bucket(t.to_owned()),
        (Some("table"), Some(t)) => BranchScope::Table(t.to_owned()),
        (Some("volume"), Some(t)) => BranchScope::Volume(t.to_owned()),
        (Some("namespace"), Some(t)) => BranchScope::Namespace(t.to_owned()),
        _ => {
            return Err(Error::InvalidArgument(
                "branch scope requires both kind (bucket|table|volume|namespace) and target".into(),
            ));
        }
    }))
}
