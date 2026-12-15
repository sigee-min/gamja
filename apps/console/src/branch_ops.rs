#![forbid(unsafe_code)]
//! Admin & tenant-scoped COW branch catalog service for `gamja-console`.
//!
//! Forwards all branch operations directly to `gamja-agent`'s live `pool::BranchStore`
//! over typed binary `:7000` `/v1/branch/call` RPCs, or fails closed
//! via [`UnavailableBranchBackend`] when no agent client is configured.

use crate::shared::controller_unavailable;
use contracts::{
    branch::{
        AsOfPoint, BranchFrameFormat, BranchId, BranchPort, BranchRef, BranchScope,
        CreateBranchReq, DeleteBranchReq, DiffBranchReq, DiffPage, MergeBranchReq, MergeReport,
    },
    branch_rpc::{BranchRpcReq, BranchRpcResp},
};
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc};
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

    fn inspect_orphan(
        &self,
        row: &contracts::branch::LegacyObservation,
    ) -> Result<Option<contracts::branch::OrphanHold>> {
        match self
            .client
            .call(&BranchRpcReq::InspectOrphan(row.clone()))?
        {
            BranchRpcResp::Orphan(None) => Ok(None),
            BranchRpcResp::Orphan(Some(proof)) if proof.observation == *row => {
                proof.validate()?;
                Ok(Some(*proof))
            }
            _ => Err(unexpected_rpc_reply("Orphan")),
        }
    }
    fn finalize_orphan(&self, hold: &contracts::branch::OrphanHold) -> Result<()> {
        hold.validate()?;
        match self
            .client
            .call(&BranchRpcReq::FinalizeOrphan(Box::new(hold.clone())))
            .or_else(|original| {
                self.client
                    .call(&BranchRpcReq::ConfirmRetirement(Box::new(hold.clone())))
                    .map_err(|_| original)
            })? {
            BranchRpcResp::Unit => Ok(()),
            _ => Err(unexpected_rpc_reply("orphan release")),
        }
    }

    fn unresolved_owners(&self) -> Result<contracts::branch_rpc::UnresolvedOwners> {
        match self.client.call(&BranchRpcReq::OwnerInventory)? {
            BranchRpcResp::Inventory(rows) => Ok(rows),
            _ => Err(unexpected_rpc_reply("Inventory")),
        }
    }

    fn branch_frame_format(&self) -> Result<BranchFrameFormat> {
        match self.client.call(&BranchRpcReq::GetFrameFormat)? {
            BranchRpcResp::FrameFormat(fmt) => Ok(fmt),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::FrameFormat")),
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

    fn branch_frame_format(&self) -> Result<BranchFrameFormat> {
        Err(controller_unavailable())
    }
}

#[cfg(test)]
struct InMemoryBranchState {
    next_gen: u64,
    branches: BTreeMap<String, BranchRef>,
    timestamps: BTreeMap<u64, u64>,
    frame_format: BranchFrameFormat,
}

/// Test-only in-memory branch catalog backend.
#[cfg(test)]
pub(crate) struct InMemoryBranchBackend {
    state: parking_lot::Mutex<InMemoryBranchState>,
}

#[cfg(test)]
impl InMemoryBranchBackend {
    #[cfg(feature = "user")]
    pub(crate) fn with_frame_format(frame_format: BranchFrameFormat) -> Self {
        let mut timestamps = BTreeMap::new();
        timestamps.insert(crate::shared::now_ms(), 1);
        Self {
            state: parking_lot::Mutex::new(InMemoryBranchState {
                next_gen: 1,
                branches: BTreeMap::new(),
                timestamps,
                frame_format,
            }),
        }
    }

    #[cfg(feature = "user")]
    pub(crate) fn latch_gjbr02(&self) {
        self.state.lock().frame_format = BranchFrameFormat::Gjbr02;
    }
}

#[cfg(test)]
impl Default for InMemoryBranchBackend {
    fn default() -> Self {
        let mut timestamps = BTreeMap::new();
        timestamps.insert(crate::shared::now_ms(), 1);
        Self {
            state: parking_lot::Mutex::new(InMemoryBranchState {
                next_gen: 1,
                branches: BTreeMap::new(),
                timestamps,
                frame_format: BranchFrameFormat::Gjbr02,
            }),
        }
    }
}

#[cfg(test)]
impl BranchPort for InMemoryBranchBackend {
    fn unresolved_owners(&self) -> Result<contracts::branch_rpc::UnresolvedOwners> {
        let frames = self
            .list_branches(None)?
            .into_iter()
            .filter(|b| b.owner.as_ref().is_some_and(|o| !o.is_qualified()))
            .map(|b| b.branch_id.as_str().to_owned())
            .collect();
        Ok(contracts::branch_rpc::UnresolvedOwners {
            frames,
            stacks: vec![],
        })
    }

    fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        req.validate()?;
        let mut guard = self.state.lock();
        if req.owner.is_some() && guard.frame_format == BranchFrameFormat::Gjbr01 {
            return Err(Error::FeatureNotActive);
        }
        if guard.branches.contains_key(req.branch_id.as_str()) {
            return Err(Error::Conflict(
                format!("branch '{}' already exists", req.branch_id).into(),
            ));
        }
        let parent_base = if let Some(parent) = &req.parent_branch
            && !parent.is_main()
        {
            let p = guard.branches.get(parent.as_str()).ok_or(Error::NotFound)?;
            if p.status != contracts::branch::BranchStatus::Active {
                return Err(Error::Conflict(
                    format!("parent branch '{}' is not active", parent).into(),
                ));
            }
            Some(p.base_generation)
        } else {
            None
        };
        let resolved_as_of = match req.as_of {
            Some(AsOfPoint::Generation(g)) if g > guard.next_gen => return Err(Error::NotFound),
            Some(AsOfPoint::Generation(g)) => Some(g),
            Some(AsOfPoint::TimestampMs(ts)) => Some(
                guard
                    .timestamps
                    .range(..=ts)
                    .next_back()
                    .map(|(_, g)| *g)
                    .ok_or(Error::NotFound)?,
            ),
            Some(AsOfPoint::Latest) | None => None,
        };
        let now = crate::shared::now_ms();
        let base_generation = resolved_as_of.or(parent_base).unwrap_or(guard.next_gen);
        guard.next_gen = guard.next_gen.saturating_add(1);
        let gen_now = guard.next_gen;
        guard
            .timestamps
            .entry(now)
            .and_modify(|cur| *cur = (*cur).max(gen_now))
            .or_insert(gen_now);
        let branch = BranchRef {
            branch_id: req.branch_id.clone(),
            parent_branch: req.parent_branch.clone(),
            scope: req.scope.clone(),
            base_generation,
            base_timestamp_ms: match req.as_of {
                Some(AsOfPoint::TimestampMs(ts)) => ts,
                _ => now,
            },
            created_at_ms: now,
            overlay_key_count: 0,
            status: contracts::branch::BranchStatus::Active,
            owner: req.owner.clone(),
        };
        guard
            .branches
            .insert(req.branch_id.as_str().to_owned(), branch.clone());
        Ok(branch)
    }

    fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        let guard = self.state.lock();
        if branch_id.is_main() {
            return Ok(BranchRef {
                branch_id: BranchId::main(),
                parent_branch: None,
                scope: BranchScope::Namespace("main".into()),
                base_generation: guard.next_gen,
                base_timestamp_ms: 0,
                created_at_ms: 0,
                overlay_key_count: 0,
                status: contracts::branch::BranchStatus::Active,
                owner: None,
            });
        }
        guard
            .branches
            .get(branch_id.as_str())
            .cloned()
            .ok_or(Error::NotFound)
    }

    fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        if let Some(s) = scope {
            s.validate()?;
        }
        let guard = self.state.lock();
        Ok(guard
            .branches
            .values()
            .filter(|b| scope.is_none_or(|wanted| &b.scope == wanted))
            .cloned()
            .collect())
    }

    fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        req.validate()?;
        let mut guard = self.state.lock();
        if !guard.branches.contains_key(req.branch_id.as_str()) {
            return Err(Error::NotFound);
        }
        for other in guard.branches.values() {
            if other.branch_id != req.branch_id
                && other.status == contracts::branch::BranchStatus::Active
                && other.parent_branch.as_ref() == Some(&req.branch_id)
            {
                return Err(Error::Conflict(
                    format!(
                        "cannot delete branch '{}' while child branch '{}' is active",
                        req.branch_id, other.branch_id
                    )
                    .into(),
                ));
            }
        }
        guard.branches.remove(req.branch_id.as_str());
        Ok(())
    }

    fn diff_branches(&self, req: &DiffBranchReq) -> Result<DiffPage> {
        req.validate()?;
        let _ = self.get_branch(&req.source_branch)?;
        let _ = self.get_branch(&req.target_branch)?;
        Ok(DiffPage::default())
    }

    fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        req.validate()?;
        let mut guard = self.state.lock();
        let src = guard
            .branches
            .get_mut(req.source_branch.as_str())
            .ok_or(Error::NotFound)?;
        if src.status != contracts::branch::BranchStatus::Active {
            return Err(Error::Conflict(
                format!("source branch '{}' is not active", req.source_branch).into(),
            ));
        }
        let applied = src.overlay_key_count;
        src.status = contracts::branch::BranchStatus::Merged;
        guard.next_gen = guard.next_gen.saturating_add(1);
        Ok(MergeReport {
            merge_id: req.merge_id.clone().unwrap_or_else(|| "test-merge".into()),
            source_branch: req.source_branch.clone(),
            target_branch: req.target_branch.clone(),
            strategy: req.strategy,
            applied,
            skipped: 0,
            conflicts: Vec::new(),
            committed_generation: Some(guard.next_gen),
            merged_at_ms: crate::shared::now_ms(),
        })
    }

    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        as_of.validate()?;
        let guard = self.state.lock();
        match as_of {
            AsOfPoint::Latest => Ok(guard.next_gen),
            AsOfPoint::Generation(g) if g > guard.next_gen => Err(Error::NotFound),
            AsOfPoint::Generation(g) => Ok(g),
            AsOfPoint::TimestampMs(ts) => guard
                .timestamps
                .range(..=ts)
                .next_back()
                .map(|(_, g)| *g)
                .ok_or(Error::NotFound),
        }
    }

    fn adopt_legacy_owner(
        &self,
        branch_id: &BranchId,
        owner: &contracts::branch::BranchOwner,
    ) -> Result<()> {
        let mut guard = self.state.lock();
        if guard.frame_format == BranchFrameFormat::Gjbr01 {
            return Err(Error::FeatureNotActive);
        }
        let branch = guard
            .branches
            .get_mut(branch_id.as_str())
            .ok_or(Error::NotFound)?;
        match &branch.owner {
            None => {
                branch.owner = Some(owner.clone());
                Ok(())
            }
            Some(existing) if existing == owner => Ok(()),
            Some(_) => Err(Error::Conflict(
                format!("branch '{branch_id}' already has a different owner").into(),
            )),
        }
    }

    fn branch_frame_format(&self) -> Result<BranchFrameFormat> {
        Ok(self.state.lock().frame_format)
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
        Self::with_backend(backend)
    }

    pub(crate) fn with_backend(backend: Arc<dyn BranchPort>) -> Self {
        Self { backend }
    }

    #[cfg(feature = "user")]
    pub(crate) fn inspect_orphan(
        &self,
        row: &contracts::branch::LegacyObservation,
    ) -> Result<Option<contracts::branch::OrphanHold>> {
        self.backend.inspect_orphan(row)
    }
    #[cfg(feature = "user")]
    pub(crate) fn finalize_orphan(&self, hold: &contracts::branch::OrphanHold) -> Result<()> {
        self.backend.finalize_orphan(hold)
    }
    pub fn unresolved_owners(&self) -> Result<contracts::branch_rpc::UnresolvedOwners> {
        self.backend.unresolved_owners()
    }

    pub fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        if let Some(s) = scope {
            s.validate()?;
        }
        self.backend.list_branches(scope)
    }

    #[cfg(feature = "user")]
    pub fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        self.backend.get_branch(branch_id)
    }

    pub fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        as_of.validate()?;
        self.backend.resolve_as_of(as_of)
    }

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

    #[cfg(feature = "user")]
    pub fn branch_frame_format(&self) -> Result<BranchFrameFormat> {
        self.backend.branch_frame_format()
    }
}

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
    use contracts::branch::{BranchDiffKind, BranchStatus, MergeStrategy};
    use http::StatusCode;
    use std::net::{Ipv4Addr, SocketAddr};
    use transport::{AgentEndpoint, AgentPool};

    #[test]
    fn branch_catalog_fails_closed_and_roundtrips_correctly() -> Result<()> {
        let dead = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        let pool = AgentPool::direct(
            AgentEndpoint::direct(dead),
            crate::test_mtls::get().pool_cfg(),
        )?;
        let failing = BranchCatalogService::new(pool.branch_client().ok());
        assert!(failing.list_branches(None).is_err());

        let svc = BranchCatalogService::with_backend(Arc::new(InMemoryBranchBackend::default()));
        let c1 = svc.create_branch(
            &serde_json::from_str(
                r#"{"branch_id":"exp/t1","scope":{"kind":"table","target":"orders"}}"#,
            )
            .unwrap(),
        )?;
        let c2 = svc.create_branch(
            &serde_json::from_str(
                r#"{"branch_id":"exp/t1-sub","parent_branch":"exp/t1","scope":{"kind":"table","target":"orders"},"as_of":{"kind":"generation","value":1}}"#,
            )
            .unwrap(),
        )?;
        let del = |s: &str| {
            svc.delete_branch(&DeleteBranchReq {
                branch_id: BranchId::parse(s).unwrap(),
            })
        };
        assert_eq!(c1.status, BranchStatus::Active);
        assert_eq!(c2.base_generation, 1);
        assert!(matches!(del("exp/t1"), Err(Error::Conflict(_))));
        assert_eq!(
            svc.list_branches(Some(&BranchScope::Table("orders".into())))?
                .len(),
            2
        );
        assert!(svc.resolve_as_of(AsOfPoint::TimestampMs(u64::MAX))? >= 2);
        assert!(matches!(
            svc.resolve_as_of(AsOfPoint::Generation(999)),
            Err(Error::NotFound)
        ));
        assert!(
            svc.diff_branches(
                &serde_json::from_str(
                    r#"{"source_branch":"exp/t1-sub","target_branch":"main","limit":64}"#
                )
                .unwrap()
            )?
            .entries
            .iter()
            .all(|e| matches!(
                e.change,
                BranchDiffKind::Added | BranchDiffKind::Modified | BranchDiffKind::Deleted
            ))
        );
        assert_eq!(
            svc.merge_branch(
                &serde_json::from_str(
                    r#"{"source_branch":"exp/t1-sub","target_branch":"main","strategy":"fail_on_conflict"}"#
                )
                .unwrap()
            )?
            .strategy,
            MergeStrategy::FailOnConflict
        );
        del("exp/t1-sub")?;
        del("exp/t1")?;
        assert!(svc.list_branches(None)?.is_empty());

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
