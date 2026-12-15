#![forbid(unsafe_code)]
//! Typed `:7000` `BranchRpcHandler` exposing shard-aware [`MicroStoreBranchRouter`],
//! `pool::block`, and `TableRuntime` branch operations over `/v1/branch/call` and `/v1/branch/table`.

mod table_fork;
use super::{MicroStoreBranchRouter, StackBranchService};
use crate::{
    runtime::microstore_routing::{MicroStoreBlockRouter, MicroStoreTableRouter},
    table_runtime::{AgentAutoRagRpc, AutoRagBranchReader, BranchGeneration, TableRuntime},
};
use contracts::{
    block::{BlockBranchCloneResp, VolumeId},
    branch::{AsOfPoint, BranchId, BranchRef, BranchScope, BranchStatus, CreateBranchReq},
    branch_rpc::{BranchRpcReq, BranchRpcResp, StackBranchRpcReq, StackBranchRpcResp},
    branch_stack::StackBranchPort,
    slab::SlabPort,
    table::{
        BranchRpcError, BranchTableRpcReq, BranchTableRpcResp, TableBranchContext, TableId,
        TableSchema,
    },
};
use model::{Error, Result};
use std::sync::Arc;
use transport::BranchRpcHandler;

/// Typed `:7000` handler routing COW branch lifecycle and table-branch RPCs across
/// all mounted [`MicroStoreShard`]s via [`MicroStoreBranchRouter`].
pub struct AgentBranchRpc {
    branch_router: Arc<MicroStoreBranchRouter>,
    slab: Arc<dyn SlabPort>,
    table_router: Arc<MicroStoreTableRouter>,
    auto_rag_rpc: Arc<AgentAutoRagRpc>,
    block_router: Option<Arc<MicroStoreBlockRouter>>,
    stack_service: Arc<StackBranchService>,
}

impl AgentBranchRpc {
    pub fn new(
        branch_router: Arc<MicroStoreBranchRouter>,
        slab: Arc<dyn SlabPort>,
        table_router: Arc<MicroStoreTableRouter>,
        auto_rag_rpc: Arc<AgentAutoRagRpc>,
        block_router: Option<Arc<MicroStoreBlockRouter>>,
        stack_service: Arc<StackBranchService>,
    ) -> Self {
        Self {
            branch_router,
            slab,
            table_router,
            auto_rag_rpc,
            block_router,
            stack_service,
        }
    }

    fn table_runtime_for(&self, table_id: contracts::table::TableId) -> Result<Arc<TableRuntime>> {
        self.table_router.engine_for_table(table_id)
    }

    fn all_shards_healthy(&self) -> bool {
        self.branch_router
            .router()
            .shards()
            .iter()
            .all(|shard| !shard.is_fenced())
    }

    fn resolve_branch_fork(
        &self,
        ctx: &TableBranchContext,
    ) -> Result<Option<(u64, Option<BranchRef>)>> {
        let branch = ctx
            .branch_name
            .as_deref()
            .map(BranchId::parse)
            .transpose()?;
        if let Some(branch) = branch.filter(|id| !id.is_main()) {
            let branch_ref = self.branch_router.get_branch(&branch)?.ok_or_else(|| {
                if self.all_shards_healthy() {
                    Error::NotFound
                } else {
                    Error::ResourceExhausted(
                        format!("fork record for branch '{branch}' unavailable").into(),
                    )
                }
            })?;
            if branch_ref.status == BranchStatus::Deleted {
                return Err(Error::NotFound);
            }
            return Ok(Some((branch_ref.base_timestamp_ms, Some(branch_ref))));
        }
        Ok(ctx.as_of_ms.map(|timestamp| (timestamp, None)))
    }

    fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        req.validate()?;
        if let BranchScope::Table(table) = &req.scope {
            let as_of = match req.as_of {
                Some(AsOfPoint::TimestampMs(timestamp)) => Some(timestamp),
                _ => None,
            };
            return self
                .auto_rag_rpc
                .authority_engine()?
                .auto_rag()
                .with_generation_fork(table, as_of, |owner| match owner {
                    Some(id) => self.branch_router.create_generation_branch(req, id),
                    None => self.create_table_fork(req, table),
                });
        }
        self.branch_router.create_branch(req)
    }

    fn auto_index_generation(
        &self,
        ctx: &TableBranchContext,
        name: Option<&str>,
        id: Option<TableId>,
    ) -> Result<Option<BranchGeneration>> {
        let Some((fork_as_of, branch)) = self.resolve_branch_fork(ctx)? else {
            return Ok(None);
        };
        self.auto_rag_rpc
            .authority_engine()?
            .auto_rag()
            .branch_generation(
                name,
                id,
                fork_as_of,
                branch
                    .as_ref()
                    .map(|branch| (branch, self as &dyn AutoRagBranchReader)),
            )
    }

    // Schema pinning at the gateway means execution can also arrive with a cached TableId.
    fn branch_read_target<T>(
        &self,
        ctx: &TableBranchContext,
        id: TableId,
        execute: impl FnOnce(&TableRuntime, TableId, &TableBranchContext) -> Result<T>,
    ) -> Result<T> {
        let binding = self.auto_index_generation(ctx, None, Some(id))?;
        let table_id = binding.as_ref().map_or(id, |binding| binding.id);
        let runtime = self.table_runtime_for(table_id)?;
        execute(&runtime, table_id, ctx).map_err(|error| {
            if let Some(binding) = &binding
                && matches!(error, Error::NotFound)
                && matches!(runtime.get_table_schema(table_id), Err(Error::NotFound))
            {
                return binding.map_schema_error(error);
            }
            error
        })
    }

    fn describe_auto_index_generation(
        &self,
        ctx: &TableBranchContext,
        table: &str,
    ) -> Result<Option<TableSchema>> {
        let Some(binding) = self.auto_index_generation(ctx, Some(table), None)? else {
            return Ok(None);
        };
        if ctx
            .branch_name
            .as_deref()
            .is_some_and(|name| name != "main")
        {
            let name = contracts::table::TableName::parse(table)?;
            let owner = self
                .branch_router
                .router()
                .shard_for_key_healthy(&binding.id.0.to_be_bytes())?;
            let selector = contracts::branch::BranchSelector {
                branch_name: ctx.branch_name.clone(),
                as_of_ms: None,
            };
            let schema = self
                .table_router
                .get_table_schema_on_shard(&owner, &name, &selector)
                .map_err(|err| binding.map_schema_error(err))?;
            if schema.id != binding.id {
                return Err(Error::conflict(
                    "fork snapshot has a different generation binding",
                ));
            }
            return Ok(Some(schema));
        }
        self.table_router
            .get_table_schema(binding.id)
            .map(Some)
            .map_err(|err| binding.map_schema_error(err))
    }

    fn shard_for_volume(&self, volume: VolumeId) -> Result<Arc<pool::MicroStoreShard>> {
        match &self.block_router {
            Some(router) => router.shard_for_volume(volume),
            None => self.branch_router.router().shard_for_key_healthy(&volume.0),
        }
    }
}

impl AutoRagBranchReader for AgentBranchRpc {
    fn pinned_table(&self, branch: &BranchId, table: &str) -> Result<TableId> {
        let ctx = TableBranchContext {
            branch_name: Some(branch.as_str().to_owned()),
            as_of_ms: None,
        };
        self.branch_router
            .resolve_table_schema(&ctx, table)
            .map(|schema| schema.id)
    }

    fn list_branches(&self) -> Result<Vec<BranchRef>> {
        if self.all_shards_healthy() {
            let branches = self.branch_router.list_branches(None)?;
            if self.all_shards_healthy() {
                return Ok(branches);
            }
        }
        Err(Error::backend_message(
            "cannot read branches from every shard",
        ))
    }
}

impl BranchRpcHandler for AgentBranchRpc {
    fn handle_branch(&self, req: BranchRpcReq) -> Result<BranchRpcResp> {
        match req {
            BranchRpcReq::ListBranches { scope } => Ok(BranchRpcResp::Branches(
                self.branch_router.list_branches(scope.as_ref())?,
            )),
            BranchRpcReq::GetBranch(branch_id) => Ok(BranchRpcResp::Branch(
                self.branch_router.get_branch(&branch_id)?,
            )),
            BranchRpcReq::ResolveAsOf(as_of) => Ok(BranchRpcResp::ResolvedGen(
                self.branch_router.resolve_as_of(as_of)?,
            )),
            BranchRpcReq::CreateBranch(req) => {
                Ok(BranchRpcResp::CreatedBranch(self.create_branch(&req)?))
            }
            BranchRpcReq::DiffBranches(req) => {
                Ok(BranchRpcResp::Diff(self.branch_router.diff_branches(&req)?))
            }
            BranchRpcReq::MergeBranch(req) => {
                Ok(BranchRpcResp::Merge(self.branch_router.merge_branch(&req)?))
            }
            BranchRpcReq::DeleteBranch(req) => {
                self.release_branch(&req)?;
                Ok(BranchRpcResp::Unit)
            }
            // No creation-time evidence exists for the former adoption request.
            BranchRpcReq::AdoptLegacyOwner { .. } => Err(Error::Unauthorized),
            BranchRpcReq::InspectOrphan(observation) => Ok(BranchRpcResp::Orphan(
                self.table_router.inspect_orphan(observation)?.map(Box::new),
            )),
            BranchRpcReq::ConfirmRetirement(hold) => {
                use contracts::table::decision::{BranchDecision, BranchReservationPort};
                hold.validate()?;
                let retired = hold.reservation.retirement_digest()?;
                let current = self
                    .table_router
                    .branch_decision(BranchDecision::Read(hold.reservation.branch))?;
                if !current.is_some_and(|r| r.retirement == Some(retired)) {
                    return Err(Error::conflict("unconfirmed orphan release"));
                }
                Ok(BranchRpcResp::Unit)
            }
            BranchRpcReq::FinalizeOrphan(hold) => {
                self.table_router.finalize_orphan(&hold)?;
                Ok(BranchRpcResp::Unit)
            }
            BranchRpcReq::OwnerInventory => {
                let (coverage, local) = self.table_router.owner_coverage()?;
                let mut frames = Vec::new();
                for shard in self.branch_router.router().shards().iter() {
                    shard.check_healthy()?;
                    frames.extend(shard.branch_store().unresolved_owners()?);
                }
                let stacks = self.stack_service.unresolved_stack_owners()?;
                if !self.all_shards_healthy()
                    || self.table_router.owner_coverage()? != (coverage.clone(), local)
                {
                    return Err(Error::conflict("branch inventory changed"));
                }
                Ok(BranchRpcResp::InventoryPart {
                    coverage,
                    local,
                    unresolved: contracts::branch_rpc::UnresolvedOwners { frames, stacks },
                })
            }
            BranchRpcReq::GetFrameFormat => Ok(BranchRpcResp::FrameFormat(
                self.branch_router.branch_frame_format(),
            )),
            BranchRpcReq::ListBlockVolumes => {
                let vols = match &self.block_router {
                    Some(router) => router.list_volumes(None, 1024)?,
                    None => {
                        let mut out = Vec::new();
                        for shard in self.branch_router.router().healthy_shards() {
                            out.extend(shard.list_block_volumes(None, 1024)?);
                        }
                        out.sort_unstable_by(|a, b| {
                            a.volume_id
                                .cmp(&b.volume_id)
                                .then_with(|| a.shard.0.cmp(&b.shard.0))
                        });
                        out.truncate(1024);
                        out
                    }
                };
                Ok(BranchRpcResp::BlockVolumes(vols))
            }
            BranchRpcReq::GetBlockVolume(vol_id) => {
                let vol = match &self.block_router {
                    Some(router) => router.get_volume(None, vol_id)?,
                    None => {
                        let shard = self.shard_for_volume(vol_id)?;
                        shard.get_block_volume(None, vol_id)?
                    }
                };
                Ok(BranchRpcResp::BlockVolume(vol))
            }
            BranchRpcReq::CreateBlockSnapshot(req) => {
                req.source_volume.validate()?;
                let branch_name = req
                    .branch_name
                    .as_deref()
                    .ok_or_else(|| Error::InvalidArgument("missing snapshot branch_name".into()))?;
                let branch_id = BranchId::parse(branch_name)?;
                let as_of = req.as_of_ms.map(AsOfPoint::TimestampMs);
                let shard = self.shard_for_volume(req.source_volume)?;
                let cloned = pool::block::BlockBranchVolume::clone_routed(
                    shard.branch_store(),
                    req.shard,
                    req.source_volume,
                    branch_id,
                    as_of,
                    Arc::clone(&self.slab),
                    Some(self.table_router.clone()),
                )?;
                Ok(BranchRpcResp::BlockSnapshot(BlockBranchCloneResp {
                    branch_id: cloned.branch_id().as_str().to_owned(),
                    base_generation: cloned.base_generation(),
                    bytes: cloned.bytes(),
                    branch_name: req.branch_name,
                    as_of_ms: req.as_of_ms,
                }))
            }
            BranchRpcReq::RestoreBlockSnapshot(req) => {
                let volume = VolumeId::from_hex(&req.volume_id)?;
                let branch_id = BranchId::parse(&req.branch_id)?;
                let shard = self.shard_for_volume(volume)?;
                let resp = shard.restore_volume_cow_branch(req.shard, volume, &branch_id)?;
                Ok(BranchRpcResp::BlockRestore(resp))
            }
        }
    }

    fn handle_table_branch(&self, req: BranchTableRpcReq) -> Result<BranchTableRpcResp> {
        Ok(match req {
            BranchTableRpcReq::Fork(req) => match self.owner_fork(&req) {
                Ok(()) => BranchTableRpcResp::Fork,
                Err(error) => BranchTableRpcResp::Err(BranchRpcError::from_model(&error)),
            },
            BranchTableRpcReq::Gsi(req) => match self
                .table_runtime_for(req.table)
                .and_then(|rt| rt.branch_gsi_owner(&req))
            {
                Ok(reply) => BranchTableRpcResp::Gsi(reply),
                Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
            },
            BranchTableRpcReq::PutItem { req, ctx } => {
                match self
                    .table_runtime_for(req.table_id)
                    .and_then(|rt| rt.put_item_branch(&req, Some(&ctx)))
                {
                    Ok(r) => BranchTableRpcResp::PutItem(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::GetItem { mut req, ctx } => {
                match self.branch_read_target(&ctx, req.table_id, |rt, table_id, target_ctx| {
                    req.table_id = table_id;
                    rt.get_item_branch(&req, Some(target_ctx))
                }) {
                    Ok(r) => BranchTableRpcResp::GetItem(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::UpdateItem { req, ctx } => {
                match self
                    .table_runtime_for(req.table_id)
                    .and_then(|rt| rt.update_item_branch(&req, Some(&ctx)))
                {
                    Ok(r) => BranchTableRpcResp::UpdateItem(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::DeleteItem { req, ctx } => {
                match self
                    .table_runtime_for(req.table_id)
                    .and_then(|rt| rt.delete_item_branch(&req, Some(&ctx)))
                {
                    Ok(r) => BranchTableRpcResp::DeleteItem(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::Query { mut req, ctx } => {
                match self.branch_read_target(&ctx, req.table_id, |rt, table_id, target_ctx| {
                    req.table_id = table_id;
                    rt.query_branch(&req, Some(target_ctx))
                }) {
                    Ok(r) => BranchTableRpcResp::Query(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::Scan { mut req, ctx } => {
                match self.branch_read_target(&ctx, req.table_id, |rt, table_id, target_ctx| {
                    req.table_id = table_id;
                    rt.scan_branch(&req, Some(target_ctx))
                }) {
                    Ok(r) => BranchTableRpcResp::Scan(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::VectorQuery { mut req, ctx } => {
                match self.branch_read_target(&ctx, req.table_id, |rt, table_id, target_ctx| {
                    req.table_id = table_id;
                    rt.vector_query_branch(&req, Some(target_ctx))
                }) {
                    Ok(r) => BranchTableRpcResp::VectorQuery(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::HybridQuery { mut req, ctx } => {
                match self.branch_read_target(&ctx, req.table_id, |rt, table_id, target_ctx| {
                    req.table_id = table_id;
                    rt.hybrid_query_branch(&req, Some(target_ctx))
                }) {
                    Ok(r) => BranchTableRpcResp::HybridQuery(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::MultiVectorQuery { mut req, ctx } => {
                match self.branch_read_target(&ctx, req.table_id, |rt, table_id, target_ctx| {
                    req.table_id = table_id;
                    rt.multi_vector_query_branch(&req, Some(target_ctx))
                }) {
                    Ok(r) => BranchTableRpcResp::MultiVectorQuery(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::DescribeTable { ctx, table_name } => {
                match self.describe_auto_index_generation(&ctx, &table_name) {
                    Ok(Some(schema)) => BranchTableRpcResp::TableSchema(Box::new(schema)),
                    Ok(None) => self.branch_router.describe_table(&ctx, &table_name),
                    Err(err) => BranchTableRpcResp::Err(BranchRpcError::from_model(&err)),
                }
            }
        })
    }

    fn handle_stack_branch(&self, req: StackBranchRpcReq) -> Result<StackBranchRpcResp> {
        Ok(match req {
            StackBranchRpcReq::Preview(req) => {
                StackBranchRpcResp::Preview(self.stack_service.preview(req))
            }
            StackBranchRpcReq::Diff(req) => StackBranchRpcResp::Diff(self.stack_service.diff(req)),
            StackBranchRpcReq::Merge(req) => {
                StackBranchRpcResp::Stack(self.stack_service.merge(req))
            }
            StackBranchRpcReq::Promote(req) => {
                StackBranchRpcResp::Unit(self.stack_service.promote(req))
            }
            StackBranchRpcReq::CreateRestorePoint(req) => {
                StackBranchRpcResp::RestorePoint(self.stack_service.create_restore_point(req))
            }
            StackBranchRpcReq::ListRestorePoints(req) => {
                StackBranchRpcResp::RestorePoints(self.stack_service.list_restore_points(req))
            }
            StackBranchRpcReq::DeleteRestorePoint(req) => {
                StackBranchRpcResp::Unit(self.stack_service.delete_restore_point(req))
            }
            StackBranchRpcReq::ForkRestorePoint(req) => {
                StackBranchRpcResp::Stack(self.stack_service.fork_restore_point(req))
            }
            StackBranchRpcReq::Rollback(req) => {
                StackBranchRpcResp::Rollback(self.stack_service.rollback(req))
            }
            StackBranchRpcReq::Create { ctx, req } => {
                StackBranchRpcResp::Stack(self.stack_service.create(&ctx, req))
            }
            StackBranchRpcReq::Get { ctx, name } => {
                StackBranchRpcResp::Stack(self.stack_service.get(&ctx, &name))
            }
            StackBranchRpcReq::List { ctx, req } => {
                StackBranchRpcResp::Page(self.stack_service.list(&ctx, req))
            }
            StackBranchRpcReq::Delete { ctx, name } => {
                StackBranchRpcResp::Unit(self.stack_service.delete(&ctx, &name))
            }
        })
    }
}
