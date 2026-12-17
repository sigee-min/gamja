#![forbid(unsafe_code)]
//! Shard-aware COW branch router ([`MicroStoreBranchRouter`]) routing every scoped branch
//! (`Bucket`, `Table`, `Volume`, `Namespace`) directly to its owning [`MicroStoreShard`]'s
//! replicated [`pool::branch::BranchStore`].

use super::Catalog;
use crate::runtime::microstore_routing::MicroStoreTableRouter;
use contracts::{
    ObjectService,
    block::VolumeId,
    branch::{
        AsOfPoint, BranchId, BranchPort, BranchRef, BranchScope, BranchSelector, CreateBranchReq,
        DeleteBranchReq, DiffBranchReq, DiffPage, MergeBranchReq, MergeReport, TableMergePort,
    },
    containers::{Directory, Kind as ContainerKind, RetireKind},
    table::{
        BranchRpcError, BranchTableRpcResp, TableBranchContext, TableId, TableName, TableSchema,
        decision::{
            BranchDecision, BranchPhase, BranchReservation, BranchReservationPort, BranchWriterPort,
        },
    },
};
use model::{DatasetId, Error, Result, cache::ShardedCache};
use pool::{
    MicroStoreRouter, MicroStoreShard,
    branch::{MergeApplierRegistry, S3MergeApplier, TableBranchDecoder, TableMergeApplier},
};
use std::{collections::BTreeMap, sync::Arc};

const BRANCH_SHARD_CACHE_CAP: usize = 4096;

fn build_merge_registry(
    table_router: &Arc<MicroStoreTableRouter>,
    objects: Arc<dyn ObjectService>,
) -> Arc<MergeApplierRegistry> {
    let table_port: Arc<dyn TableMergePort> = Arc::clone(table_router) as Arc<dyn TableMergePort>;
    let decoder: Arc<dyn TableBranchDecoder> = Arc::new(crate::table_runtime::BranchRows::Routed(
        Arc::clone(table_router),
    ));
    let s3_applier = S3MergeApplier::new(objects.clone());
    Arc::new(
        MergeApplierRegistry::new()
            .with_applier(Arc::new(TableMergeApplier::new(table_port)))
            .with_applier(Arc::new(s3_applier))
            .with_table_decoder(decoder)
            .with_s3_objects(objects),
    )
}

enum Operation<'a> {
    Diff(&'a DiffBranchReq),
    Merge(&'a MergeBranchReq),
    Delete(&'a DeleteBranchReq),
}

enum Destination {
    Database,
    Shard(Arc<MicroStoreShard>),
}

/// Single source of truth for routing COW branch catalog and overlay operations across
/// all mounted [`MicroStoreShard`]s so `base_generation` and `\x82br/` keys always match
/// the shard owning the underlying dataset, table, or block volume.
pub struct MicroStoreBranchRouter {
    router: Arc<MicroStoreRouter>,
    catalog: Arc<Catalog>,
    table_router: Arc<MicroStoreTableRouter>,
    merge_registry: Arc<MergeApplierRegistry>,
    branch_shards: ShardedCache<String, u32>,
    rdb: std::sync::OnceLock<Arc<rdb::RdbEngine>>,
}

impl MicroStoreBranchRouter {
    pub fn new(
        router: Arc<MicroStoreRouter>,
        catalog: Arc<Catalog>,
        table_router: Arc<MicroStoreTableRouter>,
    ) -> Self {
        let merge_registry = build_merge_registry(&table_router, Arc::clone(&catalog.objects));
        Self {
            router,
            catalog,
            table_router,
            merge_registry,
            rdb: Default::default(),
            branch_shards: ShardedCache::new(BRANCH_SHARD_CACHE_CAP),
        }
    }

    /// Override the S3 publication target with the live user ObjectService.
    pub fn with_s3_merge_pipeline(mut self, objects: Arc<dyn ObjectService>) -> Self {
        self.merge_registry = build_merge_registry(&self.table_router, objects);
        self
    }

    pub(crate) fn with_rdb(self, engine: Arc<rdb::RdbEngine>) -> Self {
        Self {
            rdb: std::sync::OnceLock::from(engine),
            ..self
        }
    }

    pub(super) fn database_port<'a>(
        &'a self,
        session: &'a contracts::rdb::RdbSessionContext,
    ) -> Result<rdb::storage::branch_io::RdbBranchAdapter<'a>> {
        let engine = self
            .rdb
            .get()
            .ok_or_else(|| Error::conflict("RDB engine unavailable"))?;
        Ok(rdb::storage::branch_io::RdbBranchAdapter::new(
            engine, session,
        ))
    }

    pub fn router(&self) -> &Arc<MicroStoreRouter> {
        &self.router
    }

    /// A missing binding is distinct from a failed route. Only ordinary
    /// scope routing may fall back to a literal ID or a scope hash.
    pub(super) fn bucket_placement(
        &self,
        name: &str,
    ) -> Result<Option<(DatasetId, Arc<MicroStoreShard>)>> {
        lookup_or_missing(self.catalog.bucket(name))?
            .map(|id| Ok((id, self.router.shard_for_dataset_healthy(id)?)))
            .transpose()
    }

    pub(super) fn table_placement(
        &self,
        name: &TableName,
    ) -> Result<Option<(TableId, Arc<MicroStoreShard>)>> {
        lookup_or_missing(self.table_router.get_table_schema_by_name(name))?
            .map(|schema| {
                Ok((
                    schema.id,
                    self.router
                        .shard_for_key_healthy(&schema.id.0.to_be_bytes())?,
                ))
            })
            .transpose()
    }

    /// Deterministically resolve the owning healthy [`MicroStoreShard`] for `scope`, matching
    /// `BranchObjectRouter`, `MicroStoreTableRouter`, and `MicroStoreBlockRouter` shard placement.
    pub fn shard_for_scope(&self, scope: &BranchScope) -> Result<Arc<MicroStoreShard>> {
        scope.validate()?;
        match scope {
            BranchScope::Bucket(name) => {
                if let Some((_, shard)) = self.bucket_placement(name)? {
                    return Ok(shard);
                }
                if let Some(ds) = parse_dataset_name(name) {
                    return self.router.shard_for_dataset_healthy(ds);
                }
            }
            BranchScope::Table(name) => {
                if let Ok(table_name) = TableName::parse(name)
                    && let Some((_, shard)) = self.table_placement(&table_name)?
                {
                    return Ok(shard);
                }
                if let Ok(raw_id) = name.parse::<u64>() {
                    return self.router.shard_for_key_healthy(&raw_id.to_be_bytes());
                }
            }
            BranchScope::Volume(name) => {
                if let Ok(vol_id) = VolumeId::from_hex(name) {
                    return self.router.shard_for_key_healthy(&vol_id.0);
                }
            }
            BranchScope::Database(_) => {
                return Err(Error::InvalidArgument(
                    "database branches require the RDB owner".into(),
                ));
            }
            BranchScope::Namespace(name) => {
                let shares = lookup_or_missing(self.catalog.containers(ContainerKind::Share))?;
                let dataset = shares
                    .and_then(|entries| entries.into_iter().find(|share| share.name == *name))
                    .map(|share| DatasetId(share.dataset));
                if let Some(ds) = dataset.or_else(|| parse_dataset_name(name)) {
                    return self.router.shard_for_dataset_healthy(ds);
                }
            }
        }
        let fallback_key = format!("{}:{}", scope.kind_str(), scope.target());
        self.router.shard_for_key_healthy(fallback_key.as_bytes())
    }

    /// Resolve the healthy [`MicroStoreShard`] that owns an existing `branch_id`.
    pub fn shard_for_branch(&self, branch_id: &BranchId) -> Result<Arc<MicroStoreShard>> {
        self.locate(branch_id)?
            .map(|(shard, _)| shard)
            .ok_or(Error::NotFound)
    }

    pub(super) fn check_table_branchable(&self, target: &str) -> Result<()> {
        let schema = if let Ok(table_name) = TableName::parse(target) {
            lookup_or_missing(self.table_router.get_table_schema_by_name(&table_name))?
        } else {
            None
        };
        let schema = match schema {
            Some(schema) => Some(schema),
            None => target
                .parse::<u64>()
                .ok()
                .map(TableId)
                .filter(|id| id.validate().is_ok())
                .map(|id| lookup_or_missing(self.table_router.get_table_schema(id)))
                .transpose()?
                .flatten(),
        };
        contracts::table::require_branchable_table_target(schema.as_ref(), target)
    }

    /// Pin a generation fork on the shard that owns the resolved table incarnation.
    pub(super) fn create_generation_branch(
        &self,
        req: &CreateBranchReq,
        table_id: contracts::table::TableId,
    ) -> Result<BranchRef> {
        if matches!(req.scope, BranchScope::Database(_)) {
            return self.database_port(&Default::default())?.create_branch(req);
        }
        self.table_router
            .get_table_schema(table_id)?
            .require_branchable()?;

        let owner = self
            .router
            .shard_for_key_healthy(&table_id.0.to_be_bytes())?;
        if let Some(parent) = req
            .parent_branch
            .as_ref()
            .filter(|parent| !parent.is_main())
            && self.shard_for_branch(parent)?.shard_id != owner.shard_id
        {
            return Err(Error::conflict(
                "fork generation and parent branch occupy different shards",
            ));
        }
        self.create_on_shard(req, &owner, None)
    }

    fn create_on_shard(
        &self,
        req: &CreateBranchReq,
        owner: &MicroStoreShard,
        dataset: Option<DatasetId>,
    ) -> Result<BranchRef> {
        self.install_local(req, owner, None, |store, hold| {
            let _admission = dataset.map(|id| self.catalog.enter(id)).transpose()?;
            store.create_routed_branch(req, dataset, hold, || {
                crate::runtime::rdb::branch_inventory(&self.router, store.store(), &req.branch_id)
            })
        })
    }

    pub(super) fn install_local(
        &self,
        req: &CreateBranchReq,
        owner: &MicroStoreShard,
        stack: Option<&str>,
        install: impl FnOnce(
            &pool::branch::BranchStore,
            Option<&BranchReservation>,
        ) -> Result<BranchRef>,
    ) -> Result<BranchRef> {
        let store = owner.branch_store();
        let port = self.table_router.as_ref();
        let prior = stack
            .map(|name| store.member_stamp(name, &req.branch_id))
            .transpose()?
            .flatten();
        let hold = if let Some(stamp) = prior.filter(|s| s.phase == BranchPhase::Creating) {
            let live = stamp.successor(BranchPhase::Live)?;
            let row = port
                .branch_decision(BranchDecision::Read(stamp.branch.clone()))?
                .ok_or(Error::NotFound)?;
            if (row != stamp && row != live)
                || stamp.placement.shard != owner.shard_id
                || stamp.branch != req.branch_id.as_str()
            {
                return Err(Error::conflict("stack member replaced"));
            }
            port.verify_origin_slot(&row)?;
            stamp
        } else {
            port.reserve_install(
                req,
                store.store().id(),
                stack.unwrap_or_default().as_bytes(),
            )?
        };
        let created = install(&store, Some(&hold))?;
        hold.successor(BranchPhase::Live)?
            .publish(port, Some(&hold))?;
        self.branch_shards
            .insert(created.branch_id.as_str().to_owned(), owner.shard_id);
        Ok(created)
    }

    pub fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        let mut by_id = BTreeMap::new();
        for shard in self.router.healthy_shards() {
            for branch in shard.branch_store().list_branches(scope)? {
                self.branch_shards
                    .insert(branch.branch_id.as_str().to_owned(), shard.shard_id);
                if by_id
                    .insert(branch.branch_id.as_str().to_owned(), branch)
                    .is_some()
                {
                    return Err(Error::conflict("duplicate local branch placement"));
                }
            }
        }
        Ok(by_id.into_values().collect())
    }

    pub fn get_branch(&self, branch_id: &BranchId) -> Result<Option<BranchRef>> {
        Ok(self.locate(branch_id)?.map(|(_, branch)| branch))
    }

    fn locate(&self, branch_id: &BranchId) -> Result<Option<(Arc<MicroStoreShard>, BranchRef)>> {
        let read = |shard: &MicroStoreShard| {
            let result = shard.branch_store().get_branch(branch_id);
            #[cfg(test)]
            let result = destination_tests::observe_lookup(result);
            result
        };
        let mut stale = None;
        if let Some(cached_id) = self.branch_shards.get(branch_id.as_str())
            && let Some(shard) = self.router.shard_by_id(cached_id)
            && !shard.is_fenced()
        {
            match read(&shard) {
                Ok(branch) => return Ok(Some((shard, branch))),
                Err(Error::NotFound) => {
                    self.branch_shards.remove(branch_id.as_str());
                    stale = Some(cached_id);
                }
                Err(err) => return Err(err),
            }
        }
        for shard in self.router.healthy_shards() {
            if stale == Some(shard.shard_id) {
                continue;
            }
            match read(&shard) {
                Ok(branch) => {
                    self.branch_shards
                        .insert(branch.branch_id.as_str().to_owned(), shard.shard_id);
                    return Ok(Some((shard, branch)));
                }
                Err(Error::NotFound) => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(None)
    }

    pub(super) fn describe_table(
        &self,
        ctx: &TableBranchContext,
        table_name: &str,
    ) -> BranchTableRpcResp {
        match self.resolve_table_schema(ctx, table_name) {
            Ok(schema) => BranchTableRpcResp::TableSchema(Box::new(schema)),
            Err(err) => BranchTableRpcResp::Err(BranchRpcError::from_model(&err)),
        }
    }

    pub(super) fn resolve_table_schema(
        &self,
        ctx: &TableBranchContext,
        table_name: &str,
    ) -> Result<TableSchema> {
        let name = TableName::parse(table_name)?;
        let mut selector = BranchSelector {
            branch_name: ctx.branch_name.clone(),
            as_of_ms: ctx.as_of_ms,
        };
        if let Some(branch_id) = selector.branch_id()?.filter(|id| !id.is_main()) {
            // A named branch always uses the catalog binding captured at its fork.
            // AsOfMs on the data operation selects which rows to read.
            selector.as_of_ms = None;
            let shard = self.shard_for_branch(&branch_id)?;
            let schema = self
                .table_router
                .get_table_schema_on_shard(&shard, &name, &selector)?;
            schema.require_branchable()?;
            return Ok(schema);
        }
        if selector.is_main_latest() {
            return Err(Error::InvalidArgument(
                "DescribeTable requires a branch or an as-of timestamp".into(),
            ));
        }
        for shard in self.router.healthy_shards() {
            if let Some(schema) = lookup_or_missing(
                self.table_router
                    .get_table_schema_on_shard(&shard, &name, &selector),
            )? {
                schema.require_branchable()?;
                return Ok(schema);
            }
        }
        Err(Error::NotFound)
    }

    pub fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        self.router
            .primary_shard()
            .branch_store()
            .resolve_as_of(as_of)
    }

    fn dataset_for_branch_create(&self, scope: &BranchScope) -> Result<Option<DatasetId>> {
        let (kind, name) = match scope {
            BranchScope::Bucket(name) => (ContainerKind::Bucket, name),
            BranchScope::Namespace(name) => (ContainerKind::Share, name),
            _ => return Ok(None),
        };
        let existing = if kind == ContainerKind::Bucket {
            lookup_or_missing(self.catalog.bucket(name))?
        } else {
            self.catalog
                .containers(kind)?
                .into_iter()
                .find(|share| share.name == *name)
                .map(|share| DatasetId(share.dataset))
        };
        if existing.is_none() {
            let key = super::active::container_key(kind, name);
            if let Some(raw) = self.catalog.records.load(&key)? {
                let record: super::active::ContainerRecord = super::active::decode(&raw)?;
                if !record.matches_identity(kind, name) {
                    return Err(Error::corruption("invalid branch container identity"));
                }
                record.phase.check_branch_create()?;
            }
        }
        let Some(dataset) = existing.or_else(|| parse_dataset_name(name)) else {
            return Ok(None);
        };
        for kind in RetireKind::ALL {
            if self
                .catalog
                .records
                .load(&kind.record_key(dataset.0))?
                .is_some()
            {
                return Err(Error::DatasetRetiring);
            }
        }
        Ok(Some(dataset))
    }

    pub fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        req.validate()?;
        if let BranchScope::Table(table) = &req.scope {
            self.check_table_branchable(table)?;
        }

        let dataset = self.dataset_for_branch_create(&req.scope)?;
        let target_shard = match req.parent_branch.as_ref() {
            Some(parent) if !parent.is_main() => self.shard_for_branch(parent)?,
            _ => self.shard_for_scope(&req.scope)?,
        };
        self.create_on_shard(req, &target_shard, dataset)
    }

    // Only diff can have a main source. Its target determines placement,
    // but only a named source can select the database owner.
    fn destination(&self, operation: Operation<'_>) -> Result<Destination> {
        let source = match operation {
            Operation::Diff(req) => {
                req.validate()?;
                if req.source_branch.is_main() {
                    return Ok(Destination::Shard(if req.target_branch.is_main() {
                        self.router.primary_shard()
                    } else {
                        self.shard_for_branch(&req.target_branch)?
                    }));
                }
                &req.source_branch
            }
            Operation::Merge(req) => {
                req.validate()?;
                &req.source_branch
            }
            Operation::Delete(req) => {
                req.validate()?;
                &req.branch_id
            }
        };
        let (shard, branch) = self.locate(source)?.ok_or(Error::NotFound)?;
        Ok(match branch.scope {
            BranchScope::Database(_) => Destination::Database,
            _ => Destination::Shard(shard),
        })
    }

    pub fn diff_branches(&self, req: &DiffBranchReq) -> Result<DiffPage> {
        self.diff_page(req, None)
    }

    pub(super) fn diff_page(
        &self,
        req: &DiffBranchReq,
        images: Option<&mut Vec<contracts::branch::DiffImages>>,
    ) -> Result<DiffPage> {
        let Destination::Shard(shard) = self.destination(Operation::Diff(req))? else {
            return self
                .database_port(&Default::default())?
                .diff_page(req, images);
        };
        shard
            .branch_store()
            .with_merge_registry(Arc::clone(&self.merge_registry))
            .diff_page(req, images)
    }

    pub fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        self.merge_pass(req, contracts::branch::MergePass::Apply, || Ok(()))
    }

    pub(super) fn merge_pass(
        &self,
        req: &MergeBranchReq,
        pass: contracts::branch::MergePass,
        check_lease: impl Fn() -> Result<()>,
    ) -> Result<MergeReport> {
        let Destination::Shard(shard) = self.destination(Operation::Merge(req))? else {
            return self
                .database_port(&Default::default())?
                .merge_pass(req, pass, check_lease);
        };
        let (report, _) = shard
            .branch_store()
            .with_merge_registry(Arc::clone(&self.merge_registry))
            .merge_branch_checked(
                req,
                contracts::branch::MAX_BRANCH_DIFF_LIMIT,
                pass,
                |merge_id| {
                    for other in self.router.shards().iter() {
                        if other.shard_id != shard.shard_id
                            && other.branch_store().has_merge_id(merge_id)?
                        {
                            return Err(Error::Conflict(
                                "merge_id is already bound on another shard".into(),
                            ));
                        }
                    }
                    Ok(())
                },
                check_lease,
            )?;
        Ok(report)
    }

    pub fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        let Destination::Shard(shard) = self.destination(Operation::Delete(req))? else {
            return self.database_port(&Default::default())?.delete_branch(req);
        };
        self.release_local(req, &shard, None, |store, hold| {
            store.delete_routed_branch(req, hold)
        })
    }

    pub(super) fn release_local(
        &self,
        req: &DeleteBranchReq,
        shard: &MicroStoreShard,
        stack: Option<&str>,
        remove: impl FnOnce(&pool::branch::BranchStore, Option<&BranchReservation>) -> Result<()>,
    ) -> Result<()> {
        let store = shard.branch_store();
        let stamp = match stack {
            Some(name) => store.member_stamp(name, &req.branch_id)?,
            None => store.store().snapshot()?.get_with(
                &BranchReservation::stamp_key(&req.branch_id),
                BranchReservation::decode,
            )?,
        };
        let port = self.table_router.as_ref();
        let hold = match stamp {
            Some(s) if s.branch != req.branch_id.as_str() || s.fork.is_some() => {
                return Err(Error::conflict("branch identity changed"));
            }
            Some(s) => match port.release_from_stamp(s, store.store().id())? {
                Some(hold) => Some(hold),
                None => return Ok(()),
            },
            None => None,
        };
        remove(&store, hold.as_ref())?;
        if let Some(deleting) = hold {
            deleting
                .successor(BranchPhase::Vacant)?
                .publish(port, Some(&deleting))?;
        }
        self.branch_shards.remove(req.branch_id.as_str());
        Ok(())
    }
}

fn lookup_or_missing<T>(lookup: Result<T>) -> Result<Option<T>> {
    match lookup {
        Ok(value) => Ok(Some(value)),
        Err(Error::NotFound) => Ok(None),
        Err(err) => Err(err),
    }
}

fn parse_dataset_name(name: &str) -> Option<DatasetId> {
    let rest = name.strip_prefix("dataset-")?;
    rest.parse::<u64>().ok().map(DatasetId)
}

#[cfg(test)]
pub(super) mod destination_tests;
