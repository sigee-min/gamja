//! Install a table fork on every base owner, retaining the directory until
//! all owners have checked that their local snapshots overlap.
use super::AgentBranchRpc;
use crate::table_runtime::{GsiPartitionRouter, GsiPartitionTarget, GsiPeer};
use contracts::{
    branch::{BranchRef, BranchScope, CreateBranchReq, DeleteBranchReq},
    table::{
        BranchTableRpcReqRef, BranchTableRpcResp, PartitionDirectorySnapshot, ReplicaGroupId,
        TableName, TableSchema,
        branch_rpc::{TableForkOp, TableForkRequest},
    },
};
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc};

struct Owners {
    router: Arc<dyn GsiPartitionRouter>,
    directory: PartitionDirectorySnapshot,
    schema: TableSchema,
    peers: BTreeMap<ReplicaGroupId, Arc<dyn GsiPeer>>,
}

impl Owners {
    fn send(&self, group: ReplicaGroupId, created_ms: u64, op: TableForkOp) -> Result<()> {
        let req = TableForkRequest {
            table: self.schema.id,
            schema: self.schema.incarnation_fingerprint(),
            epoch: self.directory.epoch,
            group,
            created_ms,
            op,
        };
        match self.peers[&group].branch_call(BranchTableRpcReqRef::Fork(&req))? {
            BranchTableRpcResp::Fork => Ok(()),
            BranchTableRpcResp::Err(e) => Err(e.into_model()),
            _ => Err(Error::corruption("unexpected table fork reply")),
        }
    }
    fn validate(&self) -> Result<()> {
        if self.router.current_directory(self.schema.id)? != self.directory {
            return Err(Error::conflict("placement changed during table fork"));
        }
        Ok(())
    }
}

impl AgentBranchRpc {
    fn owners(&self, table: &str) -> Result<Option<Owners>> {
        let Some(router) = self.table_router.partition_router() else {
            return Ok(None);
        };
        let Ok(name) = TableName::parse(table) else {
            return Ok(None);
        };
        let schema = match self.table_router.get_table_schema_by_name(&name) {
            Ok(schema) => schema,
            Err(Error::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        if schema.gsis.is_empty() || schema.is_platform_managed() {
            return Ok(None);
        }
        let directory = router.current_directory(schema.id)?;
        directory.validate()?;
        if directory.table_id != schema.id {
            return Err(Error::corruption("table fork directory mismatch"));
        }
        if directory.partitions.len() > 1 {
            router.refresh_leaders()?;
        }
        let mut peers = BTreeMap::new();
        for range in &directory.partitions {
            if let std::collections::btree_map::Entry::Vacant(entry) = peers.entry(range.group_id)
                && let GsiPartitionTarget::Remote { client, .. } = router.target_for_range(range)?
            {
                entry.insert(client);
            }
        }
        if peers.is_empty() {
            return Ok(None);
        }
        Ok(Some(Owners {
            router,
            directory,
            schema,
            peers,
        }))
    }

    pub(super) fn create_table_fork(
        &self,
        req: &CreateBranchReq,
        table: &str,
    ) -> Result<BranchRef> {
        let Some(owners) = self.owners(table)? else {
            return self.branch_router.create_branch(req);
        };
        let created = self.branch_router.create_branch(req)?;
        let stamp = created.created_at_ms;
        let mut installed = Vec::new();
        let mut publish = || -> Result<()> {
            for &group in owners.peers.keys() {
                owners.send(group, stamp, TableForkOp::Create(req.clone()))?;
                installed.push(group);
            }
            self.table_runtime_for(owners.schema.id)?
                .branch_store()
                .verify_table_fork(req, stamp)?;
            for &group in owners.peers.keys() {
                owners.send(group, stamp, TableForkOp::Verify(req.clone()))?;
            }
            owners.validate()
        };
        if let Err(error) = publish() {
            // Keep the catalog record available for cleanup if a peer's outcome
            // is unknown. Never remove another incarnation on a delayed release.
            let delete = DeleteBranchReq {
                branch_id: req.branch_id.clone(),
            };
            for group in installed {
                owners.send(group, stamp, TableForkOp::Release(delete.clone()))?;
            }
            if !matches!(error, Error::OutcomeUnknown(_)) {
                self.table_runtime_for(owners.schema.id)?
                    .branch_store()
                    .release_table_fork(&delete, table, stamp)?;
            }
            return Err(error);
        }
        Ok(created)
    }

    pub(super) fn release_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        if let Some(meta) = self.branch_router.get_branch(&req.branch_id)?
            && let BranchScope::Table(table) = &meta.scope
            && let Some(owners) = self.owners(table)?
        {
            for &group in owners.peers.keys() {
                owners.send(group, meta.created_at_ms, TableForkOp::Release(req.clone()))?;
            }
            owners.validate()?;
            return self
                .table_runtime_for(owners.schema.id)?
                .branch_store()
                .release_table_fork(req, table, meta.created_at_ms);
        }
        self.branch_router.delete_branch(req)
    }

    pub(super) fn owner_fork(&self, req: &TableForkRequest) -> Result<()> {
        let router = self
            .table_router
            .partition_router()
            .ok_or_else(|| Error::conflict("missing owner directory"))?;
        let dir = router.current_directory(req.table)?;
        dir.validate()?;
        let range = table::engine::projection::GsiOwner::Group(req.group).locate(&dir)?;
        let rt = self.table_runtime_for(req.table)?;
        let schema = rt.get_table_schema(req.table)?;
        if dir.table_id != req.table
            || dir.epoch != req.epoch
            || schema.incarnation_fingerprint() != req.schema
            || !matches!(router.target_for_range(range)?,GsiPartitionTarget::Local(id) if id==range.id)
        {
            return Err(Error::conflict("table fork owner changed"));
        }
        let store = rt.branch_store();
        match &req.op {
            TableForkOp::Create(create) => {
                if !matches!(&create.scope,BranchScope::Table(name) if *name==schema.name)
                    || self.branch_router.get_branch(&create.branch_id)?.is_some()
                {
                    return Err(Error::conflict("table fork identity conflict"));
                }
                store.create_table_fork(create, req.created_ms)?;
                Ok(())
            }
            TableForkOp::Verify(create) => store.verify_table_fork(create, req.created_ms),
            TableForkOp::Release(delete) => {
                match store.release_table_fork(delete, &schema.name, req.created_ms) {
                    Err(Error::NotFound) => Ok(()),
                    result => result,
                }
            }
        }
    }
}
