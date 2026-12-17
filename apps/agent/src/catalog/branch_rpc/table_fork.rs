//! Reconcile only the participants sealed before the first physical fork.
use super::AgentBranchRpc;
use crate::table_runtime::{GsiPartitionRouter, GsiPartitionTarget, GsiPeer};
use contracts::{
    branch::{BranchRef, BranchScope, CreateBranchReq, DeleteBranchReq},
    table::{
        BranchTableRpcReqRef, BranchTableRpcResp, ReplicaGroupId, TableName,
        branch_rpc::{TableForkOp, TableForkRequest},
        decision::{BranchPhase, BranchReservation, BranchWriterPort, TableForkBinding},
    },
};
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc};

struct Owners {
    local: ReplicaGroupId,
    peers: BTreeMap<ReplicaGroupId, Arc<dyn GsiPeer>>,
}

impl Owners {
    fn resolve(router: &dyn GsiPartitionRouter, binding: &TableForkBinding) -> Result<Self> {
        let groups = binding.owners()?;
        router.refresh_leaders()?;
        let mut peers = BTreeMap::new();
        let mut local = None;
        for range in &binding.directory.partitions {
            match router.target_for_range(range)? {
                GsiPartitionTarget::Local(id) if id == range.id => {
                    if local
                        .replace(range.group_id)
                        .is_some_and(|old| old != range.group_id)
                    {
                        return Err(Error::conflict("ambiguous table fork coordinator"));
                    }
                }
                GsiPartitionTarget::Remote {
                    partition_id,
                    client,
                } if partition_id == range.id => {
                    peers.entry(range.group_id).or_insert(client);
                }
                _ => return Err(Error::conflict("table fork partition changed")),
            }
        }
        let local = local.ok_or_else(|| Error::conflict("missing table fork coordinator"))?;
        if peers.contains_key(&local) || groups.len() != peers.len() + 1 {
            return Err(Error::conflict("inconsistent table fork owner set"));
        }
        Ok(Self { local, peers })
    }

    fn send(&self, req: &TableForkRequest) -> Result<()> {
        let peer = self
            .peers
            .get(&req.target.group)
            .ok_or_else(|| Error::conflict("unknown fork target"))?;
        match peer.branch_call(BranchTableRpcReqRef::Fork(req))? {
            BranchTableRpcResp::Fork => Ok(()),
            BranchTableRpcResp::Err(e) => Err(e.into_model()),
            _ => Err(Error::corruption("unexpected table fork reply")),
        }
    }
}

impl AgentBranchRpc {
    fn fork_binding(&self, table: &str) -> Result<Option<TableForkBinding>> {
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
        if directory.table_id != schema.id {
            return Err(Error::corruption("table fork directory mismatch"));
        }
        let binding = TableForkBinding {
            created_ms: model::time::now_ms(),
            schema: schema.incarnation_fingerprint(),
            directory,
        };
        Ok((binding.owners()?.len() > 1).then_some(binding))
    }

    pub(super) fn create_table_fork(
        &self,
        req: &CreateBranchReq,
        table: &str,
    ) -> Result<BranchRef> {
        self.branch_router.check_table_branchable(table)?;
        let Some(binding) = self.fork_binding(table)? else {
            return self.branch_router.create_branch(req);
        };
        let store = self
            .table_runtime_for(binding.directory.table_id)?
            .branch_store();
        let hold = self.table_router.reserve_bound_install(
            req,
            store.store().id(),
            &[],
            Some(&binding),
        )?;
        self.reconcile_fork(&hold, TableForkOp::Create(req.clone()))?;
        store.get_branch(&req.branch_id)
    }

    fn reconcile_fork(&self, hold: &BranchReservation, op: TableForkOp) -> Result<()> {
        let binding = hold
            .fork
            .as_deref()
            .ok_or_else(|| Error::conflict("missing table fork binding"))?;
        let router = self
            .table_router
            .partition_router()
            .ok_or(Error::FeatureNotActive)?;
        let owners = Owners::resolve(router.as_ref(), binding)?;
        if owners.local != hold.placement.participant.group {
            return Err(Error::conflict("wrong table fork coordinator"));
        }
        let cover = self.table_router.branch_cover()?;
        let local = |op| self.owner_fork(&cover.fork_request(hold, owners.local, op)?);
        let send = |op: TableForkOp| -> Result<()> {
            for &group in owners.peers.keys() {
                owners.send(&cover.fork_request(hold, group, op.clone())?)?;
            }
            Ok(())
        };
        // On any indeterminate outcome retain the original reservation. Replay
        // verifies an installed stamp rather than taking a different snapshot.
        let phase = match op {
            TableForkOp::Create(req) => {
                local(TableForkOp::Create(req.clone()))?;
                send(TableForkOp::Create(req.clone()))?;
                let found = self.table_router.discover_branch(hold, &cover)?;
                if found
                    .keys()
                    .copied()
                    .collect::<std::collections::BTreeSet<_>>()
                    != binding.owners()?
                    || found.get(&owners.local) != Some(&hold.placement.shard)
                {
                    return Err(Error::conflict("incomplete table fork"));
                }
                local(TableForkOp::Verify(req.clone()))?;
                send(TableForkOp::Verify(req))?;
                if router.current_directory(binding.directory.table_id)? != binding.directory {
                    return Err(Error::conflict("placement changed during table fork"));
                }
                BranchPhase::Live
            }
            TableForkOp::Release(req) => {
                send(TableForkOp::Release(req.clone()))?;
                local(TableForkOp::Release(req))?;
                if !self.table_router.discover_branch(hold, &cover)?.is_empty() {
                    return Err(Error::conflict("incomplete table fork release"));
                }
                BranchPhase::Vacant
            }
            TableForkOp::Verify(_) => return Err(Error::conflict("missing fork install")),
        };
        hold.successor(phase)?
            .publish(self.table_router.as_ref(), Some(hold))?;
        Ok(())
    }

    pub(super) fn release_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        if let Some(deleting) = self.fork_for_release(req)? {
            return self.reconcile_fork(&deleting, TableForkOp::Release(req.clone()));
        }
        self.branch_router.delete_branch(req)
    }

    pub(in crate::catalog) fn fork_for_release(
        &self,
        req: &DeleteBranchReq,
    ) -> Result<Option<BranchReservation>> {
        req.validate()?;
        let stamp_key = BranchReservation::stamp_key(&req.branch_id);
        let stamp = |shard: &pool::MicroStoreShard| -> Result<Option<BranchReservation>> {
            let row = shard
                .branch_store()
                .store()
                .snapshot()?
                .get_with(&stamp_key, BranchReservation::decode)?;
            if row
                .as_ref()
                .is_some_and(|r| r.branch != req.branch_id.as_str())
            {
                return Err(Error::conflict("table fork identity changed"));
            }
            Ok(row.filter(|r| r.fork.is_some()))
        };
        let Some(meta) = self.branch_router.get_branch(&req.branch_id)? else {
            // A tombstone is invisible to catalog lookup. Its stamp survives
            // even the coordinator's final physical cleanup. Only resume the
            // exact release still held in the decision domain.
            // Reuse on another shard can leave an older release stamp.
            // Revisions increase across incarnations and the decision must
            // still match the selected stamp exactly.
            let mut latest: Option<(BranchReservation, [u8; 16])> = None;
            for shard in self.branch_router.router().shards().iter() {
                shard.check_healthy()?;
                if let Some(row) = stamp(shard)?
                    && row.phase == BranchPhase::Deleting
                    && row.placement.shard == shard.shard_id
                    && latest
                        .as_ref()
                        .is_none_or(|(old, _)| old.revision < row.revision)
                {
                    latest = Some((row, shard.store_id()));
                }
            }
            return match latest {
                Some((row, store_id)) => self.table_router.release_from_stamp(row, store_id),
                None => Ok(None),
            };
        };
        if let BranchScope::Table(table) = &meta.scope {
            let shard = self.branch_router.shard_for_branch(&req.branch_id)?;
            if let Some(install) = stamp(&shard)? {
                return self
                    .table_router
                    .release_from_stamp(install, shard.store_id());
            }
            if self.fork_binding(table)?.is_some() {
                return Err(Error::conflict("unproven legacy fork membership"));
            }
        }
        Ok(None)
    }

    pub(super) fn owner_fork(&self, req: &TableForkRequest) -> Result<()> {
        let hold = &req.hold;
        hold.validate()?;
        let binding = hold
            .fork
            .as_deref()
            .ok_or_else(|| Error::conflict("missing fork binding"))?;
        let table = binding.directory.table_id;
        if !binding.owners()?.contains(&req.target.group) {
            return Err(Error::Unauthorized);
        }
        self.table_router.check_fork_target(req)?;
        let rt = self.table_runtime_for(table)?;
        let schema = rt.get_table_schema(table)?;
        if schema.incarnation_fingerprint() != binding.schema {
            return Err(Error::conflict("fork table replaced"));
        }
        let store = rt.branch_store();
        match (&req.op, hold.phase) {
            (TableForkOp::Create(create) | TableForkOp::Verify(create), BranchPhase::Creating) => {
                schema.require_branchable()?;
                if create.branch_id.as_str() != hold.branch
                    || !matches!(&create.scope,BranchScope::Table(name) if *name==schema.name)
                    || self
                        .table_router
                        .partition_router()
                        .ok_or(Error::FeatureNotActive)?
                        .current_directory(table)?
                        != binding.directory
                {
                    return Err(Error::conflict("table fork identity conflict"));
                }
                if matches!(req.op, TableForkOp::Create(_)) {
                    store.create_table_fork(create, hold, || {
                        crate::runtime::rdb::branch_inventory(
                            self.branch_router.router(),
                            store.store(),
                            &create.branch_id,
                        )
                    })?;
                } else {
                    store.verify_table_fork(create, hold)?;
                }
            }
            (TableForkOp::Release(delete), BranchPhase::Deleting)
                if delete.branch_id.as_str() == hold.branch =>
            {
                store.release_table_fork(delete, &schema.name, hold)?;
            }
            _ => return Err(Error::conflict("wrong table fork operation")),
        }
        self.table_router.check_fork_target(req)
    }
}
