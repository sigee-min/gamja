use super::super::{StackBranchService, registry::StackRow, saga::member_scope};
use super::member::internal;
use contracts::{branch::*, branch_stack::*, containers::Directory};
use std::sync::Arc;

impl StackBranchService {
    fn restore_pin(
        &self,
        row: &StackRow,
        merge_id: &str,
        i: usize,
    ) -> StackBranchResult<(
        StackMember,
        CreateBranchReq,
        Option<Arc<pool::MicroStoreShard>>,
    )> {
        let mut member = row.stack.members[i].clone();
        member.branch_id = BranchId::parse(format!("rollback/{merge_id}/{i}")).map_err(internal)?;
        let req = CreateBranchReq {
            branch_id: member.branch_id.clone(),
            scope: member_scope(member.service, &member.resource),
            as_of: Some(AsOfPoint::Generation(member.base_generation)),
            parent_branch: None,
            owner: Some(row.stack.qualified_owner()?.clone()),
        };
        let Some(meta) = self
            .branch_router
            .get_branch(&member.branch_id)
            .map_err(internal)?
        else {
            return Ok((member, req, None));
        };
        if meta.scope != req.scope
            || meta.base_generation != member.base_generation
            || meta.owner != req.owner
            || meta.parent_branch.is_some()
        {
            return Err(internal("restore pin changed"));
        }
        let shard = self.healthy_shard(member.shard_id)?;
        shard
            .branch_store()
            .verify_restore_pin(&row.stack.stack_id, &meta)
            .map_err(internal)?;
        Ok((member, req, Some(shard)))
    }

    // Pool merges consume a branch. Use a per-operation pin so a restore
    // point stays reusable, and never include edits to the point's overlay.
    pub(super) fn restore_source(
        &self,
        row: &StackRow,
        merge_id: &str,
        i: usize,
    ) -> StackBranchResult<StackMember> {
        let member = &row.stack.members[i];
        if member.service == MemberService::Rdb {
            return Ok(member.clone());
        }
        self.check_member(&row.stack.account, member)?;
        let (member, req, existing) = self.restore_pin(row, merge_id, i)?;
        let present = existing.is_some();
        let dataset = row.index.identities[i].dataset();
        let shard = existing.map_or_else(|| self.healthy_shard(member.shard_id), Ok)?;
        self.branch_router
            .install_local(&req, &shard, Some(&row.stack.stack_id), |store, hold| {
                if present {
                    return store.get_branch(&req.branch_id);
                }
                let _admission = dataset.map(|id| self.catalog.enter(id)).transpose()?;
                store.create_restore_pin(&req, dataset, &row.stack.stack_id, hold, || {
                    crate::runtime::rdb::branch_inventory(
                        self.branch_router.router(),
                        store.store(),
                        &req.branch_id,
                    )
                })
            })
            .map_err(internal)?;
        Ok(member)
    }

    pub(super) fn release_restore_pins(
        &self,
        row: &mut StackRow,
        merge_id: &str,
    ) -> StackBranchResult<()> {
        for i in 0..row.stack.members.len().min(row.stack.step as usize + 1) {
            if row.stack.members[i].service == MemberService::Rdb {
                continue;
            }
            self.heartbeat(row)?;
            let (pin, _, Some(shard)) = self.restore_pin(row, merge_id, i)? else {
                continue;
            };
            if row.stack.state == StackState::Deleting {
                self.delete_member_branch_fenced(
                    &pin,
                    &row.stack.stack_id,
                    row.lease_epoch,
                    pool::branch::AnchorPhase::Deleting,
                )?;
            } else {
                let req = DeleteBranchReq {
                    branch_id: pin.branch_id,
                };
                let result = self.branch_router.release_local(
                    &req,
                    &shard,
                    Some(&row.stack.stack_id),
                    |store, hold| store.release_restore_pin(&req, &row.stack.stack_id, hold),
                );
                if !matches!(result, Ok(()) | Err(model::Error::NotFound)) {
                    result.map_err(internal)?;
                }
            }
        }
        Ok(())
    }
}
