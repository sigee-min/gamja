//! Pin one directory for GSI batch resolution and branch owner streams.
use super::{GsiPartitionRouter, GsiPartitionTarget};
use contracts::table::{
    BranchGsiReply, BranchGsiRequest, BranchTableRpcReqRef, BranchTableRpcResp,
    PartitionDirectorySnapshot, PartitionRange, StreamConsumerPort, TableId, TablePort,
    partition_out_of_split_range,
};
use model::{Error, Result};
use std::sync::Arc;
use table::engine::projection::{GsiOwner, GsiResolver};

pub trait GsiPeer: StreamConsumerPort + TablePort {
    fn branch_call(&self, req: BranchTableRpcReqRef<'_>) -> Result<BranchTableRpcResp>;
}

impl GsiPeer for transport::TableClient {
    fn branch_call(&self, req: BranchTableRpcReqRef<'_>) -> Result<BranchTableRpcResp> {
        self.call_branch_table(req)
    }
}

pub(super) struct RoutedResolver(pub Arc<dyn GsiPartitionRouter>);

impl GsiResolver for RoutedResolver {
    fn begin(
        &self,
        table: TableId,
        owner: GsiOwner<'_>,
        branch_query: bool,
    ) -> Result<PartitionDirectorySnapshot> {
        let directory = self.0.current_directory(table)?;
        directory.validate()?;

        let owner = owner.locate(&directory)?;
        if directory.table_id != table
            || !matches!(self.0.target_for_range(owner)?, GsiPartitionTarget::Local(id) if id == owner.id)
        {
            return Err(partition_out_of_split_range(table, directory.epoch));
        }

        if branch_query
            && directory
                .partitions
                .iter()
                .any(|p| p.group_id != owner.group_id)
        {
            self.0.refresh_leaders()?;
        }
        Ok(directory)
    }
    fn remote(&self, range: &PartitionRange) -> Result<Option<Arc<dyn TablePort>>> {
        Ok(match self.0.target_for_range(range)? {
            GsiPartitionTarget::Local(_) => None,
            GsiPartitionTarget::Remote { client, .. } => Some(client),
        })
    }
    fn branch_call(
        &self,
        owner: &PartitionRange,
        request: &BranchGsiRequest,
        local: &dyn Fn() -> Result<BranchGsiReply>,
    ) -> Result<BranchGsiReply> {
        match self.0.target_for_range(owner)? {
            GsiPartitionTarget::Local(id) if id == owner.id => local(),
            GsiPartitionTarget::Remote {
                partition_id,
                client,
            } if partition_id == owner.id => {
                match client.branch_call(BranchTableRpcReqRef::Gsi(request))? {
                    BranchTableRpcResp::Gsi(reply) => Ok(reply),
                    BranchTableRpcResp::Err(error) => Err(error.into_model()),
                    _ => Err(Error::corruption("unexpected branch GSI reply")),
                }
            }
            _ => Err(partition_out_of_split_range(request.table, request.epoch)),
        }
    }

    fn revalidate(&self, dir: &PartitionDirectorySnapshot) -> Result<()> {
        let current = self.0.current_directory(dir.table_id)?;
        if current != *dir {
            return Err(partition_out_of_split_range(dir.table_id, current.epoch));
        }
        Ok(())
    }
}
