//! The controller owns range assignment. A local fence only vetoes service.
//! A shard engine has one active range per table and checks its key bounds
//! inside the engine transaction, including on the schema-fenced path.
use super::table::MicroStoreTableRouter;
use contracts::table::{
    PartitionId, PartitionRange, SplitSealRole, TableId, TableSchema, partition_out_of_split_range,
};
use model::{Error, Result};

fn unavailable() -> Error {
    Error::resource_exhausted("platform placement unavailable")
}

impl MicroStoreTableRouter {
    pub(super) fn fence_table(&self, id: TableId, partition: Option<PartitionId>) -> Result<()> {
        if self.config.enrolled {
            let schema = self.get_table_schema(id)?;
            if schema.is_platform_managed() {
                self.confirm_owner(&schema, partition, true)?;
            }
        }
        Ok(())
    }

    // Preflight all participant keys before the local resolver can prepare the first one.
    pub(super) fn fence_actions(&self, req: &contracts::table::TransactWriteReq) -> Result<()> {
        if !self.config.enrolled {
            return Ok(());
        }
        let mut checked = std::collections::BTreeMap::new();
        for action in &req.items {
            let id = action.table_id();
            if let std::collections::btree_map::Entry::Vacant(slot) = checked.entry(id) {
                slot.insert(self.platform_range(id)?);
            }
            if let Some(Some(part)) = checked.get(&id) {
                let schema = self.get_table_schema(id)?;
                let key = transport::table_2pc::extract_transact_action_key(action, &schema)?;
                if !part.contains(&key.encode_partition_key()?) {
                    return Err(partition_out_of_split_range(id, part.epoch));
                }
            }
        }
        Ok(())
    }

    pub(super) fn platform_range(&self, id: TableId) -> Result<Option<PartitionRange>> {
        if !self.config.enrolled {
            return Ok(None);
        }
        let schema = self.get_table_schema(id)?;
        if !schema.is_platform_managed() {
            return Ok(None);
        }
        self.confirm_owner(&schema, None, true).map(Some)
    }

    pub(super) fn confirm_owner(
        &self,
        schema: &TableSchema,
        partition: Option<PartitionId>,
        installed: bool,
    ) -> Result<PartitionRange> {
        let view = self.config.platform_directory(schema)?;
        let (_, replica) = self
            .config
            .platform_authority
            .as_ref()
            .ok_or_else(unavailable)?;
        let dir = view.directory;
        let moved = || partition_out_of_split_range(schema.id, dir.epoch);
        let mut local = dir
            .partitions
            .iter()
            .filter(|p| p.group_id == self.config.group_id);
        let part = local.next().ok_or_else(moved)?;
        if local.next().is_some() || partition.is_some_and(|pid| pid != part.id) {
            return Err(moved());
        }
        let group = view
            .groups
            .iter()
            .find(|g| g.group_id == part.group_id)
            .ok_or_else(unavailable)?;
        self.require_platform_leader(schema.id, group, *replica)?;
        if installed {
            let eng = self.engine_for_table(schema.id)?;
            let fence = eng.engine().split_state(schema.id)?;
            // The local seal counter advances on acquisition AND retirement.
            // It is not a directory revision. Only compare settled bounds.
            if fence.owner_token != 0
                || matches!(
                    fence.role,
                    SplitSealRole::TargetAbort | SplitSealRole::SourceAcquire
                )
                || part.start_key != fence.start_pk
                || part.end_key != fence.end_pk
            {
                return Err(moved());
            }
        } else if dir.epoch != 1 || dir.partitions.len() != 1 {
            return Err(unavailable());
        }
        Ok(part.clone())
    }
}
