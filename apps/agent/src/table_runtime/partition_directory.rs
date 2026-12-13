use super::TableRuntime;
use contracts::table::{
    PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange, TableId, TableName,
    TableSchema,
};
use model::Result;

impl TableRuntime {
    // A local fence may cover only part of the keyspace. Only the controller
    // can return a complete directory once a table spans multiple groups.
    fn local_partition(&self, table_id: TableId) -> Result<PartitionRange> {
        self.timed_read(|| {
            let fence = self.engine.split_state(table_id)?;
            if fence.role == contracts::table::SplitSealRole::TargetAbort {
                return Err(model::Error::NotFound);
            }
            let part = PartitionRange {
                id: self.config.partition_id,
                table_id,
                start_key: fence.start_pk,
                end_key: fence.end_pk,
                group_id: self.config.group_id,
                epoch: fence.epoch.max(1),
            };
            part.validate()?;
            Ok(part)
        })
    }
}

impl PartitionDirectoryPort for TableRuntime {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.timed_read(|| TableRuntime::get_table_schema(self, table_id))
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.timed_read(|| TableRuntime::get_table_schema_by_name(self, name))
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        let part = self.local_partition(table_id)?;
        let snap = PartitionDirectorySnapshot {
            table_id,
            epoch: part.epoch,
            partitions: vec![part],
        };
        snap.validate()?;
        Ok(snap)
    }

    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        let part = self.local_partition(table_id)?;
        part.contains(pk_bytes)
            .then_some(part)
            .ok_or(model::Error::NotFound)
    }

    fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
        self.engine
            .get_table_schema(table_id)
            .ok()
            .map(|s| s.is_platform_managed())
    }
}
