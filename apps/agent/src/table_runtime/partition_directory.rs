use super::TableRuntime;
use contracts::table::{
    PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange, TableId, TableName,
    TableSchema,
};
use model::Result;

impl super::TableRuntimeConfig {
    pub(crate) fn platform_directory(
        &self,
        schema: &TableSchema,
    ) -> Result<transport::control::PlatformDirectoryReply> {
        let unavailable = || model::Error::resource_exhausted("platform placement unavailable");
        let (controller, _) = self.platform_authority.as_ref().ok_or_else(unavailable)?;
        let view = controller
            .platform_directory(schema.id)
            .map_err(|err| match err {
                model::Error::Unauthorized => err,
                _ => unavailable(),
            })?;
        if contracts::table::PlatformTableIdRecord::from_schema(schema)? != view.binding {
            return Err(unavailable());
        }
        Ok(view)
    }
}

impl TableRuntime {
    fn platform_directory(&self, id: TableId) -> Result<Option<PartitionDirectorySnapshot>> {
        if self.config.enrolled {
            let schema = self.get_table_schema(id)?;
            if schema.is_platform_managed() {
                return Ok(Some(self.config.platform_directory(&schema)?.directory));
            }
        }
        Ok(None)
    }

    // A local fence may cover only part of the keyspace. Only the controller
    // can return a complete directory once a table spans multiple groups.
    fn local_partition(&self, table_id: TableId) -> Result<PartitionRange> {
        self.timed_read(|e| {
            let fence = e.split_state(table_id)?;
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
        self.timed_read(|e| e.get_table_schema(table_id).map(|s| (*s).clone()))
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.timed_read(|e| e.get_table_schema_by_name(name).map(|s| (*s).clone()))
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        if let Some(directory) = self.platform_directory(table_id)? {
            return Ok(directory);
        }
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
        if let Some(directory) = self.platform_directory(table_id)? {
            return directory.locate(pk_bytes).cloned();
        }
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
