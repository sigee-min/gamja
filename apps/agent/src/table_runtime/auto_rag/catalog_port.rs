#![forbid(unsafe_code)]
//! Dependency-inversion port for table catalog generation operations owned by [`AutoRagRuntime`].

use contracts::table::{
    EmbeddedTableIdCatalog, TableGeneration, TableId, TableIdAuthorityPort, TableName, TableSchema,
    TableSpec, allocate_table_incarnation,
};
use model::{Error, Result};
use table::engine::TableEngine;

/// Activation evidence for the pending generation named in a durable job.
pub enum GenerationActivation {
    NotActivated,
    Activated(u64),
    Unavailable(Error),
}

impl From<Result<Option<TableGeneration>>> for GenerationActivation {
    fn from(metadata: Result<Option<TableGeneration>>) -> Self {
        match metadata {
            Ok(Some(metadata)) => match metadata.activated_at_ms {
                Some(timestamp) => Self::Activated(timestamp),
                None => Self::NotActivated,
            },
            Ok(None) => Self::Unavailable(Error::NotFound),
            Err(error) => Self::Unavailable(error),
        }
    }
}

/// Table catalog operations invoked strictly by the Auto-RAG generation owner.
pub trait AutoRagCatalogPort: Send + Sync {
    fn read_bound(&self, _policy: &str, _name: &TableName) -> Result<transport::RagTableReply> {
        Err(Error::Unauthorized)
    }
    fn create_generation(
        &self,
        _req: &transport::CreateBoundRagGeneration,
    ) -> Result<transport::RagTableReply> {
        Err(Error::Unauthorized)
    }
    fn drop_generation(&self, _policy: &str, _generation: u64) -> Result<()> {
        Err(Error::Unauthorized)
    }

    fn get_table_by_name(&self, name: &TableName) -> Result<TableSchema>;

    fn get_table_by_id(&self, id: TableId) -> Result<TableSchema>;

    fn get_table_generation(&self, id: TableId) -> Result<Option<TableGeneration>>;

    /// Distinguish a confirmed pre-swap record from unavailable activation metadata.
    fn read_generation_activation(&self, id: TableId) -> GenerationActivation {
        self.get_table_generation(id).into()
    }

    fn create_bound_table(
        &self,
        spec: &TableSpec,
        generation: &TableGeneration,
        clock: &dyn Fn() -> u64,
    ) -> Result<TableSchema>;

    fn create_hidden_generation_table(
        &self,
        spec: &TableSpec,
        generation: &TableGeneration,
    ) -> Result<TableSchema>;

    fn swap_table_generation(
        &self,
        name: &TableName,
        expected_old_id: TableId,
        new_id: TableId,
        clock: &dyn Fn() -> u64,
    ) -> Result<TableSchema>;

    /// Complete any source-shard unbind after a committed destination binding.
    fn finish_generation_swap(
        &self,
        _name: &TableName,
        _old: TableId,
        _new: TableId,
    ) -> Result<()> {
        Ok(())
    }

    fn delete_table(&self, table_id: TableId) -> Result<()>;

    fn delete_hidden_generation_table(&self, table_id: TableId) -> Result<()>;
}

impl AutoRagCatalogPort for TableEngine {
    fn get_table_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.get_table_schema_by_name(name).map(|s| (*s).clone())
    }

    fn get_table_by_id(&self, id: TableId) -> Result<TableSchema> {
        self.get_table_schema(id).map(|s| (*s).clone())
    }

    fn get_table_generation(&self, id: TableId) -> Result<Option<TableGeneration>> {
        TableEngine::get_table_generation(self, id)
    }

    fn create_bound_table(
        &self,
        spec: &TableSpec,
        generation: &TableGeneration,
        clock: &dyn Fn() -> u64,
    ) -> Result<TableSchema> {
        let id = EmbeddedTableIdCatalog.user_table_id(self)?;
        let mut schema = spec.clone().into_schema(id);
        if schema.incarnation == 0 {
            schema.incarnation = allocate_table_incarnation();
        }
        self.create_table_with_generation(&schema, generation, clock)?;
        Ok(schema)
    }

    fn create_hidden_generation_table(
        &self,
        spec: &TableSpec,
        generation: &TableGeneration,
    ) -> Result<TableSchema> {
        let id = EmbeddedTableIdCatalog.user_table_id(self)?;
        let mut schema = spec.clone().into_schema(id);
        if schema.incarnation == 0 {
            schema.incarnation = allocate_table_incarnation();
        }
        TableEngine::create_hidden_generation_table(self, &schema, generation)?;
        Ok(schema)
    }

    fn swap_table_generation(
        &self,
        name: &TableName,
        expected_old_id: TableId,
        new_id: TableId,
        clock: &dyn Fn() -> u64,
    ) -> Result<TableSchema> {
        self.swap_table_name_binding(name, expected_old_id, new_id, clock)
    }

    fn delete_table(&self, table_id: TableId) -> Result<()> {
        TableEngine::delete_table(self, table_id)
    }

    fn delete_hidden_generation_table(&self, table_id: TableId) -> Result<()> {
        TableEngine::delete_hidden_generation_table(self, table_id)
    }
}
