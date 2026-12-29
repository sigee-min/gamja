#![forbid(unsafe_code)]
//! Direct/routed table catalog operations owned by [`AutoRagRuntime`].

use crate::runtime::microstore_routing::MicroStoreTableRouter;
use contracts::table::{
    EmbeddedTableIdCatalog, TableGeneration, TableId, TableIdAuthorityPort, TableName, TableSchema,
    TableSpec, allocate_table_incarnation,
};
use model::{Error, Result};
use std::sync::Arc;
use table::engine::TableEngine;

/// Activation evidence for the pending generation named in a durable job.
pub(super) enum GenerationActivation {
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

/// Unified table catalog dispatch for standalone (`TableEngine`) and routed (`MicroStoreTableRouter`) Auto-RAG.
pub(super) enum AutoRagCatalog<'a> {
    Local(&'a TableEngine),
    Routed(Option<Arc<MicroStoreTableRouter>>),
}

impl AutoRagCatalog<'_> {
    fn routed(&self) -> Result<&MicroStoreTableRouter> {
        match self {
            Self::Local(_) => Err(Error::Unauthorized),
            Self::Routed(Some(r)) => Ok(r.as_ref()),
            Self::Routed(None) => Err(Error::Conflict("table router is shutting down".into())),
        }
    }

    fn dispatch<T>(
        &self,
        local: impl FnOnce(&TableEngine) -> Result<T>,
        routed: impl FnOnce(&MicroStoreTableRouter) -> Result<T>,
    ) -> Result<T> {
        match self {
            Self::Local(e) => local(e),
            Self::Routed(_) => routed(self.routed()?),
        }
    }

    fn allocate_local_schema(engine: &TableEngine, spec: &TableSpec) -> Result<TableSchema> {
        let id = EmbeddedTableIdCatalog.user_table_id(engine)?;
        let mut schema = spec.clone().into_schema(id);
        if schema.incarnation == 0 {
            schema.incarnation = allocate_table_incarnation();
        }
        Ok(schema)
    }

    pub(super) fn read_bound(
        &self,
        policy: &str,
        name: &TableName,
    ) -> Result<transport::RagTableReply> {
        self.routed()?.project_rag(
            policy,
            &transport::DescribeTableRequest::by_name(name.as_str()),
        )
    }

    pub(super) fn create_generation(
        &self,
        req: &transport::CreateBoundRagGeneration,
    ) -> Result<transport::RagTableReply> {
        let r = self.routed()?;
        let reply = r.publication_client()?.create_bound_rag_generation(req)?;
        r.project_rag(
            &req.policy_id,
            &transport::DescribeTableRequest::by_id(reply.schema.id),
        )
    }

    pub(super) fn drop_generation(&self, policy: &str, generation: u64) -> Result<()> {
        self.routed()?
            .publication_client()?
            .drop_bound_rag_generation(&transport::DropBoundRagGeneration {
                policy_id: policy.into(),
                generation,
            })
    }

    pub(super) fn get_table_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.dispatch(
            |e| e.get_table_schema_by_name(name).map(|s| (*s).clone()),
            |r| r.get_table_schema_by_name(name),
        )
    }

    pub(super) fn get_table_by_id(&self, id: TableId) -> Result<TableSchema> {
        self.dispatch(
            |e| e.get_table_schema(id).map(|s| (*s).clone()),
            |r| r.get_table_schema(id),
        )
    }

    pub(super) fn get_table_generation(&self, id: TableId) -> Result<Option<TableGeneration>> {
        self.dispatch(
            |e| e.get_table_generation(id),
            |r| r.get_table_generation(id),
        )
    }

    pub(super) fn read_generation_activation(&self, id: TableId) -> GenerationActivation {
        self.get_table_generation(id).into()
    }

    pub(super) fn create_bound_table(
        &self,
        spec: &TableSpec,
        generation: &TableGeneration,
        clock: &dyn Fn() -> u64,
    ) -> Result<TableSchema> {
        self.dispatch(
            |e| {
                let schema = Self::allocate_local_schema(e, spec)?;
                e.create_table_with_generation(&schema, generation, clock)?;
                Ok(schema)
            },
            |r| r.create_table_with_generation(spec, generation, clock),
        )
    }

    pub(super) fn create_hidden_generation_table(
        &self,
        spec: &TableSpec,
        generation: &TableGeneration,
    ) -> Result<TableSchema> {
        self.dispatch(
            |e| {
                let schema = Self::allocate_local_schema(e, spec)?;
                e.create_hidden_generation_table(&schema, generation)?;
                Ok(schema)
            },
            |r| r.create_hidden_generation_table(spec, generation),
        )
    }

    pub(super) fn swap_table_generation(
        &self,
        name: &TableName,
        expected_old_id: TableId,
        new_id: TableId,
        clock: &dyn Fn() -> u64,
    ) -> Result<TableSchema> {
        self.dispatch(
            |e| e.swap_table_name_binding(name, expected_old_id, new_id, clock),
            |r| r.swap_table_name_binding(name, expected_old_id, new_id, clock),
        )
    }

    pub(super) fn finish_generation_swap(
        &self,
        name: &TableName,
        old: TableId,
        new: TableId,
    ) -> Result<()> {
        self.dispatch(|_| Ok(()), |r| r.finish_generation_swap(name, old, new))
    }

    pub(super) fn delete_table_if_exists(&self, table_id: TableId) -> Result<()> {
        match self.dispatch(|e| e.delete_table(table_id), |r| r.delete_table(table_id)) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(err) => Err(err),
        }
    }

    pub(super) fn delete_hidden_generation_table_if_exists(&self, table_id: TableId) -> Result<()> {
        match self.dispatch(
            |e| e.delete_hidden_generation_table(table_id),
            |r| r.delete_hidden_generation_table(table_id),
        ) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(err) => Err(err),
        }
    }
}
