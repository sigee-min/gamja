//! Internal, owner-only table publication. The opaque image includes the complete
//! stack preparation and the projection, persisted together by the engine.
use super::{
    TableSchema, TableSchemaUpdate,
    decision::{DecisionId, Outcome},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Change {
    Create,
    Stream(TableSchemaUpdate),
    Delete,
    /// Embedded bucket participant only. Reserve an existing generation
    /// without changing its schema, or bind its first generation on create.
    RetainIndex,
    CreateIndex(super::TableGeneration),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Plan {
    /// Proposed initial descriptor for create, exact committed preimage otherwise.
    pub schema: TableSchema,
    pub change: Change,
    pub transition_ms: u64,
}

impl Change {
    pub fn creates(&self) -> bool {
        matches!(self, Self::Create | Self::CreateIndex(_))
    }
}

impl Plan {
    pub fn target(&self) -> Result<Option<TableSchema>> {
        let mut s = self.schema.clone();
        s.validate()?;
        if s.is_platform_managed() || super::is_platform_table_name(&s.name) {
            return Err(Error::Unauthorized);
        }
        match &self.change {
            change if change.creates() && (s.schema_version != 0 || s.incarnation == 0) => {
                return Err(Error::conflict("invalid initial table revision"));
            }
            Change::Create
                if s.vector_indexes.iter().any(|v| v.embedding.is_some())
                    || s.multi_vector_indexes.iter().any(|v| v.embedding.is_some()) =>
            {
                return Err(Error::FeatureNotActive);
            }
            Change::Create | Change::RetainIndex => {}
            Change::CreateIndex(generation) => generation.validate()?,
            Change::Stream(update) => {
                s.apply_schema_update(s.schema_version, update)?;
                s.validate()?;
            }
            Change::Delete => return Ok(None),
        }
        Ok(Some(s))
    }
}

pub struct ImagePage {
    pub images: Vec<Vec<u8>>,
    pub next: Option<Vec<u8>>,
}

/// Trusted embedded owner. The attempt is never a lease token.
pub trait DirectDdlStore: Send + Sync {
    fn stage_ddl(&self, plan: &Plan, decision: DecisionId, image: &[u8]) -> Result<()>;
    fn settle_ddl(
        &self,
        plan: &Plan,
        decision: DecisionId,
        image: &[u8],
        outcome: Outcome,
    ) -> Result<()>;
    fn pending_ddl(&self, after: Option<&[u8]>, limit: usize) -> Result<ImagePage>;
    fn ddl_image(&self, decision: DecisionId) -> Result<Option<Vec<u8>>>;
    fn released_ddl(&self, decision: DecisionId) -> Result<bool>;
}
